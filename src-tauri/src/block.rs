//! Blocks traffic between this computer and chosen addresses with the system's
//! own firewall: Windows Defender Firewall rules, an nftables table on Linux
//! and a pf anchor on macOS. Nothing here touches other devices.
//!
//! Every change goes through the system's administrator prompt. The commands
//! run as administrator, so they are built only from `IpAddr`s, numbers and
//! strictly checked hostnames, never from names heard on the network. The
//! builders are plain functions, compiled and tested on every system.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Keeps the Windows command under ShellExecute's limit of about 2,048
/// characters; ordinary sites have far fewer addresses.
const MAX_IPS: usize = 24;
const MAX_WINDOWS_COMMAND: usize = 2000;
/// macOS's stock rules evaluate every anchor under `com.apple/`, so this one
/// works without touching /etc/pf.conf.
const PF_ANCHOR: &str = "com.apple/netwatch";
/// How the macOS script says Apple's anchor is missing from the main rules.
const PF_NO_ANCHOR: i32 = 3;
const RULE_PREFIX: &str = "NetWatch-";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Ip,
    Site,
    Device,
}

/// What a block would cover, shown to the user before anything changes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Plan {
    pub kind: Kind,
    /// The address or the site's name.
    pub target: String,
    /// The device's name at the time. For display only, never in a command.
    pub label: Option<String>,
    pub mac: Option<String>,
    pub ips: Vec<IpAddr>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: u64,
    #[serde(flatten)]
    pub plan: Plan,
    pub since: u64,
    /// The start of the computer this was applied in. macOS and Linux drop
    /// the rules at a restart, and only an administrator can read them.
    #[serde(default)]
    pub boot: Option<String>,
}

/// pf counts who switched it on; this is our ticket to let go of it again.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct PfToken {
    token: u64,
    boot: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Saved {
    entries: Vec<Entry>,
    pf: Option<PfToken>,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    On,
    /// One of its rules is missing or switched off (Windows).
    Partial,
    Off,
    Unknown,
}

#[derive(Serialize, Clone, Debug)]
pub struct Listed {
    #[serde(flatten)]
    entry: Entry,
    state: State,
    /// Why this block now gets in the way, e.g. on another network.
    problem: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct BlockList {
    entries: Vec<Listed>,
    /// Whether `state` was read from the firewall itself (Windows only).
    verified: bool,
    survives_restart: bool,
    /// NetWatch rules in the firewall that aren't in this list.
    orphans: usize,
}

// ---------------------------------------------------------------- what may be blocked

/// The addresses this computer can't do without.
#[derive(Clone, Debug, Default)]
pub struct Guard {
    pub router: Vec<IpAddr>,
    pub mine: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    /// This computer's IPv4 networks, for their broadcast addresses.
    pub subnets: Vec<(Ipv4Addr, u8)>,
}

impl Guard {
    /// Why `ip` can't be blocked, if it can't.
    pub fn refuse(&self, ip: &IpAddr) -> Option<String> {
        let ip = ip.to_canonical();
        let has = |list: &[IpAddr]| list.iter().any(|x| x.to_canonical() == ip);
        let special = match ip {
            IpAddr::V4(v4) => {
                let first = v4.octets()[0];
                v4.is_link_local() || first == 0 || first >= 240 || self.subnets.iter().any(|(a, p)| is_subnet_edge(v4, *a, *p))
            }
            // Link-local addresses mean nothing without saying which network card.
            IpAddr::V6(v6) => v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
        let why = if has(&self.router) {
            "is your router. Blocking it would cut this computer off from the internet"
        } else if ip.is_loopback() || has(&self.mine) {
            "is this computer"
        } else if has(&self.dns) {
            "is the DNS server this computer uses to find websites. Blocking it would break most of the internet here"
        } else if ip.is_multicast() || special {
            "is a special address (broadcast, multicast or not a real device), so it can't be blocked"
        } else {
            return None;
        };
        Some(format!("{ip} {why}."))
    }
}

/// The network's own address and its broadcast address.
fn is_subnet_edge(ip: Ipv4Addr, addr: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 || prefix > 30 {
        return false;
    }
    let mask = u32::MAX << (32 - prefix);
    let net = u32::from(addr) & mask;
    let ip = u32::from(ip);
    ip == net || ip == net | !mask
}

/// The name servers in a resolv.conf.
fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")?.trim().parse().ok()).collect()
}

/// Reads the addresses to protect afresh, since the network may have changed.
pub fn read_guard() -> Result<Guard, String> {
    let net = crate::net::default_net().map_err(|_| "This computer isn't connected to a network, so NetWatch can't tell which addresses must stay reachable.")?;
    let mut g = Guard { mine: net.local_ips.clone(), dns: net.dns_servers.clone(), ..Default::default() };
    g.router.extend(net.gateway_ip.map(IpAddr::V4));
    // Other network cards and VPNs too.
    for i in netdev::get_interfaces() {
        g.mine.extend(i.ipv4.iter().map(|n| IpAddr::V4(n.addr())));
        g.mine.extend(i.ipv6.iter().map(|n| IpAddr::V6(n.addr())));
        g.subnets.extend(i.ipv4.iter().map(|n| (n.addr(), n.prefix_len())));
        g.dns.extend(i.dns_servers.iter().copied());
        if let Some(gw) = &i.gateway {
            g.router.extend(gw.ipv4.iter().map(|a| IpAddr::V4(*a)));
            g.router.extend(gw.ipv6.iter().map(|a| IpAddr::V6(*a)));
        }
    }
    // systemd-resolved answers on 127.0.0.53; the real servers are listed here.
    if cfg!(target_os = "linux") {
        g.dns.extend(parse_resolv_conf(&std::fs::read_to_string("/run/systemd/resolve/resolv.conf").unwrap_or_default()));
    }
    Ok(g)
}

/// A lower-case hostname with at least two parts, or `None`. Letters, digits,
/// hyphens and dots only, so it holds nothing a shell or script could act on.
pub fn clean_hostname(s: &str) -> Option<String> {
    let name = s.trim().trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let labels: Vec<&str> = name.split('.').collect();
    // "127.1" and "0x7f.0x1" are old ways to write an address, not names.
    let last_is_number = labels.last().is_some_and(|l| l.starts_with("0x") || l.bytes().all(|b| b.is_ascii_digit()));
    (name.len() <= 253 && labels.len() >= 2 && !last_is_number && labels.iter().all(|l| label_ok(l))).then_some(name)
}

/// The site in something typed or pasted, such as `https://example.com/page`.
fn site_part(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")).unwrap_or(s);
    s.split('/').next().unwrap_or(s)
}

pub fn lookup(name: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    (name, 0u16).to_socket_addrs().map(|a| a.map(|s| s.ip().to_canonical()).collect()).unwrap_or_default()
}

/// Works out what blocking `input` (an address or a site) would cover. `seen`
/// is the address the site was just seen on, which a fresh lookup may miss.
pub fn plan(input: &str, seen: Option<&str>, guard: &Guard, lookup: impl Fn(&str) -> Vec<IpAddr>) -> Result<Plan, String> {
    let input = site_part(input);
    if let Ok(ip) = input.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        return check(Plan { kind: Kind::Ip, target: ip.to_string(), label: None, mac: None, ips: vec![ip] }, guard);
    }
    let name = clean_hostname(input).ok_or("Enter an IP address or a site such as example.com.")?;
    let mut ips: BTreeSet<IpAddr> = lookup(&name).into_iter().collect();
    if ips.is_empty() {
        return Err(format!("Couldn't find any address for {name}, so there is nothing to block."));
    }
    // Most sites live on "www." too, sometimes at other addresses.
    if !name.starts_with("www.") {
        ips.extend(lookup(&format!("www.{name}")));
    }
    ips.extend(seen.and_then(|s| s.parse::<IpAddr>().ok()).map(|ip| ip.to_canonical()).filter(|ip| guard.refuse(ip).is_none()));
    check(Plan { kind: Kind::Site, target: name, label: None, mac: None, ips: ips.into_iter().collect() }, guard)
}

/// Checks a plan before it is used, including one that came back from the
/// window, and refuses anything this computer needs.
pub fn check(mut p: Plan, guard: &Guard) -> Result<Plan, String> {
    p.ips = p.ips.iter().map(|ip| ip.to_canonical()).collect::<BTreeSet<_>>().into_iter().collect();
    match p.kind {
        Kind::Site => p.target = clean_hostname(&p.target).ok_or("That isn't a valid site name.")?,
        Kind::Ip | Kind::Device if p.ips.len() == 1 => p.target = p.ips[0].to_string(),
        _ => return Err("Choose one address to block.".into()),
    }
    if p.ips.is_empty() {
        return Err("There is no address to block.".into());
    }
    if p.ips.len() > MAX_IPS {
        return Err(format!("{} uses {} addresses, too many to block reliably.", p.target, p.ips.len()));
    }
    if let Some(why) = p.ips.iter().find_map(|ip| guard.refuse(ip)) {
        return Err(if p.kind == Kind::Site { format!("{} can't be blocked: {why}", p.target) } else { why });
    }
    p.label = p.label.map(|l| l.chars().filter(|c| !c.is_control()).take(80).collect());
    p.mac = p.mac.and_then(|m| crate::util::norm_mac(&m));
    Ok(p)
}

// ---------------------------------------------------------------- commands

#[derive(Clone, Copy, Debug, PartialEq)]
#[allow(dead_code)] // each system uses one; the tests use all
pub enum Os {
    Mac,
    Windows,
    Linux,
}

#[cfg(target_os = "macos")]
const HERE: Os = Os::Mac;
#[cfg(windows)]
const HERE: Os = Os::Windows;
#[cfg(not(any(target_os = "macos", windows)))]
const HERE: Os = Os::Linux;

/// One change to the firewall.
#[derive(Default, Debug)]
struct Change {
    add: Vec<Entry>,
    remove: Vec<Entry>,
    /// Everything that should be blocked afterwards.
    live: Vec<Entry>,
    /// Windows: remove every NetWatch rule, listed or not.
    all: bool,
}

impl Change {
    fn live_ips(&self) -> BTreeSet<IpAddr> {
        self.live.iter().flat_map(|e| e.plan.ips.iter().copied()).collect()
    }
}

/// What runs as administrator: nft's input on Linux, the shell command on
/// macOS and the PowerShell command on Windows.
fn build(os: Os, change: &Change, pf_token: Option<u64>) -> Result<String, String> {
    match os {
        Os::Linux => Ok(nft_script(&change.live_ips())),
        Os::Mac => Ok(pf_command(&change.live_ips(), pf_token)),
        Os::Windows => {
            let s = if change.all { WINDOWS_REMOVE_ALL.to_string() } else { windows_script(&change.add, &change.remove) };
            if s.len() > MAX_WINDOWS_COMMAND {
                return Err("That's too much to change in one go. Do it one entry at a time.".into());
            }
            Ok(s)
        }
    }
}

/// Replaces NetWatch's own table in one step, or only removes it when there
/// is nothing left to block. Declaring it first makes the delete always valid.
fn nft_script(ips: &BTreeSet<IpAddr>) -> String {
    let mut s = String::from("table inet netwatch\ndelete table inet netwatch\n");
    if ips.is_empty() {
        return s;
    }
    let (v4, v6): (Vec<&IpAddr>, Vec<&IpAddr>) = ips.iter().partition(|ip| ip.is_ipv4());
    let (mut sets, mut out, mut inp) = (String::new(), String::new(), String::new());
    for (name, kind, family, list) in [("blocked4", "ipv4_addr", "ip", v4), ("blocked6", "ipv6_addr", "ip6", v6)] {
        if list.is_empty() {
            continue;
        }
        let list = list.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ");
        sets += &format!("  set {name} {{ type {kind}; elements = {{ {list} }}; }}\n");
        out += &format!("    {family} daddr @{name} drop\n");
        inp += &format!("    {family} saddr @{name} drop\n");
    }
    s += &format!(
        "table inet netwatch {{\n{sets}  chain output {{\n    type filter hook output priority -10; policy accept;\n{out}  }}\n  chain input {{\n    type filter hook input priority -10; policy accept;\n{inp}  }}\n}}\n"
    );
    s
}

/// The shell command for macOS. It holds no double quotes or backslashes, so
/// it sits inside an AppleScript string as it is.
fn pf_command(ips: &BTreeSet<IpAddr>, token: Option<u64>) -> String {
    let pf = "/sbin/pfctl";
    if ips.is_empty() {
        let release = token.map(|t| format!("; {pf} -X {t} || true")).unwrap_or_default();
        return format!("{pf} -a {PF_ANCHOR} -F rules || exit 1{release}");
    }
    let family = |ip: &IpAddr| if ip.is_ipv4() { "inet" } else { "inet6" };
    let rules: String = ips
        .iter()
        .map(|ip| format!("echo 'block drop quick {f} from any to {ip}'; echo 'block drop quick {f} from {ip} to any'; ", f = family(ip)))
        .collect();
    // Connections pf already lets through would otherwise carry on.
    let cut: String = ips
        .iter()
        .map(|ip| format!("; {pf} -k {ip} || true; {pf} -k {} -k {ip} || true", if ip.is_ipv4() { "0.0.0.0/0" } else { "::/0" }))
        .collect();
    let enable = format!("{pf} -E 2>&1");
    let enable = match token {
        // Already switched on by us, unless something switched it off since.
        Some(_) => format!("{{ {pf} -s info 2>/dev/null | grep -q '^Status: Enabled' || {enable}; }}"),
        None => enable,
    };
    format!(
        "{pf} -s rules 2>/dev/null | grep -q '^anchor .com.apple/[*]' || exit {PF_NO_ANCHOR}; {enable} || exit 1; {{ {rules}}} | {pf} -a {PF_ANCHOR} -f - || exit 1{cut}"
    )
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn pf_applescript(command: &str) -> String {
    format!("do shell script \"{command}\" with administrator privileges with prompt \"NetWatch wants to change which addresses this Mac blocks.\"")
}

/// `Token : 123` from `pfctl -E`. AppleScript turns line ends into `\r`.
fn parse_pf_token(output: &str) -> Option<u64> {
    let rest = output.split("Token").nth(1)?.trim_start_matches([' ', ':']);
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

fn rule_names(e: &Entry) -> String {
    format!("'{RULE_PREFIX}{0}-out','{RULE_PREFIX}{0}-in'", e.id)
}

const WINDOWS_REMOVE_ALL: &str = "Remove-NetFirewallRule -Name 'NetWatch-*' -ErrorAction SilentlyContinue; if (Get-NetFirewallRule -Name 'NetWatch-*' -ErrorAction SilentlyContinue) { exit 1 }; exit 0";

/// PowerShell for Windows, with single quotes only so it can sit inside
/// `-Command "…"`. If anything fails, the rules it added are taken out again.
fn windows_script(add: &[Entry], remove: &[Entry]) -> String {
    let mut s = String::from("$ErrorActionPreference='Stop'; ");
    let added = add.iter().map(rule_names).collect::<Vec<_>>().join(",");
    let removed = remove.iter().map(rule_names).collect::<Vec<_>>().join(",");
    if !add.is_empty() {
        s += &format!("Remove-NetFirewallRule -Name {added} -ErrorAction SilentlyContinue; ");
    }
    s += "try { ";
    for e in add {
        // Only a checked hostname or an address, never the device's name.
        let shown: String = e.plan.target.chars().take(60).collect();
        let ips = e.plan.ips.iter().map(|ip| format!("'{ip}'")).collect::<Vec<_>>().join(",");
        s += &format!("$a=@({ips}); ");
        for (dir, long) in [("out", "Outbound"), ("in", "Inbound")] {
            s += &format!("New-NetFirewallRule -Name '{RULE_PREFIX}{}-{dir}' -DisplayName 'NetWatch: {shown}' -Group 'NetWatch' -Direction {long} -Action Block -RemoteAddress $a | Out-Null; ", e.id);
        }
    }
    if !remove.is_empty() {
        s += &format!("Remove-NetFirewallRule -Name {removed} -ErrorAction SilentlyContinue; if (Get-NetFirewallRule -Name {removed} -ErrorAction SilentlyContinue) {{ throw 'left' }}; ");
    }
    s += "exit 0 } catch { ";
    if !add.is_empty() {
        s += &format!("Remove-NetFirewallRule -Name {added} -ErrorAction SilentlyContinue; ");
    }
    s += "exit 1 }";
    s
}

/// NetWatch's rules in the registry's `FirewallRules` key, as id → how many of
/// the two (in and out) are there, blocking and switched on.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_rules(values: &[(String, String, String)]) -> HashMap<u64, usize> {
    let mut out = HashMap::new();
    for (name, _, data) in values {
        let Some((id, _dir)) = name.strip_prefix(RULE_PREFIX).and_then(|r| r.split_once('-')) else { continue };
        let Ok(id) = id.parse() else { continue };
        let has = |want: &str| data.split('|').any(|p| p.eq_ignore_ascii_case(want));
        *out.entry(id).or_insert(0) += usize::from(has("Action=Block") && has("Active=TRUE"));
    }
    out
}

// ---------------------------------------------------------------- running them

#[derive(Debug, PartialEq)]
#[allow(dead_code)] // not every system can tell all of these apart
enum RunError {
    Cancelled,
    Failed(String),
    /// It was allowed but never reported back.
    NoAnswer,
}

impl RunError {
    fn message(self) -> String {
        match self {
            RunError::Cancelled => "The administrator prompt was cancelled, so nothing was changed.".into(),
            RunError::NoAnswer => "The system took too long to answer, so NetWatch can't tell whether the change was made. Look at the list in a minute.".into(),
            RunError::Failed(why) => format!("The firewall wasn't changed: {why}"),
        }
    }
}

/// `osascript` reports a cancelled password prompt as error -128, and a
/// failed command's exit status in brackets at the end.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn osascript_error(stderr: &str) -> RunError {
    let text = stderr.trim();
    if text.ends_with("(-128)") {
        RunError::Cancelled
    } else if text.ends_with(&format!("({PF_NO_ANCHOR})")) {
        RunError::Failed("this Mac's firewall rules have been replaced by something else (a VPN or security app, perhaps), so a block here wouldn't work.".into())
    } else {
        RunError::Failed(format!("macOS said: {}", text.chars().take(200).collect::<String>()))
    }
}

/// pkexec exits with 126 when the prompt is dismissed and 127 when it isn't
/// allowed or can't ask; anything else is nft's own.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn pkexec_error(code: Option<i32>, stderr: &str) -> RunError {
    match code {
        Some(126) => RunError::Cancelled,
        Some(127) => RunError::Failed("the system didn't give administrator rights. That also happens when the desktop has no permission prompt (a polkit agent).".into()),
        _ => RunError::Failed(format!("nft said: {}", stderr.trim().chars().take(200).collect::<String>())),
    }
}

#[cfg(target_os = "macos")]
fn run_as_admin(command: &str) -> Result<String, RunError> {
    let out = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &pf_applescript(command)])
        .output()
        .map_err(|e| RunError::Failed(e.to_string()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(osascript_error(&String::from_utf8_lossy(&out.stderr)))
    }
}

#[cfg(target_os = "linux")]
fn run_as_admin(script: &str) -> Result<String, RunError> {
    use std::io::Write;
    use std::process::Stdio;
    let nft = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/run/current-system/sw/bin/nft"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| RunError::Failed("it needs nftables. Install the nftables package, then try again.".into()))?;
    let mut child = std::process::Command::new("pkexec")
        .args([nft, "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| RunError::Failed("it needs pkexec (part of polkit) to ask for administrator rights.".into()))?;
    // Fails if pkexec gives up first; its exit code says why.
    let _ = child.stdin.take().map(|mut i| i.write_all(script.as_bytes()));
    let out = child.wait_with_output().map_err(|e| RunError::Failed(e.to_string()))?;
    if out.status.success() {
        Ok(String::new())
    } else {
        Err(pkexec_error(out.status.code(), &String::from_utf8_lossy(&out.stderr)))
    }
}

#[cfg(windows)]
fn run_as_admin(script: &str) -> Result<String, RunError> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(RunError::Failed("Windows didn't say where its own tools are.".into()));
    }
    // The full path, so nothing earlier on the search path runs instead.
    let mut file = buf[..len].to_vec();
    file.extend("\\WindowsPowerShell\\v1.0\\powershell.exe\0".encode_utf16());
    let verb = wide("runas");
    let params = wide(&format!("-NoProfile -NonInteractive -WindowStyle Hidden -Command \"{script}\""));
    unsafe {
        let com = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) >= 0;
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        let started = ShellExecuteExW(&mut info) != 0;
        let error = GetLastError();
        if com {
            CoUninitialize();
        }
        if !started {
            return Err(if error == ERROR_CANCELLED { RunError::Cancelled } else { RunError::Failed(format!("Windows error {error}.")) });
        }
        if info.hProcess.is_null() {
            return Err(RunError::Failed("Windows didn't start the command.".into()));
        }
        let mut code = 1u32;
        let finished = WaitForSingleObject(info.hProcess, 120_000) == WAIT_OBJECT_0 && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        match (finished, code) {
            (true, 0) => Ok(String::new()),
            (true, _) => Err(RunError::Failed("Windows refused the change. The firewall may be managed by your organisation or a security app.".into())),
            _ => Err(RunError::NoAnswer),
        }
    }
}

/// Differs after every restart. `None` where rules survive one.
fn boot_id() -> Option<String> {
    #[cfg(target_os = "macos")]
    let id = crate::util::quiet_command("/usr/sbin/sysctl").args(["-n", "kern.bootsessionuuid"]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    #[cfg(target_os = "linux")]
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let id: Option<String> = None;
    id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// What can be known without asking for administrator rights.
struct Live {
    boot: Option<String>,
    /// Windows only: the rules found, or `None` if they couldn't be read.
    rules: Option<HashMap<u64, usize>>,
}

impl Live {
    fn read() -> Live {
        #[cfg(windows)]
        let rules = crate::sys_windows::firewall_rules().map(|v| windows_rules(&v));
        #[cfg(not(windows))]
        let rules = None;
        Live { boot: boot_id(), rules }
    }

    fn state(&self, os: Os, e: &Entry) -> State {
        if os == Os::Windows {
            return match &self.rules {
                None => State::Unknown,
                Some(r) => match r.get(&e.id) {
                    None => State::Off,
                    Some(2) => State::On,
                    Some(_) => State::Partial,
                },
            };
        }
        match (&self.boot, &e.boot) {
            (Some(now), Some(then)) if now == then => State::On,
            (Some(_), Some(_)) => State::Off,
            _ => State::Unknown,
        }
    }
}

// ---------------------------------------------------------------- the list

pub struct Blocker {
    file: PathBuf,
    /// Held while the administrator prompt is open.
    busy: Mutex<()>,
}

const BUSY: &str = "Another change is waiting for the administrator prompt. Answer that one first.";

impl Blocker {
    pub fn new(dir: &Path) -> Self {
        Blocker { file: dir.join("blocked.json"), busy: Mutex::new(()) }
    }

    fn load(&self) -> Saved {
        std::fs::read(&self.file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(&self, saved: &Saved) -> Result<(), String> {
        let tmp = self.file.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            std::fs::write(&tmp, serde_json::to_vec(saved)?)?;
            std::fs::rename(&tmp, &self.file)
        };
        write().map_err(|e| format!("The firewall was changed, but the list couldn't be saved ({e})."))
    }

    pub fn list(&self, guard: Option<&Guard>) -> BlockList {
        let live = Live::read();
        let saved = self.load();
        let orphans = live.rules.as_ref().map_or(0, |r| r.keys().filter(|id| !saved.entries.iter().any(|e| e.id == **id)).count());
        BlockList {
            entries: saved
                .entries
                .into_iter()
                .map(|entry| {
                    let state = live.state(HERE, &entry);
                    let problem = guard.filter(|_| state != State::Off).and_then(|g| entry.plan.ips.iter().find_map(|ip| g.refuse(ip)));
                    Listed { state, problem, entry }
                })
                .collect(),
            verified: live.rules.is_some(),
            survives_restart: HERE == Os::Windows,
            orphans,
        }
    }

    pub fn add(&self, plan: Plan, guard: &Guard) -> Result<(), String> {
        let plan = check(plan, guard)?;
        let _busy = self.busy.try_lock().map_err(|_| BUSY)?;
        self.save(&add(HERE, &self.load(), &Live::read(), plan, crate::util::now_ms(), run_as_admin)?)
    }

    pub fn remove(&self, id: u64) -> Result<(), String> {
        let _busy = self.busy.try_lock().map_err(|_| BUSY)?;
        self.save(&remove(HERE, &self.load(), &Live::read(), id, run_as_admin)?)
    }

    pub fn remove_all(&self) -> Result<(), String> {
        let _busy = self.busy.try_lock().map_err(|_| BUSY)?;
        self.save(&remove_all(HERE, &self.load(), &Live::read(), run_as_admin)?)
    }

    /// Switches everything on the list back on, as after a restart.
    pub fn reapply(&self, guard: &Guard) -> Result<(), String> {
        let _busy = self.busy.try_lock().map_err(|_| BUSY)?;
        self.save(&reapply(HERE, &self.load(), &Live::read(), guard, run_as_admin)?)
    }
}

/// Runs one change and returns the list to save. An error means the firewall
/// is as it was, so the caller keeps the old list.
fn commit(os: Os, saved: &Saved, live: &Live, change: Change, entries: Vec<Entry>, run: impl FnOnce(&str) -> Result<String, RunError>) -> Result<Saved, String> {
    let pf = saved.pf.clone().filter(|p| p.boot.is_some() && p.boot == live.boot);
    let output = run(&build(os, &change, pf.as_ref().map(|p| p.token))?).map_err(RunError::message)?;
    let pf = if change.live.is_empty() {
        None
    } else {
        parse_pf_token(&output).map(|token| PfToken { token, boot: live.boot.clone() }).or(pf)
    };
    Ok(Saved { entries, pf })
}

fn add(os: Os, saved: &Saved, live: &Live, plan: Plan, now: u64, run: impl FnOnce(&str) -> Result<String, RunError>) -> Result<Saved, String> {
    let id = saved.entries.iter().map(|e| e.id + 1).max().unwrap_or(0).max(now);
    let new = Entry { id, plan, since: now, boot: live.boot.clone() };
    // Blocking the same thing again replaces it, with its current addresses.
    let (old, mut entries): (Vec<Entry>, Vec<Entry>) = saved.entries.iter().cloned().partition(|e| e.plan.target == new.plan.target || (new.plan.mac.is_some() && e.plan.mac == new.plan.mac));
    entries.push(new.clone());
    let change = Change {
        add: vec![new],
        remove: old.into_iter().filter(|e| live.state(os, e) != State::Off).collect(),
        live: entries.iter().filter(|e| live.state(os, e) != State::Off || e.id == id).cloned().collect(),
        all: false,
    };
    commit(os, saved, live, change, entries, run)
}

fn remove(os: Os, saved: &Saved, live: &Live, id: u64, run: impl FnOnce(&str) -> Result<String, RunError>) -> Result<Saved, String> {
    let (gone, entries): (Vec<Entry>, Vec<Entry>) = saved.entries.iter().cloned().partition(|e| e.id == id);
    // Already off (after a restart, say), so there is nothing to ask for.
    if gone.iter().all(|e| live.state(os, e) == State::Off) {
        return Ok(Saved { entries, pf: saved.pf.clone() });
    }
    let on = entries.iter().filter(|e| live.state(os, e) != State::Off).cloned().collect();
    commit(os, saved, live, Change { remove: gone, live: on, ..Default::default() }, entries, run)
}

fn remove_all(os: Os, saved: &Saved, live: &Live, run: impl FnOnce(&str) -> Result<String, RunError>) -> Result<Saved, String> {
    let leftovers = live.rules.as_ref().is_some_and(|r| !r.is_empty());
    if !leftovers && saved.entries.iter().all(|e| live.state(os, e) == State::Off) {
        return Ok(Saved::default());
    }
    commit(os, saved, live, Change { all: true, ..Default::default() }, Vec::new(), run)
}

fn reapply(os: Os, saved: &Saved, live: &Live, guard: &Guard, run: impl FnOnce(&str) -> Result<String, RunError>) -> Result<Saved, String> {
    // On another network, one of these may now be the router.
    if let Some(why) = saved.entries.iter().flat_map(|e| &e.plan.ips).find_map(|ip| guard.refuse(ip)) {
        return Err(format!("{why} Take it off the list first."));
    }
    let entries: Vec<Entry> = saved.entries.iter().cloned().map(|e| Entry { boot: live.boot.clone(), ..e }).collect();
    let add = saved.entries.iter().filter(|e| live.state(os, e) != State::On).cloned().collect();
    commit(os, saved, live, Change { add, live: entries.clone(), ..Default::default() }, entries, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn guard() -> Guard {
        Guard {
            router: vec![ip("192.168.0.1"), ip("fd00::1")],
            mine: vec![ip("192.168.0.110")],
            dns: vec![ip("9.9.9.9")],
            subnets: vec![("192.168.0.110".parse().unwrap(), 24)],
        }
    }

    fn entry(id: u64, target: &str, ips: &[&str]) -> Entry {
        let kind = if target.parse::<IpAddr>().is_ok() { Kind::Ip } else { Kind::Site };
        Entry { id, plan: Plan { kind, target: target.into(), label: None, mac: None, ips: ips.iter().map(|s| ip(s)).collect() }, since: id, boot: Some("boot-a".into()) }
    }

    fn live(boot: &str) -> Live {
        Live { boot: Some(boot.into()), rules: None }
    }

    const HOSTILE: &[&str] = &[
        "", ".", "localhost", "a.com; rm -rf /", "a.com && calc", "$(id).com", "`id`.com", "a.com'", "a.com\"", "a.com\nblock all", "a.com|sh",
        "-a.com", "a-.com", "a..com", "a.com}", "a.com' -Action Allow", "%COMSPEC%.com", "a b.com", "a.com\\", "a.com,0.0.0.0/0", "0.0.0.0/0", "*.com",
        "any.*", "b\u{fc}cher.de", "a_b.com", "a.com\0", "a.com#", "@x.com", "127.1", "0x7f.0x1", "2130706433", "a.com:443", "::1%lo", "<b>.com",
    ];

    #[test]
    fn hostile_names_are_refused_before_any_lookup() {
        for s in HOSTILE {
            assert_eq!(clean_hostname(s), None, "{s:?}");
            assert!(plan(s, None, &guard(), |n| panic!("looked up {n:?}")).is_err(), "{s:?}");
            // The same through a plan sent back by the window.
            let p = Plan { kind: Kind::Site, target: s.to_string(), label: None, mac: None, ips: vec![ip("203.0.113.5")] };
            assert!(check(p, &guard()).is_err(), "{s:?}");
        }
        assert_eq!(clean_hostname("WWW.Example.com."), Some("www.example.com".into()));
        assert_eq!(clean_hostname("xn--bcher-kva.example"), Some("xn--bcher-kva.example".into()));
        assert_eq!(clean_hostname(&format!("{}.com", "a".repeat(64))), None);
        assert_eq!(clean_hostname(&format!("{}com", "abcdefg.".repeat(32))), None);
    }

    #[test]
    fn hostile_addresses_never_parse() {
        for ips in [r#"["1.2.3.4; reboot"]"#, r#"["0.0.0.0/0"]"#, r#"["1.2.3.4' }"]"#, r#"["any"]"#, r#"[1]"#] {
            let json = format!(r#"{{"kind":"ip","target":"x","label":null,"mac":null,"ips":{ips}}}"#);
            assert!(serde_json::from_str::<Plan>(&json).is_err(), "{ips}");
        }
        // The target of an address or device is rewritten from the address.
        let p = Plan { kind: Kind::Device, target: "x'; reboot".into(), label: Some("TV\n'; reboot; \"".into()), mac: Some("$(id)".into()), ips: vec![ip("192.168.0.20")] };
        let p = check(p, &guard()).unwrap();
        assert_eq!((p.target.as_str(), p.mac), ("192.168.0.20", None));
    }

    /// A device can call itself anything; that must never reach a command.
    #[test]
    fn device_names_never_reach_a_command() {
        let plan = Plan { kind: Kind::Device, target: "192.168.0.20".into(), label: Some("EVIL'; reboot; \"$(id)`".into()), mac: Some("02:00:00:00:00:01".into()), ips: vec![ip("192.168.0.20")] };
        let e = Entry { id: 7, plan, since: 0, boot: None };
        for os in [Os::Mac, Os::Windows, Os::Linux] {
            let c = Change { add: vec![e.clone()], remove: vec![e.clone()], live: vec![e.clone()], all: false };
            let s = build(os, &c, Some(5)).unwrap();
            assert!(!s.contains("EVIL") && !s.contains("reboot") && !s.contains("02:00"), "{s}");
            assert!(s.contains("192.168.0.20"));
        }
    }

    #[test]
    fn protected_addresses_are_refused() {
        let g = guard();
        for (addr, why) in [
            ("192.168.0.1", "router"), ("fd00::1", "router"), ("::ffff:192.168.0.1", "router"),
            ("192.168.0.110", "this computer"), ("127.0.0.1", "this computer"), ("127.8.8.8", "this computer"), ("::1", "this computer"),
            ("9.9.9.9", "DNS server"),
            ("224.0.0.251", "special"), ("ff02::fb", "special"), ("255.255.255.255", "special"), ("192.168.0.255", "special"), ("192.168.0.0", "special"),
            ("0.0.0.0", "special"), ("0.1.2.3", "special"), ("::", "special"), ("169.254.1.1", "special"), ("fe80::1", "special"), ("250.1.1.1", "special"),
        ] {
            let msg = plan(addr, None, &g, |_| vec![]).unwrap_err();
            assert!(msg.contains(why), "{addr}: {msg}");
        }
        for ok in ["192.168.0.20", "203.0.113.5", "2001:db8::5"] {
            assert_eq!(plan(ok, None, &g, |_| vec![]).unwrap().ips, [ip(ok)]);
        }
        // A site that turns out to be the router, or is already sinkholed by DNS.
        assert!(plan("router.example.com", None, &g, |_| vec![ip("192.168.0.1")]).unwrap_err().contains("router"));
        assert!(plan("ads.example.com", None, &g, |_| vec![ip("0.0.0.0")]).is_err());
    }

    #[test]
    fn a_site_covers_www_and_the_address_it_was_seen_on() {
        let look = |n: &str| match n {
            "example.com" => vec![ip("203.0.113.5"), ip("203.0.113.5"), ip("2001:db8::5")],
            "www.example.com" => vec![ip("203.0.113.6")],
            _ => vec![],
        };
        let p = plan(" https://Example.com/page?x=1 ", Some("203.0.113.9"), &guard(), look).unwrap();
        assert_eq!((p.kind, p.target.as_str()), (Kind::Site, "example.com"));
        assert_eq!(p.ips, ["203.0.113.5", "203.0.113.6", "203.0.113.9", "2001:db8::5"].map(ip));
        // A useless or protected "seen" address is left out, not blocked.
        assert_eq!(plan("example.com", Some("192.168.0.1"), &guard(), look).unwrap().ips.len(), 3);
        assert_eq!(plan("example.com", Some("$(id)"), &guard(), look).unwrap().ips.len(), 3);
        assert!(plan("nothing.example.com", None, &guard(), look).unwrap_err().contains("Couldn't find"));
        let many = |_: &str| (0..=MAX_IPS as u8).map(|n| IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))).collect();
        assert!(plan("example.com", None, &guard(), many).unwrap_err().contains("too many"));
    }

    #[test]
    fn nftables_replaces_only_its_own_table() {
        let ips = ["203.0.113.5", "203.0.113.6", "2001:db8::5"].map(ip).into();
        assert_eq!(
            nft_script(&ips),
            "table inet netwatch\ndelete table inet netwatch\ntable inet netwatch {\n  set blocked4 { type ipv4_addr; elements = { 203.0.113.5, 203.0.113.6 }; }\n  set blocked6 { type ipv6_addr; elements = { 2001:db8::5 }; }\n  chain output {\n    type filter hook output priority -10; policy accept;\n    ip daddr @blocked4 drop\n    ip6 daddr @blocked6 drop\n  }\n  chain input {\n    type filter hook input priority -10; policy accept;\n    ip saddr @blocked4 drop\n    ip6 saddr @blocked6 drop\n  }\n}\n"
        );
        let v4 = nft_script(&[ip("203.0.113.5")].into());
        assert!(!v4.contains("blocked6") && !v4.contains("flush"));
        assert_eq!(nft_script(&BTreeSet::new()), "table inet netwatch\ndelete table inet netwatch\n");
    }

    #[test]
    fn pf_loads_only_its_own_anchor() {
        let ips: BTreeSet<IpAddr> = ["203.0.113.5", "2001:db8::5"].map(ip).into();
        let s = pf_command(&ips, None);
        assert_eq!(
            s,
            "/sbin/pfctl -s rules 2>/dev/null | grep -q '^anchor .com.apple/[*]' || exit 3; /sbin/pfctl -E 2>&1 || exit 1; { echo 'block drop quick inet from any to 203.0.113.5'; echo 'block drop quick inet from 203.0.113.5 to any'; echo 'block drop quick inet6 from any to 2001:db8::5'; echo 'block drop quick inet6 from 2001:db8::5 to any'; } | /sbin/pfctl -a com.apple/netwatch -f - || exit 1; /sbin/pfctl -k 203.0.113.5 || true; /sbin/pfctl -k 0.0.0.0/0 -k 203.0.113.5 || true; /sbin/pfctl -k 2001:db8::5 || true; /sbin/pfctl -k ::/0 -k 2001:db8::5 || true"
        );
        assert!(pf_command(&ips, Some(9)).contains("{ /sbin/pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' || /sbin/pfctl -E 2>&1; } || exit 1"));
        assert_eq!(pf_command(&BTreeSet::new(), Some(42)), "/sbin/pfctl -a com.apple/netwatch -F rules || exit 1; /sbin/pfctl -X 42 || true");
        assert_eq!(pf_command(&BTreeSet::new(), None), "/sbin/pfctl -a com.apple/netwatch -F rules || exit 1");
        assert_eq!(pf_applescript("true"), "do shell script \"true\" with administrator privileges with prompt \"NetWatch wants to change which addresses this Mac blocks.\"");
        // Nothing that could end the AppleScript string early.
        for s in [pf_command(&ips, Some(9)), pf_command(&BTreeSet::new(), Some(9))] {
            assert!(!s.contains(['"', '\\', '\n']), "{s}");
        }
    }

    /// The shell must accept what macOS would run. It is only parsed here.
    #[cfg(unix)]
    #[test]
    fn the_mac_command_is_valid_shell() {
        let ips: BTreeSet<IpAddr> = ["203.0.113.5", "2001:db8::5"].map(ip).into();
        for s in [pf_command(&ips, None), pf_command(&ips, Some(9)), pf_command(&BTreeSet::new(), Some(9))] {
            let ok = std::process::Command::new("/bin/sh").args(["-n", "-c", &s]).status().unwrap().success();
            assert!(ok, "{s}");
        }
    }

    #[test]
    fn reads_the_pf_token_and_errors() {
        assert_eq!(parse_pf_token("pf enabled\rToken : 12345678901234567890\r"), Some(12345678901234567890));
        assert_eq!(parse_pf_token("pfctl: pf already enabled\nToken : 77"), Some(77));
        assert_eq!(parse_pf_token(""), None);
        assert_eq!(parse_pf_token("Token : x; reboot"), None);
        assert_eq!(osascript_error("0:12: execution error: User canceled. (-128)\n"), RunError::Cancelled);
        assert!(matches!(osascript_error("execution error: The command exited with a non-zero status. (3)"), RunError::Failed(w) if w.contains("replaced")));
        assert!(matches!(osascript_error("execution error: pfctl: syntax error (1)"), RunError::Failed(w) if w.contains("syntax error")));
        assert_eq!(pkexec_error(Some(126), ""), RunError::Cancelled);
        assert!(matches!(pkexec_error(Some(127), ""), RunError::Failed(w) if w.contains("polkit")));
        assert!(matches!(pkexec_error(Some(1), "Error: x"), RunError::Failed(w) if w.contains("Error: x")));
    }

    #[test]
    fn windows_rules_carry_the_prefix_and_both_directions() {
        let s = windows_script(&[entry(12, "example.com", &["203.0.113.5", "2001:db8::5"])], &[entry(11, "203.0.113.9", &["203.0.113.9"])]);
        assert_eq!(
            s,
            "$ErrorActionPreference='Stop'; Remove-NetFirewallRule -Name 'NetWatch-12-out','NetWatch-12-in' -ErrorAction SilentlyContinue; try { $a=@('203.0.113.5','2001:db8::5'); New-NetFirewallRule -Name 'NetWatch-12-out' -DisplayName 'NetWatch: example.com' -Group 'NetWatch' -Direction Outbound -Action Block -RemoteAddress $a | Out-Null; New-NetFirewallRule -Name 'NetWatch-12-in' -DisplayName 'NetWatch: example.com' -Group 'NetWatch' -Direction Inbound -Action Block -RemoteAddress $a | Out-Null; Remove-NetFirewallRule -Name 'NetWatch-11-out','NetWatch-11-in' -ErrorAction SilentlyContinue; if (Get-NetFirewallRule -Name 'NetWatch-11-out','NetWatch-11-in' -ErrorAction SilentlyContinue) { throw 'left' }; exit 0 } catch { Remove-NetFirewallRule -Name 'NetWatch-12-out','NetWatch-12-in' -ErrorAction SilentlyContinue; exit 1 }"
        );
        assert!(!s.contains('"') && !WINDOWS_REMOVE_ALL.contains('"'));
        // The longest site there can be still fits ShellExecute's limit.
        let ips: Vec<String> = (0..MAX_IPS).map(|n| format!("2001:db8:1111:2222:3333:4444:5555:{:x}", 0x1000 + n)).collect();
        let e = |id| entry(id, &"abcdefg.".repeat(31), &ips.iter().map(String::as_str).collect::<Vec<_>>());
        let one = Change { add: vec![e(1_798_000_000_000)], remove: vec![e(1_798_000_000_001)], ..Default::default() };
        build(Os::Windows, &one, None).unwrap();
        // Several at once might not; that is refused, not cut short.
        let two = Change { add: vec![e(1), e(2)], ..Default::default() };
        assert!(build(Os::Windows, &two, None).is_err());
    }

    #[test]
    fn reads_the_real_state_on_windows() {
        let v = |name: &str, data: &str| (name.to_string(), "REG_SZ".to_string(), data.to_string());
        let on = "v2.32|Action=Block|Active=TRUE|Dir=Out|RA4=203.0.113.5|Name=NetWatch: example.com|EmbedCtxt=NetWatch|";
        let rules = windows_rules(&[
            v("NetWatch-1-out", on), v("NetWatch-1-in", on),
            v("NetWatch-2-out", on), v("NetWatch-2-in", &on.replace("TRUE", "FALSE")),
            v("NetWatch-9-out", on), v("NetWatch-x-out", on), v("CoreNet-DNS-Out-UDP", on),
        ]);
        let l = Live { boot: None, rules: Some(rules) };
        let state = |id| l.state(Os::Windows, &entry(id, "203.0.113.5", &["203.0.113.5"]));
        assert_eq!([state(1), state(2), state(3)], [State::On, State::Partial, State::Off]);
        assert_eq!(l.rules.as_ref().unwrap().len(), 3);
        assert_eq!(Live { boot: None, rules: None }.state(Os::Windows, &entry(1, "203.0.113.5", &["203.0.113.5"])), State::Unknown);
    }

    #[test]
    fn a_cancelled_or_failed_change_records_nothing() {
        let saved = Saved { entries: vec![entry(1, "203.0.113.1", &["203.0.113.1"])], pf: None };
        let p = entry(0, "example.com", &["203.0.113.5"]).plan;
        let l = live("boot-a");
        for os in [Os::Mac, Os::Linux] {
            assert!(add(os, &saved, &l, p.clone(), 5, |_| Err(RunError::Cancelled)).unwrap_err().contains("cancelled"));
            assert!(remove(os, &saved, &l, 1, |_| Err(RunError::Failed("x".into()))).unwrap_err().contains("wasn't changed"));
            assert!(remove_all(os, &saved, &l, |_| Err(RunError::Cancelled)).is_err());
        }
        // The caller saves only an Ok, so the file is never touched on an error.
    }

    #[test]
    fn blocking_adds_replaces_and_removes() {
        let l = live("boot-a");
        let one = add(Os::Linux, &Saved::default(), &l, entry(0, "example.com", &["203.0.113.5"]).plan, 10, |s| {
            assert!(s.contains("203.0.113.5"));
            Ok(String::new())
        })
        .unwrap();
        let two = add(Os::Linux, &one, &l, entry(0, "203.0.113.7", &["203.0.113.7"]).plan, 10, |s| {
            assert!(s.contains("203.0.113.5, 203.0.113.7"));
            Ok(String::new())
        })
        .unwrap();
        assert_eq!(two.entries.iter().map(|e| e.id).collect::<Vec<_>>(), [10, 11]);
        // Blocking the site again swaps its addresses.
        let again = add(Os::Linux, &two, &l, entry(0, "example.com", &["203.0.113.6"]).plan, 20, |s| {
            assert!(!s.contains("203.0.113.5") && s.contains("203.0.113.6, 203.0.113.7"));
            Ok(String::new())
        })
        .unwrap();
        assert_eq!(again.entries.len(), 2);
        let less = remove(Os::Linux, &again, &l, 11, |s| {
            assert!(s.contains("203.0.113.6") && !s.contains("203.0.113.7"));
            Ok(String::new())
        })
        .unwrap();
        let none = remove(Os::Linux, &less, &l, 20, |s| {
            assert_eq!(s, nft_script(&BTreeSet::new()));
            Ok(String::new())
        })
        .unwrap();
        assert_eq!(none, Saved::default());
    }

    #[test]
    fn after_a_restart_blocks_are_off_until_reapplied() {
        let saved = Saved { entries: vec![entry(1, "203.0.113.1", &["203.0.113.1"]), entry(2, "203.0.113.2", &["203.0.113.2"])], pf: Some(PfToken { token: 5, boot: Some("boot-a".into()) }) };
        let l = live("boot-b");
        assert_eq!(l.state(Os::Mac, &saved.entries[0]), State::Off);
        // Taking an entry that is off from the list needs no prompt.
        assert_eq!(remove(Os::Mac, &saved, &l, 1, |_| panic!("asked")).unwrap().entries.len(), 1);
        assert_eq!(remove_all(Os::Mac, &saved, &l, |_| panic!("asked")).unwrap(), Saved::default());
        // A new block doesn't quietly bring back the others, nor use the old token.
        let p = entry(0, "203.0.113.3", &["203.0.113.3"]).plan;
        let more = add(Os::Mac, &saved, &l, p, 9, |s| {
            assert!(s.contains("203.0.113.3") && !s.contains("203.0.113.1") && !s.contains("-s info"));
            Ok("pf enabled\rToken : 8".into())
        })
        .unwrap();
        assert_eq!(more.pf, Some(PfToken { token: 8, boot: Some("boot-b".into()) }));
        let all = reapply(Os::Mac, &more, &l, &guard(), |s| {
            assert!(s.contains("203.0.113.1") && s.contains("203.0.113.3"));
            Ok(String::new())
        })
        .unwrap();
        assert!(all.entries.iter().all(|e| l.state(Os::Mac, e) == State::On));
        assert_eq!(all.pf, more.pf);
        // On a network where one of them is the router, it refuses.
        let moved = Guard { router: vec![ip("203.0.113.2")], ..guard() };
        assert!(reapply(Os::Mac, &saved, &l, &moved, |_| panic!("asked")).unwrap_err().contains("router"));
    }

    #[test]
    fn unblock_everything_on_windows_also_clears_unlisted_rules() {
        let l = Live { boot: None, rules: Some([(99, 2)].into()) };
        let s = remove_all(Os::Windows, &Saved::default(), &l, |s| {
            assert_eq!(s, WINDOWS_REMOVE_ALL);
            Ok(String::new())
        });
        assert_eq!(s.unwrap(), Saved::default());
        let l = Live { boot: None, rules: Some(HashMap::new()) };
        assert!(remove_all(Os::Windows, &Saved::default(), &l, |_| panic!("asked")).is_ok());
    }

    #[test]
    fn the_saved_list_survives_a_round_trip() {
        let saved = Saved { entries: vec![entry(1, "example.com", &["203.0.113.1", "2001:db8::1"])], pf: None };
        let json = serde_json::to_string(&saved).unwrap();
        assert_eq!(serde_json::from_str::<Saved>(&json).unwrap(), saved);
        assert_eq!(serde_json::from_str::<Saved>("{}").unwrap(), Saved::default());
        assert_eq!(parse_resolv_conf("# x\nnameserver 192.168.0.1\nnameserver fe80::1%eth0\nsearch home\nnameserver 2001:db8::53\n"), [ip("192.168.0.1"), ip("2001:db8::53")]);
    }

    /// Changes the real firewall, so it only runs where that was asked for:
    /// on the disposable build machines, which have administrator rights.
    #[test]
    #[ignore]
    fn the_real_firewall_blocks_and_unblocks() {
        if std::env::var_os("NETWATCH_REAL_FIREWALL").is_none() {
            return;
        }
        // The app's own runner on Windows; elsewhere sudo stands in for the prompt.
        #[cfg(windows)]
        let run = run_as_admin;
        #[cfg(not(windows))]
        let run = |script: &str| -> Result<String, RunError> {
            use std::io::Write;
            use std::process::{Command, Stdio};
            let mut cmd = Command::new("sudo");
            if HERE == Os::Mac {
                cmd.args(["/bin/sh", "-c", script]);
            } else {
                cmd.args(["nft", "-f", "-"]);
            }
            let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            if HERE != Os::Mac {
                child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
            }
            drop(child.stdin.take());
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            if out.status.success() { Ok(text) } else { Err(RunError::Failed(format!("{:?} {text} {}", out.status, String::from_utf8_lossy(&out.stderr)))) }
        };
        let reach = |a: &str| (0..3).any(|_| std::net::TcpStream::connect_timeout(&format!("{a}:443").parse().unwrap(), std::time::Duration::from_secs(3)).is_ok());
        let (target, other) = ("1.0.0.1", "8.8.8.8");
        assert!(reach(target) && reach(other), "this machine needs internet access");
        let plan = |a: &str| entry(0, a, &[a]).plan;
        let one = add(HERE, &Saved::default(), &Live::read(), plan(target), 10, run).unwrap();
        assert!(!reach(target), "still reachable while blocked");
        assert!(reach(other), "something else was blocked too");
        assert_eq!(Live::read().state(HERE, &one.entries[0]), State::On);
        assert_eq!(one.pf.is_some(), HERE == Os::Mac);
        // A second block, then only the first is taken off.
        let two = add(HERE, &one, &Live::read(), plan("203.0.113.9"), 20, run).unwrap();
        let left = remove(HERE, &two, &Live::read(), two.entries[0].id, run).unwrap();
        assert!(reach(target), "still blocked after unblocking");
        assert_eq!(left.entries.len(), 1);
        let none = remove_all(HERE, &left, &Live::read(), run).unwrap();
        assert!(none.entries.is_empty() && reach(target) && reach(other));
        assert!(Live::read().rules.is_none_or(|r| r.is_empty()));
    }
}
