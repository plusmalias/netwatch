//! Windows readers for the details macOS gets from its own tools: Wi-Fi from
//! the Native Wifi API, the firewall, DHCP lease and startup items from the
//! registry, and paired Bluetooth devices from Plug and Play. None of them
//! needs administrator rights. Ping and the neighbour (ARP) table come from the
//! IP Helper API. The registry is read rather than `netsh`,
//! whose output is translated. Parsers are compiled for tests on every system.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::audit::{LaunchParsed, ScannedItem};
use crate::bluetooth::{BtInfo, PairedDevice};
use crate::discovery::{ArpEntry, NeighbourState};
use crate::net::Lease;
use crate::wifi::FirewallInfo;
use std::net::Ipv4Addr;

fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = crate::util::quiet_command(program).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The values of one registry key, as `(name, type, data)`.
fn reg(key: &str) -> Option<Vec<(String, String, String)>> {
    run("reg", &["query", key]).map(|t| parse_reg(&t))
}

/// `    EnableFirewall    REG_DWORD    0x1`. Names may contain spaces, so the
/// type is the anchor.
fn parse_reg(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .filter(|l| l.starts_with("    "))
        .filter_map(|l| {
            let at = l.find("    REG_")?;
            let (kind, data) = l[at + 4..].split_once("    ").unwrap_or((&l[at + 4..], ""));
            Some((l[..at].trim().to_string(), kind.trim().to_string(), data.trim().to_string()))
        })
        .collect()
}

type Values = [(String, String, String)];

fn text(values: &Values, name: &str) -> Option<String> {
    values.iter().find(|v| v.0.eq_ignore_ascii_case(name)).map(|v| v.2.clone()).filter(|d| !d.is_empty())
}

fn number(values: &Values, name: &str) -> Option<u64> {
    u64::from_str_radix(text(values, name)?.trim_start_matches("0x"), 16).ok()
}

// ---------------------------------------------------------------- firewall

const FIREWALL: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

pub fn firewall() -> Option<FirewallInfo> {
    let profiles: Vec<_> = ["StandardProfile", "PublicProfile"].iter().filter_map(|p| reg(&format!(r"{FIREWALL}\{p}"))).collect();
    firewall_from(&profiles)
}

/// Every firewall rule, as `block.rs` reads them.
pub fn firewall_rules() -> Option<Vec<(String, String, String)>> {
    reg(&format!(r"{FIREWALL}\FirewallRules"))
}

/// On only if it's on for both private and public networks.
fn firewall_from(profiles: &[Vec<(String, String, String)>]) -> Option<FirewallInfo> {
    let states: Vec<bool> = profiles.iter().filter_map(|p| number(p, "EnableFirewall")).map(|v| v == 1).collect();
    if states.is_empty() {
        return None;
    }
    let enabled = states.iter().all(|s| *s);
    Some(FirewallInfo {
        enabled,
        block_all: profiles.iter().all(|p| number(p, "DoNotAllowExceptions") == Some(1)),
        // Windows drops probes to closed ports by default.
        stealth: enabled && profiles.iter().all(|p| number(p, "DisableStealthMode") != Some(1)),
    })
}

// ---------------------------------------------------------------- DHCP lease

/// `interface` is the adapter's GUID, which is how the registry names it too.
pub fn dhcp_lease(interface: &str) -> Option<Lease> {
    let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{interface}");
    lease_from(&reg(&key)?)
}

fn lease_from(v: &Values) -> Option<Lease> {
    if number(v, "EnableDHCP") != Some(1) {
        return None;
    }
    let lease = Lease {
        server: text(v, "DhcpServer").filter(|s| s != "255.255.255.255"),
        lease_s: number(v, "Lease"),
        domain: text(v, "DhcpDomain"),
    };
    (lease != Lease::default()).then_some(lease)
}

// ---------------------------------------------------------------- startup items

const RUN_KEYS: [(&str, &str); 3] = [
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "your login items"),
    (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "all users' login items"),
    (r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "all users' login items"),
];

/// The `Run` registry keys and both Startup folders.
pub fn startup_items() -> Vec<ScannedItem> {
    let mut out: Vec<ScannedItem> = RUN_KEYS.iter().flat_map(|(key, scope)| run_items(&reg(key).unwrap_or_default(), key, scope)).collect();
    let folder = |base: &str| std::env::var_os(base).map(|b| std::path::PathBuf::from(b).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    for (dir, scope) in [(folder("APPDATA"), "your login items"), (folder("ProgramData"), "all users' login items")] {
        for e in dir.and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten() {
            let label = e.file_name().to_string_lossy().into_owned();
            if label.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = e.path().display().to_string();
            // A shortcut runs what it points at.
            let (program, args) = std::fs::read(e.path()).ok().filter(|_| label.to_ascii_lowercase().ends_with(".lnk")).and_then(|b| parse_lnk(&b)).unwrap_or_else(|| (path.clone(), Vec::new()));
            out.push(ScannedItem {
                parsed: LaunchParsed { label, program: Some(program), args, run_at_load: true },
                path,
                scope,
            });
        }
    }
    out
}

fn run_items(values: &Values, key: &str, scope: &'static str) -> Vec<ScannedItem> {
    values
        .iter()
        .filter(|(name, _, data)| !name.eq_ignore_ascii_case("NetWatch") && !data.is_empty())
        .map(|(name, _, data)| {
            let (program, args) = split_command(data);
            ScannedItem {
                path: format!(r"{key}\{name}"),
                scope,
                parsed: LaunchParsed { label: name.clone(), program: Some(program), args, run_at_load: true },
            }
        })
        .collect()
}

/// `"C:\Program Files\X\x.exe" --tray` → the program and its arguments. An
/// unquoted path may contain spaces, so it runs up to `.exe`.
fn split_command(cmd: &str) -> (String, Vec<String>) {
    let (program, rest) = if let Some(q) = cmd.strip_prefix('"') {
        q.split_once('"').unwrap_or((q, ""))
    } else if let Some(i) = cmd.to_ascii_lowercase().find(".exe") {
        cmd.split_at(i + 4)
    } else {
        cmd.split_once(' ').unwrap_or((cmd, ""))
    };
    (program.to_string(), rest.split_whitespace().map(|a| a.trim_matches('"').to_string()).collect())
}

/// The program and arguments a shortcut (`.lnk`) runs. `None` for one without
/// a local path, such as a Store app's.
fn parse_lnk(b: &[u8]) -> Option<(String, Vec<String>)> {
    let u16_at = |i: usize| Some(u16::from_le_bytes(b.get(i..i.checked_add(2)?)?.try_into().ok()?) as usize);
    let u32_at = |i: usize| Some(u32::from_le_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?) as usize);
    let wide = |b: &[u8]| String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
    if u32_at(0)? != 0x4c {
        return None;
    }
    let flags = u32_at(0x14)?;
    let mut at = 0x4c;
    if flags & 0x1 != 0 {
        at += 2 + u16_at(at)?; // the target as a list of shell items
    }
    if flags & 0x2 == 0 || u32_at(at + 8)? & 1 == 0 {
        return None;
    }
    let info = b.get(at..at.checked_add(u32_at(at)?)?)?;
    let ansi = |field: usize| {
        let s = info.get(u32_at(at + field)?..)?;
        Some(String::from_utf8_lossy(&s[..s.iter().position(|c| *c == 0)?]).into_owned())
    };
    let unicode = |field: usize| {
        let s = info.get(u32_at(at + field)?..)?;
        Some(wide(&s[..s.chunks_exact(2).position(|c| c == [0, 0])? * 2]))
    };
    // The path comes in two halves; long headers also hold it as Unicode.
    let target = if u32_at(at + 4)? >= 0x24 { unicode(28)? + &unicode(32)? } else { ansi(16)? + &ansi(24)? };
    at += info.len();
    // Name, relative path and working folder come before the arguments.
    let mut args = String::new();
    for flag in [0x4, 0x8, 0x10, 0x20] {
        if flags & flag == 0 {
            continue;
        }
        let bytes = u16_at(at)? * if flags & 0x80 != 0 { 2 } else { 1 };
        let text = b.get(at + 2..at + 2 + bytes)?;
        at += 2 + bytes;
        if flag == 0x20 {
            args = if flags & 0x80 != 0 { wide(text) } else { String::from_utf8_lossy(text).into_owned() };
        }
    }
    (!target.is_empty()).then(|| (target, args.split_whitespace().map(|a| a.trim_matches('"').to_string()).collect()))
}

// ---------------------------------------------------------------- Bluetooth

/// Property keys: whether the device is connected, and its battery level.
const PAIRED_SCRIPT: &str = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; \
$c='{83DA6326-97A6-4088-9453-A1923F573B29} 15'; $b='{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2'; \
$d=Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '^(BTHENUM|BTHLE)\\\\DEV_' } | ForEach-Object { \
$p=@{}; Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName $c,$b -ErrorAction SilentlyContinue | ForEach-Object { $p[$_.KeyName]=$_.Data }; \
@{ name=$_.FriendlyName; id=$_.InstanceId; connected=($p[$c] -eq $true); battery=$p[$b] } }; \
ConvertTo-Json -Compress -InputObject @($d)";

pub fn paired_bluetooth() -> Option<BtInfo> {
    parse_paired(&run("powershell", &["-NoProfile", "-NonInteractive", "-Command", PAIRED_SCRIPT])?)
}

fn parse_paired(json: &str) -> Option<BtInfo> {
    let list: Vec<serde_json::Value> = serde_json::from_str(json.trim().trim_start_matches('\u{feff}')).ok()?;
    let mut paired: Vec<PairedDevice> = Vec::new();
    for d in &list {
        // `BTHENUM\DEV_0011223344AA\7&…`: the address follows DEV_.
        let address = d["id"].as_str().and_then(|i| i.split_once("DEV_")).and_then(|(_, r)| r.get(..12)).filter(|h| h.chars().all(|c| c.is_ascii_hexdigit())).map(|h| {
            let h = h.to_lowercase();
            (0..6).map(|i| &h[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":")
        });
        let Some(name) = d["name"].as_str().map(String::from).or_else(|| address.clone()) else { continue };
        let key = format!("paired:{}", address.as_deref().unwrap_or(&name));
        let connected = d["connected"].as_bool().unwrap_or(false);
        let battery: Vec<(String, u8)> = d["battery"].as_u64().map(|b| ("Battery".to_string(), b.min(100) as u8)).into_iter().collect();
        // A device that speaks classic and low-energy Bluetooth is listed twice.
        if let Some(p) = paired.iter_mut().find(|p| p.key == key) {
            p.connected |= connected;
            if p.battery.is_empty() {
                p.battery = battery;
            }
            continue;
        }
        paired.push(PairedDevice { name, address, key, connected, battery, ..Default::default() });
    }
    paired.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| a.name.cmp(&b.name)));
    (!paired.is_empty()).then_some(BtInfo { controller: None, paired })
}

// ---------------------------------------------------------------- Wi-Fi

/// `DOT11_AUTH_ALGORITHM` and whether the cipher is WEP, as the app's labels.
fn auth_label(auth: i32, wep: bool) -> Option<String> {
    Some(
        match auth {
            1 if !wep => "Open (no password)",
            1 | 2 => "WEP",
            3 => "WPA Enterprise",
            4 => "WPA Personal",
            6 => "WPA2 Enterprise",
            7 => "WPA2 Personal",
            8 | 11 => "WPA3 Enterprise",
            9 => "WPA3 Personal",
            10 => "Enhanced Open",
            _ => return None,
        }
        .into(),
    )
}

fn phy_label(phy: i32) -> Option<String> {
    Some(
        match phy {
            4 => "802.11a",
            5 => "802.11b",
            6 => "802.11g",
            7 => "802.11n",
            8 => "802.11ac",
            10 => "802.11ax",
            11 => "802.11be",
            _ => return None,
        }
        .into(),
    )
}

// ---------------------------------------------------------------- ping and neighbours

/// Windows reports whole milliseconds, rounded down. Our own timing fills in
/// the fraction, but is only trusted that far: it includes thread wake-ups.
fn echo_rtt_ms(reported: u32, measured: f32) -> f32 {
    measured.clamp(reported as f32, reported as f32 + 1.0)
}

/// Whether an echo reply says `ip` itself answered: Windows also fills one in
/// for "timed out" and for a router's "destination unreachable".
fn echo_answered(status: u32, from: Ipv4Addr, ip: Ipv4Addr) -> bool {
    status == 0 && from == ip
}

/// `NL_NEIGHBOR_STATE`. `None` for entries without a usable address, and for
/// permanent ones: those are configured or multicast, not devices heard from.
fn neighbour_state(state: i32) -> Option<NeighbourState> {
    match state {
        2 => Some(NeighbourState::Checking), // probe
        3 => Some(NeighbourState::Checking), // delay
        4 => Some(NeighbourState::Stale),
        5 => Some(NeighbourState::Reachable),
        _ => None, // unreachable, incomplete, permanent
    }
}

/// One row of the neighbour table. How long ago the device answered is left
/// out: Microsoft's description of `ReachabilityTime` is too vague to rely on.
fn neighbour(ip: Ipv4Addr, mac: &[u8], state: i32) -> Option<ArpEntry> {
    let state = neighbour_state(state)?;
    let mac = (mac.len() == 6).then(|| mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))?;
    Some(ArpEntry { state: Some(state), ..crate::discovery::entry(&ip.to_string(), &mac)? })
}

#[cfg(windows)]
pub use native::{neighbours, ping_many, wifi};

#[cfg(windows)]
mod native {
    use super::{auth_label, echo_answered, echo_rtt_ms, neighbour, phy_label};
    use crate::discovery::ArpEntry;
    use crate::ping::Reply;
    use crate::wifi::{band_of_mhz, channel_of_mhz, normalize_bssid, Network, WifiInfo};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::net::Ipv4Addr;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::NetworkManagement::WiFi::*;
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

    /// Enough to ping a /24 in one go. Each thread mostly waits.
    const PING_THREADS: usize = 256;
    const PING_STACK: usize = 256 * 1024;
    const PING_DATA: &[u8; 8] = b"NetWatch";

    /// A handle for sending pings, closed on drop. Needs no special rights.
    struct Icmp(HANDLE);
    impl Drop for Icmp {
        fn drop(&mut self) {
            unsafe { IcmpCloseHandle(self.0) };
        }
    }

    impl Icmp {
        fn open() -> std::io::Result<Icmp> {
            let h = unsafe { IcmpCreateFile() };
            if h == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Icmp(h))
        }

        /// Sends one ping and waits for the answer.
        fn echo(&self, ip: Ipv4Addr, timeout: Duration) -> Option<Reply> {
            // Room for the reply, our data, an 8-byte ICMP error and the
            // 16-byte status block Windows keeps at the end. `u64` aligns it.
            let mut buf = [0u64; 32];
            const { assert!(size_of::<ICMP_ECHO_REPLY>() + PING_DATA.len() + 8 + 16 <= 32 * 8) };
            let sent = Instant::now();
            // SAFETY: the handle is open, both buffers outlive this blocking
            // call, and their real sizes are passed.
            let n = unsafe {
                IcmpSendEcho(
                    self.0,
                    u32::from_ne_bytes(ip.octets()),
                    PING_DATA.as_ptr().cast(),
                    PING_DATA.len() as u16,
                    null(),
                    buf.as_mut_ptr().cast(),
                    size_of_val(&buf) as u32,
                    timeout.as_millis().max(1) as u32,
                )
            };
            let measured = sent.elapsed().as_secs_f32() * 1000.0;
            if n == 0 {
                return None;
            }
            // SAFETY: at least one reply was written, and the buffer is aligned
            // and big enough for it. Its pointers aren't followed.
            let r = unsafe { &*buf.as_ptr().cast::<ICMP_ECHO_REPLY>() };
            echo_answered(r.Status, Ipv4Addr::from(r.Address.to_ne_bytes()), ip)
                .then(|| Reply { rtt_ms: echo_rtt_ms(r.RoundTripTime, measured), ttl: Some(r.Options.Ttl) })
        }
    }

    /// Two tries, the second starting halfway through `timeout`.
    fn ping_twice(icmp: &Icmp, ip: Ipv4Addr, timeout: Duration) -> Option<Reply> {
        let start = Instant::now();
        icmp.echo(ip, timeout / 2).or_else(|| {
            // "Unreachable" can come back at once; give the device time to wake.
            std::thread::sleep((timeout / 2).saturating_sub(start.elapsed()));
            icmp.echo(ip, timeout.saturating_sub(start.elapsed()))
        })
    }

    /// Pings every address. An error means Windows won't let us ping at all.
    pub fn ping_many(ips: &[Ipv4Addr], timeout: Duration) -> std::io::Result<HashMap<Ipv4Addr, Reply>> {
        let first = Icmp::open()?;
        let next = AtomicUsize::new(0);
        let out = Mutex::new(HashMap::new());
        let work = |icmp: &Icmp| {
            while let Some(&ip) = ips.get(next.fetch_add(1, Ordering::Relaxed)) {
                if let Some(r) = ping_twice(icmp, ip, timeout) {
                    out.lock().unwrap().insert(ip, r);
                }
            }
        };
        std::thread::scope(|s| {
            for _ in 1..ips.len().min(PING_THREADS) {
                let spawned = std::thread::Builder::new().stack_size(PING_STACK).spawn_scoped(s, || {
                    if let Ok(icmp) = Icmp::open() {
                        work(&icmp);
                    }
                });
                // Out of threads: the ones we have finish the list.
                if spawned.is_err() {
                    break;
                }
            }
            work(&first);
        });
        Ok(out.into_inner().unwrap())
    }

    /// Memory from the IP Helper API, freed on drop.
    struct Table(*mut MIB_IPNET_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FreeMibTable(self.0 as *const c_void) };
            }
        }
    }

    /// The IPv4 neighbours of the adapter with this GUID.
    pub fn neighbours(interface: &str) -> Vec<ArpEntry> {
        let mut out = Vec::new();
        // SAFETY: the table is read only after success and up to its own count,
        // and the address union only as IPv4 when it says it is.
        unsafe {
            let mut table = Table(null_mut());
            if GetIpNetTable2(AF_INET, &mut table.0) != 0 || table.0.is_null() {
                return out;
            }
            let first = std::ptr::addr_of!((*table.0).Table) as *const MIB_IPNET_ROW2;
            let mut ours: HashMap<u32, bool> = HashMap::new();
            for i in 0..(*table.0).NumEntries as usize {
                let row = &*first.add(i);
                let on_ours = *ours.entry(row.InterfaceIndex).or_insert_with(|| {
                    let mut guid: GUID = std::mem::zeroed();
                    ConvertInterfaceLuidToGuid(&row.InterfaceLuid, &mut guid) == 0 && guid_text(&guid).eq_ignore_ascii_case(interface)
                });
                if !on_ours || row.Address.si_family != AF_INET {
                    continue;
                }
                let ip = Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                let len = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
                out.extend(neighbour(ip, &row.PhysicalAddress[..len], row.State));
            }
        }
        out
    }

    /// An open Native Wifi session, closed on drop.
    struct Session(HANDLE);
    impl Drop for Session {
        fn drop(&mut self) {
            unsafe { WlanCloseHandle(self.0, null()) };
        }
    }

    /// Memory the API allocated for us, freed on drop.
    struct Owned<T>(*mut T);
    impl<T> Drop for Owned<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WlanFreeMemory(self.0 as *const c_void) };
            }
        }
    }

    fn guid_text(g: &GUID) -> String {
        let d = g.data4;
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }

    fn ssid_text(s: &DOT11_SSID) -> Option<String> {
        let n = (s.uSSIDLength as usize).min(32);
        Some(String::from_utf8_lossy(&s.ucSSID[..n]).into_owned()).filter(|s| !s.is_empty())
    }

    fn mac_text(m: &[u8; 6]) -> Option<String> {
        normalize_bssid(&m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
    }

    fn is_wep(cipher: i32) -> bool {
        [DOT11_CIPHER_ALGO_WEP, DOT11_CIPHER_ALGO_WEP40, DOT11_CIPHER_ALGO_WEP104].contains(&cipher)
    }

    /// The Wi-Fi connection of the adapter with this GUID. `None` when it isn't
    /// a connected Wi-Fi adapter, or Windows withholds the details (since
    /// Windows 11 24H2 they need location access).
    pub fn wifi(interface: &str) -> Option<WifiInfo> {
        // wlanapi.dll is delay-loaded (see build.rs): Windows Server lacks it
        // unless the Wireless LAN feature is installed.
        let dll: Vec<u16> = "wlanapi.dll\0".encode_utf16().collect();
        if unsafe { LoadLibraryW(dll.as_ptr()) }.is_null() {
            return None;
        }
        // SAFETY: every pointer passed is valid for the call, results are checked
        // before use, and lists are read only up to the count the API returned.
        unsafe {
            let mut version = 0;
            let mut handle: HANDLE = null_mut();
            if WlanOpenHandle(2, null(), &mut version, &mut handle) != 0 {
                return None;
            }
            let s = Session(handle);

            let mut list = Owned::<WLAN_INTERFACE_INFO_LIST>(null_mut());
            if WlanEnumInterfaces(s.0, null(), &mut list.0) != 0 || list.0.is_null() {
                return None;
            }
            let first = std::ptr::addr_of!((*list.0).InterfaceInfo) as *const WLAN_INTERFACE_INFO;
            let guid = (0..(*list.0).dwNumberOfItems as usize)
                .map(|i| (*first.add(i)).InterfaceGuid)
                .find(|g| guid_text(g).eq_ignore_ascii_case(interface))?;

            let mut size = 0;
            let mut conn = Owned::<c_void>(null_mut());
            if WlanQueryInterface(s.0, &guid, wlan_intf_opcode_current_connection, null(), &mut size, &mut conn.0, null_mut()) != 0
                || conn.0.is_null()
                || (size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>()
            {
                return None;
            }
            let c = &*(conn.0 as *const WLAN_CONNECTION_ATTRIBUTES);
            if c.isState != wlan_interface_state_connected {
                return None;
            }
            let a = &c.wlanAssociationAttributes;
            let sec = &c.wlanSecurityAttributes;
            let mut current = Network {
                ssid: ssid_text(&a.dot11Ssid),
                bssid: mac_text(&a.dot11Bssid),
                phy: phy_label(a.dot11PhyType),
                security: auth_label(sec.dot11AuthAlgorithm, is_wep(sec.dot11CipherAlgorithm)),
                // 0-100, which Windows makes from -100 to -50 dBm.
                rssi: Some(a.wlanSignalQuality.min(100) as i32 / 2 - 100),
                ..Default::default()
            };

            // The access point list has no security, so take it from the network list.
            let mut security: HashMap<String, String> = HashMap::new();
            let mut nets = Owned::<WLAN_AVAILABLE_NETWORK_LIST>(null_mut());
            if WlanGetAvailableNetworkList(s.0, &guid, 0, null(), &mut nets.0) == 0 && !nets.0.is_null() {
                let first = std::ptr::addr_of!((*nets.0).Network) as *const WLAN_AVAILABLE_NETWORK;
                for i in 0..(*nets.0).dwNumberOfItems as usize {
                    let n = &*first.add(i);
                    if let (Some(name), Some(label)) = (ssid_text(&n.dot11Ssid), auth_label(n.dot11DefaultAuthAlgorithm, is_wep(n.dot11DefaultCipherAlgorithm))) {
                        security.insert(name, label);
                    }
                }
            }

            let mut nearby = Vec::new();
            let mut bss = Owned::<WLAN_BSS_LIST>(null_mut());
            if WlanGetNetworkBssList(s.0, &guid, null(), dot11_BSS_type_any, 0, null(), &mut bss.0) == 0 && !bss.0.is_null() {
                let first = std::ptr::addr_of!((*bss.0).wlanBssEntries) as *const WLAN_BSS_ENTRY;
                for i in 0..(*bss.0).dwNumberOfItems as usize {
                    let e = &*first.add(i);
                    let mhz = e.ulChCenterFrequency / 1000;
                    let ssid = ssid_text(&e.dot11Ssid);
                    let n = Network {
                        bssid: mac_text(&e.dot11Bssid),
                        channel: channel_of_mhz(mhz),
                        band: band_of_mhz(mhz),
                        phy: phy_label(e.dot11BssPhyType),
                        security: ssid.as_ref().and_then(|n| security.get(n).cloned()),
                        rssi: Some(e.lRssi),
                        ssid,
                        ..Default::default()
                    };
                    if n.bssid.is_some() && n.bssid == current.bssid {
                        current.channel = n.channel;
                        current.band = n.band;
                        current.rssi = n.rssi;
                    } else {
                        nearby.push(n);
                    }
                }
            }
            Some(WifiInfo {
                interface: interface.to_string(),
                current,
                rate_mbps: Some(a.ulRxRate / 1000).filter(|r| *r > 0),
                nearby,
                ..Default::default()
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_registry_values() {
        let v = parse_reg("\r\nHKEY_LOCAL_MACHINE\\X\r\n    EnableFirewall    REG_DWORD    0x1\r\n    My App    REG_SZ    \"C:\\A B\\a.exe\" -x\r\n    Empty    REG_SZ    \r\n\r\n");
        assert_eq!(v.len(), 3);
        assert_eq!(number(&v, "enablefirewall"), Some(1));
        assert_eq!(text(&v, "My App").as_deref(), Some("\"C:\\A B\\a.exe\" -x"));
        assert_eq!(text(&v, "Empty"), None);
    }

    #[test]
    fn the_firewall_is_on_only_when_every_profile_is() {
        let p = |on: u8| parse_reg(&format!("    EnableFirewall    REG_DWORD    0x{on}\n"));
        assert_eq!(firewall_from(&[p(1), p(1)]), Some(FirewallInfo { enabled: true, block_all: false, stealth: true }));
        assert!(!firewall_from(&[p(1), p(0)]).unwrap().enabled);
        assert_eq!(firewall_from(&[]), None);
    }

    #[test]
    fn reads_the_lease() {
        let dhcp = "    EnableDHCP    REG_DWORD    0x1\n    DhcpServer    REG_SZ    192.168.0.1\n    Lease    REG_DWORD    0x15180\n    DhcpDomain    REG_SZ    home\n";
        let l = lease_from(&parse_reg(dhcp)).unwrap();
        assert_eq!((l.server.as_deref(), l.lease_s, l.domain.as_deref()), (Some("192.168.0.1"), Some(86400), Some("home")));
        // A fixed address keeps the values of an old lease.
        assert_eq!(lease_from(&parse_reg(&dhcp.replace("0x1\n", "0x0\n"))), None);
    }

    #[test]
    fn reads_run_keys() {
        let v = parse_reg("    OneDrive    REG_SZ    \"C:\\Program Files\\OneDrive\\OneDrive.exe\" /background\n    Odd    REG_EXPAND_SZ    C:\\Users\\me\\AppData\\Local\\Temp\\a b.exe -q\n    NetWatch    REG_SZ    C:\\NetWatch.exe\n");
        let items = run_items(&v, "HKCU\\Run", "your login items");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].parsed.program.as_deref(), Some("C:\\Program Files\\OneDrive\\OneDrive.exe"));
        assert_eq!(items[0].parsed.args, ["/background"]);
        assert_eq!(crate::audit::launch_risk(&items[0].parsed, None), None);
        assert_eq!(items[1].parsed.program.as_deref(), Some("C:\\Users\\me\\AppData\\Local\\Temp\\a b.exe"));
        assert!(crate::audit::launch_risk(&items[1].parsed, None).is_some());
    }

    /// A shortcut to `C:\Apps\x.exe` with arguments, as Explorer lays it out.
    fn lnk(target: &str, args: &str) -> Vec<u8> {
        let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let mut b = vec![0u8; 0x4c];
        b[0] = 0x4c;
        b[0x14] = 0x1 | 0x2 | 0x8 | 0x20 | 0x80;
        b.extend([4, 0, 9, 9, 0, 0]); // item list
        let size = 0x1c + target.len() + 2;
        for v in [size, 0x1c, 1, 0, 0x1c, 0, 0x1c + target.len() + 1] {
            b.extend((v as u32).to_le_bytes());
        }
        b.extend(target.as_bytes());
        b.extend([0, 0]);
        for s in ["..\\x.exe", args] {
            b.extend((s.len() as u16).to_le_bytes());
            b.extend(wide(s));
        }
        b
    }

    #[test]
    fn reads_what_a_shortcut_runs() {
        let b = lnk(r"C:\Apps\x.exe", "--tray \"-q\"");
        assert_eq!(parse_lnk(&b), Some((r"C:\Apps\x.exe".to_string(), vec!["--tray".to_string(), "-q".to_string()])));
        // Cut short or not a shortcut: no panic, no answer.
        for n in 0..b.len() {
            assert_eq!(parse_lnk(&b[..n]), None, "{n}");
        }
        let mut odd = b.clone();
        odd[0x52..0x56].fill(0xff);
        assert_eq!(parse_lnk(&odd), None);
    }

    #[test]
    fn merges_a_device_listed_twice() {
        let json = r#"[{"name":"Buds","id":"BTHENUM\\DEV_0211223344AA\\7&1","connected":false,"battery":null},{"name":"Buds","id":"BTHLE\\DEV_0211223344AA\\8&1","connected":true,"battery":70}]"#;
        let i = parse_paired(json).unwrap();
        assert_eq!(i.paired.len(), 1);
        assert_eq!(i.paired[0].key, "paired:02:11:22:33:44:aa");
        assert!(i.paired[0].connected);
        assert_eq!(i.paired[0].battery, [("Battery".to_string(), 70)]);
        assert_eq!(parse_paired("[]"), None);
    }

    #[test]
    fn weak_wifi_keeps_the_labels_the_alerts_look_for() {
        let weak = |a, wep| crate::wifi::security_weakness(&auth_label(a, wep).unwrap());
        assert_eq!((weak(1, false), weak(1, true), weak(4, false), weak(7, false), weak(9, false)), (2, 2, 1, 0, 0));
    }

    #[test]
    fn only_the_pinged_device_can_answer() {
        let (a, b) = (Ipv4Addr::new(192, 168, 0, 7), Ipv4Addr::new(192, 168, 0, 1));
        assert!(echo_answered(0, a, a));
        assert!(!echo_answered(0, b, a));
        assert!(!echo_answered(11003, a, a)); // host unreachable
        assert!(!echo_answered(11010, a, a)); // timed out
        assert_eq!(echo_rtt_ms(0, 0.4), 0.4);
        assert_eq!(echo_rtt_ms(3, 3.6), 3.6);
        // Late wake-up of our thread, or a clock that disagrees.
        assert_eq!(echo_rtt_ms(3, 20.0), 4.0);
        assert_eq!(echo_rtt_ms(3, 2.0), 3.0);
    }

    #[test]
    fn keeps_neighbours_that_are_devices() {
        let ip = Ipv4Addr::new(192, 168, 0, 7);
        let mac = [2, 0, 0, 0, 0, 1];
        let states: Vec<_> = (0..=7).map(|s| neighbour(ip, &mac, s).and_then(|e| e.state)).collect();
        use NeighbourState::*;
        assert_eq!(states, [None, None, Some(Checking), Some(Checking), Some(Stale), Some(Reachable), None, None]);
        assert_eq!(neighbour(ip, &mac, 5).unwrap().mac, "02:00:00:00:00:01");
        assert_eq!(neighbour(ip, &[], 5), None);
        assert_eq!(neighbour(ip, &[0xff; 6], 5), None);
        assert_eq!(neighbour(ip, &[1, 0, 0x5e, 0, 0, 0xfb], 5), None);
    }

    /// Runs on a real Windows machine: the API must answer, whatever is around.
    #[cfg(windows)]
    #[test]
    fn live_ping_and_neighbour_table() {
        use std::time::Duration;
        let me = Ipv4Addr::LOCALHOST;
        let r = ping_many(&[me], Duration::from_secs(2)).expect("ping needs no special rights");
        assert!(r.get(&me).is_some_and(|r| r.rtt_ms < 1000.0), "{r:?}");
        assert!(ping_many(&[], Duration::from_secs(1)).unwrap().is_empty());
        if let Ok(n) = crate::net::default_net() {
            for e in neighbours(&n.interface) {
                assert!(crate::util::is_unicast_mac(&e.mac), "{e:?}");
            }
        }
        assert!(neighbours("{00000000-0000-0000-0000-000000000000}").is_empty());
    }

    /// Runs on a real Windows machine, including the one that builds releases.
    #[cfg(windows)]
    #[test]
    fn live_readers_answer() {
        assert!(firewall().is_some(), "the firewall state should be readable");
        startup_items();
        paired_bluetooth();
        if let Ok(n) = crate::net::default_net() {
            wifi(&n.interface);
            dhcp_lease(&n.interface);
        }
    }
}
