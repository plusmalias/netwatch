//! On-demand tools: Wake-on-LAN, traceroute and a DNS server check.

use serde::Serialize;
use simple_dns::rdata::RData;
use simple_dns::{Name, Packet, Question, CLASS, RCODE, TYPE};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- Wake-on-LAN

/// The magic packet: six 0xFF bytes, then the MAC address sixteen times.
pub fn magic_packet(mac: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = mac
        .split(':')
        .map(|p| u8::from_str_radix(p, 16).ok())
        .collect::<Option<_>>()?;
    if bytes.len() != 6 {
        return None;
    }
    let mut p = vec![0xFF; 6];
    for _ in 0..16 {
        p.extend(&bytes);
    }
    Some(p)
}

/// Broadcasts a Wake-on-LAN packet for `mac` on the local subnet.
pub fn wake(mac: &str, local_ip: Ipv4Addr, prefix: u8) -> Result<(), String> {
    let packet = magic_packet(mac).ok_or("invalid MAC address")?;
    let sock = UdpSocket::bind((local_ip, 0)).map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
    let subnet_bcast = Ipv4Addr::from(u32::from(local_ip) | !mask);
    let mut sent = false;
    for target in [subnet_bcast, Ipv4Addr::BROADCAST] {
        for port in [9, 7] {
            sent |= sock.send_to(&packet, (target, port)).is_ok();
        }
    }
    sent.then_some(()).ok_or_else(|| "couldn't send the wake packet".into())
}

// ---------------------------------------------------------------- traceroute

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Hop {
    pub n: u32,
    pub ip: Option<String>,
    pub name: Option<String>,
    pub rtt_ms: Option<f32>,
}

/// Parses `traceroute -n -q 1` (macOS/Linux) or `tracert -d` (Windows) output.
pub fn parse_traceroute(text: &str) -> Vec<Hop> {
    let mut hops = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(n) = cols.first().and_then(|c| c.parse::<u32>().ok()) else { continue };
        let ip = cols.iter().skip(1).find_map(|c| c.trim_matches(['[', ']']).parse::<IpAddr>().ok());
        // "3.123 ms" (traceroute) or "3 ms" / "<1 ms" (tracert): the number before the first "ms".
        let rtt_ms = cols
            .windows(2)
            .find(|w| w[1] == "ms")
            .and_then(|w| w[0].trim_start_matches('<').parse::<f32>().ok());
        hops.push(Hop {
            n,
            ip: ip.map(|i| i.to_string()),
            name: None,
            rtt_ms,
        });
    }
    hops
}

pub fn traceroute(target: &str) -> Result<Vec<Hop>, String> {
    let ok = !target.is_empty()
        && target.len() <= 253
        && target.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
        && !target.starts_with('-');
    if !ok {
        return Err("Enter a host name or IP address.".into());
    }
    #[cfg(windows)]
    let out = crate::util::quiet_command("tracert").args(["-d", "-h", "20", "-w", "1000", target]).output();
    #[cfg(not(windows))]
    let out = crate::util::quiet_command(if cfg!(target_os = "macos") { "/usr/sbin/traceroute" } else { "traceroute" })
        .args(["-n", "-q", "1", "-w", "1", "-m", "20", target])
        .output();
    let out = out.map_err(|e| format!("traceroute isn't available: {e}"))?;
    let mut hops = parse_traceroute(&String::from_utf8_lossy(&out.stdout));
    if hops.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { "No route found.".into() } else { err });
    }
    let ips: Vec<Ipv4Addr> = hops.iter().filter_map(|h| h.ip.as_ref()?.parse().ok()).collect();
    let names = crate::discovery::reverse_lookup(ips, Duration::from_secs(3));
    for h in &mut hops {
        if let Some(ip) = h.ip.as_ref().and_then(|i| i.parse::<Ipv4Addr>().ok()) {
            h.name = names.get(&ip).cloned();
        }
    }
    Ok(hops)
}

// ---------------------------------------------------------------- DNS check

#[derive(Serialize, Clone, Debug, Default)]
pub struct DnsResult {
    pub server: String,
    pub label: String,
    /// Median time for popular names, which the server likely has cached.
    pub cached_ms: Option<f32>,
    /// Time for a name nobody has looked up before (a full lookup).
    pub uncached_ms: Option<f32>,
    pub answered: u32,
    pub asked: u32,
    /// It returned an address for a name that doesn't exist: the provider
    /// redirects mistyped addresses (usually to an ad or search page).
    pub nxdomain_hijack: bool,
}

const POPULAR: &[&str] = &["google.com", "apple.com", "cloudflare.com", "wikipedia.org", "amazon.com"];

fn query(server: IpAddr, name: &str, id: u16, timeout: Duration) -> Option<(Duration, RCODE, bool)> {
    let sock = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    let mut p = Packet::new_query(id);
    p.set_flags(simple_dns::PacketFlag::RECURSION_DESIRED);
    p.questions.push(Question::new(Name::new(name).ok()?, TYPE::A.into(), CLASS::IN.into(), false));
    let bytes = p.build_bytes_vec().ok()?;
    let t = Instant::now();
    sock.send_to(&bytes, (server, 53)).ok()?;
    let mut buf = [0u8; 1500];
    loop {
        let (n, _) = sock.recv_from(&mut buf).ok()?;
        let Ok(reply) = Packet::parse(&buf[..n]) else { continue };
        if reply.id() != id {
            continue;
        }
        let has_address = reply.answers.iter().any(|a| matches!(a.rdata, RData::A(_)));
        return Some((t.elapsed(), reply.rcode(), has_address));
    }
}

/// A name that can't exist, under a reserved TLD-like label nobody registers.
fn nonexistent_name(seed: u64) -> String {
    format!("netwatch-check-{seed:x}.invalid-tld-zz")
}

fn uncached_name(seed: u64) -> String {
    format!("nw{seed:x}.example.com")
}

/// Tests each server: popular (cached) names, one never-seen name, and a
/// name that doesn't exist to spot NXDOMAIN hijacking.
pub fn dns_check(servers: &[(IpAddr, String)], seed: u64) -> Vec<DnsResult> {
    let handles: Vec<_> = servers
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, (server, label))| {
            std::thread::spawn(move || {
                let timeout = Duration::from_secs(2);
                let mut r = DnsResult {
                    server: server.to_string(),
                    label,
                    ..Default::default()
                };
                let mut times = Vec::new();
                for (j, name) in POPULAR.iter().enumerate() {
                    r.asked += 1;
                    if let Some((t, _, _)) = query(server, name, (i * 64 + j) as u16 + 1, timeout) {
                        r.answered += 1;
                        times.push(t.as_secs_f32() * 1000.0);
                    }
                }
                times.sort_by(|a, b| a.total_cmp(b));
                r.cached_ms = times.get(times.len() / 2).copied();
                r.asked += 1;
                if let Some((t, _, _)) = query(server, &uncached_name(seed + i as u64), 900 + i as u16, timeout) {
                    r.answered += 1;
                    r.uncached_ms = Some(t.as_secs_f32() * 1000.0);
                }
                if let Some((_, rcode, has_address)) = query(server, &nonexistent_name(seed), 1800 + i as u16, timeout) {
                    r.nxdomain_hijack = rcode != RCODE::NameError && has_address;
                }
                r
            })
        })
        .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

// ---------------------------------------------------------------- VPN and DNS leaks

#[derive(Serialize, Clone, Debug, Default)]
pub struct VpnStatus {
    /// The default route goes through a tunnel interface.
    pub active: bool,
    pub interface: Option<String>,
    /// Tunnel interfaces that have an address.
    pub tunnels: Vec<String>,
}

/// A connected network adapter, as far as spotting VPNs needs it.
struct Adapter {
    name: String,
    ipv4: Vec<Ipv4Addr>,
    tunnel: bool,
}

/// Goes by name, then by what the kernel says about it: its `uevent` file
/// and `tun_flags`. The flag tells a TUN device, which only VPNs use, from
/// the TAP devices virtual machines use too.
#[cfg_attr(windows, allow(dead_code))]
fn is_tunnel(name: &str, uevent: &str, tun_flags: &str) -> bool {
    const IFF_TUN: u32 = 1;
    let flags = u32::from_str_radix(tun_flags.trim().trim_start_matches("0x"), 16).unwrap_or(0);
    ["utun", "ipsec", "ppp", "wg", "tun", "tap", "tailscale", "nordlynx", "proton"].iter().any(|p| name.starts_with(p))
        || uevent.lines().any(|l| l == "DEVTYPE=wireguard")
        || flags & IFF_TUN != 0
}

#[cfg(not(windows))]
fn adapters() -> Vec<Adapter> {
    let sys = |name: &str, file: &str| std::fs::read_to_string(format!("/sys/class/net/{name}/{file}")).unwrap_or_default();
    netdev::get_interfaces()
        .into_iter()
        .map(|i| Adapter {
            tunnel: is_tunnel(&i.name, &sys(&i.name, "uevent"), &sys(&i.name, "tun_flags")),
            ipv4: i.ipv4.iter().map(|n| n.addr()).collect(),
            name: i.name,
        })
        .collect()
}

/// Windows adapter names are GUIDs or whatever the user typed, so this goes
/// by interface type and the driver's description.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_tunnel_adapter(if_type: u32, description: &str) -> bool {
    const PPP: u32 = 23; // Windows' own VPN connections: IKEv2, L2TP, SSTP, PPTP.
    const PROP_VIRTUAL: u32 = 53; // WireGuard, Wintun (Tailscale and others), OpenVPN DCO.
    const TUNNEL: u32 = 131;
    if if_type == PPP {
        return true;
    }
    let d = description.to_ascii_lowercase();
    // Virtual machines and containers, and Windows' IPv6 transition tunnels.
    let other = ["hyper-v", "virtualbox", "vmware", "docker", "wsl", "teredo", "isatap", "6to4", "ip-https"];
    if other.iter().any(|k| d.contains(k)) {
        return false;
    }
    // TAP-style VPN drivers pretend to be Ethernet cards.
    let vpn = ["vpn", "wireguard", "wintun", "tailscale", "anyconnect", "fortinet", "pangp", "cloudflare warp"];
    matches!(if_type, PROP_VIRTUAL | TUNNEL) || d.starts_with("tap-") || vpn.iter().any(|k| d.contains(k))
}

/// Asks Windows itself: netdev leaves out adapters of type 53, which is what
/// WireGuard and Wintun use.
#[cfg(windows)]
fn adapters() -> Vec<Adapter> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    unsafe fn text(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16_384u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut result = ERROR_BUFFER_OVERFLOW;
    // The list can grow between two calls.
    for _ in 0..4 {
        buf = vec![0; (size as usize).div_ceil(8)]; // u64 keeps the structs aligned
        size = (buf.len() * 8) as u32;
        result = unsafe { GetAdaptersAddresses(AF_INET as u32, flags, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size) };
        if result != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    let mut out = Vec::new();
    if result != NO_ERROR {
        return out;
    }
    // Every pointer in the list points into `buf`, which outlives the loop.
    unsafe {
        let mut next: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
        while let Some(a) = next.as_ref() {
            next = a.Next;
            if a.OperStatus != IfOperStatusUp {
                continue;
            }
            let mut ipv4 = Vec::new();
            let mut addr = a.FirstUnicastAddress;
            while let Some(u) = addr.as_ref() {
                addr = u.Next;
                if let Some(s) = u.Address.lpSockaddr.cast::<SOCKADDR_IN>().as_ref().filter(|s| s.sin_family == AF_INET) {
                    ipv4.push(Ipv4Addr::from(s.sin_addr.S_un.S_addr.to_ne_bytes()));
                }
            }
            out.push(Adapter {
                name: text(a.FriendlyName),
                ipv4,
                tunnel: is_tunnel_adapter(a.IfType, &text(a.Description)),
            });
        }
    }
    out
}

/// This computer's address on the route to the internet. Connecting a UDP
/// socket only picks the route; nothing is sent. The address must be a public
/// one, because VPNs often leave private ranges out of the tunnel, or carry
/// nothing else.
fn internet_source() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn vpn_from(adapters: &[Adapter], source: Option<Ipv4Addr>) -> VpnStatus {
    let tunnels = || adapters.iter().filter(|a| a.tunnel && !a.ipv4.is_empty());
    let interface = source.and_then(|ip| tunnels().find(|a| a.ipv4.contains(&ip))).map(|a| a.name.clone());
    VpnStatus {
        active: interface.is_some(),
        interface,
        tunnels: tunnels().map(|a| a.name.clone()).collect(),
    }
}

pub fn vpn_status() -> VpnStatus {
    vpn_from(&adapters(), internet_source())
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct LeakEntry {
    pub ip: String,
    pub country: Option<String>,
    pub org: Option<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct LeakResult {
    /// Your public address as the test server saw it.
    pub public: Option<LeakEntry>,
    /// The DNS resolvers that looked up the test names for you.
    pub resolvers: Vec<LeakEntry>,
    pub vpn: VpnStatus,
    /// On a VPN, a resolver from your own provider means lookups bypass the tunnel.
    pub leak: bool,
}

/// Looks up a handful of unique names and asks the bash.ws test service
/// which DNS resolvers asked for them.
pub fn dns_leak_test() -> Result<LeakResult, String> {
    let id = ureq::get("https://bash.ws/id")
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(|e| format!("Couldn't reach the test service: {e}"))?
        .into_string()
        .map_err(|e| e.to_string())?
        .trim()
        .to_string();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("The test service didn't return a test id.".into());
    }
    let handles: Vec<_> = (1..=10)
        .map(|i| {
            let name = format!("{i}.{id}.bash.ws");
            std::thread::spawn(move || {
                let _ = dns_lookup::lookup_host(&name);
            })
        })
        .collect();
    for h in handles {
        let _ = h.join();
    }
    let body = ureq::get(&format!("https://bash.ws/dnsleak/test/{id}?json"))
        .timeout(Duration::from_secs(15))
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    let mut r = parse_leak(&body)?;
    r.vpn = vpn_status();
    r.leak = is_dns_leak(&r);
    Ok(r)
}

/// Well-known public DNS operators that users or VPNs legitimately route lookups through.
fn is_known_public_resolver(e: &LeakEntry) -> bool {
    if e.ip.parse::<IpAddr>().ok().and_then(|ip| resolver_name(&ip)).is_some() {
        return true;
    }
    let Some(org) = e.org.as_deref() else { return false };
    let l = org.to_ascii_lowercase();
    [
        "cloudflare",
        "google",
        "quad9",
        "opendns",
        "cisco umbrella",
        "adguard",
        "nextdns",
        "control d",
    ]
    .iter()
    .any(|k| l.contains(k))
}

/// On a VPN, `r.public` is the VPN exit node's IP/operator. A leak occurs when
/// a DNS resolver belongs to a DIFFERENT operator (typically the local ISP)
/// rather than the VPN provider or a known public resolver.
pub fn is_dns_leak(r: &LeakResult) -> bool {
    if !r.vpn.active {
        return false;
    }
    let vpn_org = r
        .public
        .as_ref()
        .and_then(|p| p.org.as_deref())
        .map(|s| s.trim().to_ascii_lowercase());
    let Some(vpn_org) = vpn_org else {
        return false;
    };
    r.resolvers.iter().any(|x| {
        if is_known_public_resolver(x) {
            return false;
        }
        x.org
            .as_deref()
            .map(|o| o.trim().to_ascii_lowercase() != vpn_org)
            .unwrap_or(false)
    })
}

fn parse_leak(body: &str) -> Result<LeakResult, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let mut r = LeakResult::default();
    for e in v.as_array().ok_or("unexpected reply")? {
        let s = |k: &str| e.get(k).and_then(|x| x.as_str()).filter(|x| !x.is_empty()).map(String::from);
        let entry = || LeakEntry {
            ip: s("ip").unwrap_or_default(),
            country: s("country_name"),
            org: s("org"),
        };
        match s("type").as_deref() {
            Some("ip") => r.public = Some(entry()),
            Some("dns") => r.resolvers.push(entry()),
            _ => {}
        }
    }
    Ok(r)
}

/// Friendly names for well-known public resolvers.
pub fn resolver_name(ip: &IpAddr) -> Option<&'static str> {
    let known: HashMap<&str, &str> = HashMap::from([
        ("1.1.1.1", "Cloudflare"),
        ("1.0.0.1", "Cloudflare"),
        ("8.8.8.8", "Google"),
        ("8.8.4.4", "Google"),
        ("9.9.9.9", "Quad9"),
        ("149.112.112.112", "Quad9"),
        ("208.67.222.222", "OpenDNS"),
        ("208.67.220.220", "OpenDNS"),
        ("94.140.14.14", "AdGuard"),
        ("94.140.15.15", "AdGuard"),
    ]);
    known.get(ip.to_string().as_str()).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_magic_packets() {
        let p = magic_packet("00:11:22:33:44:55").unwrap();
        assert_eq!(p.len(), 102);
        assert_eq!(&p[..6], &[0xFF; 6]);
        assert_eq!(&p[6..12], &[0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(&p[96..102], &[0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(magic_packet("nope").is_none());
    }

    #[test]
    fn parses_traceroute_output() {
        let mac = "traceroute to 1.1.1.1 (1.1.1.1), 20 hops max, 40 byte packets\n 1  192.168.0.1  4.693 ms\n 2  10.194.221.25  94.048 ms\n 4  *\n 8  1.1.1.1  92.795 ms\n";
        let h = parse_traceroute(mac);
        assert_eq!(h.len(), 4);
        assert_eq!(h[0], Hop { n: 1, ip: Some("192.168.0.1".into()), name: None, rtt_ms: Some(4.693) });
        assert_eq!(h[2].ip, None);
        assert_eq!(h[2].rtt_ms, None);
        let win = "\r\nTracing route to 1.1.1.1 over a maximum of 20 hops\r\n\r\n  1    <1 ms    <1 ms    <1 ms  192.168.0.1\r\n  2     *        *        *     Request timed out.\r\n  3    12 ms    11 ms    12 ms  1.1.1.1\r\n";
        let h = parse_traceroute(win);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].rtt_ms, Some(1.0));
        assert_eq!(h[0].ip.as_deref(), Some("192.168.0.1"));
        assert_eq!(h[1].ip, None);
        assert_eq!(h[2].rtt_ms, Some(12.0));
    }

    #[test]
    fn parses_leak_test_reply() {
        let body = r#"[{"ip":"203.0.113.204","country_name":"Australia","org":"Example ISP Pty Ltd","type":"ip"},{"ip":"104.22.129.72","country_name":"Australia","org":"CloudFlare Inc","type":"dns"},{"ip":"DNS may be leaking.","type":"conclusion"}]"#;
        let r = parse_leak(body).unwrap();
        assert_eq!(r.public.unwrap().org.as_deref(), Some("Example ISP Pty Ltd"));
        assert_eq!(r.resolvers.len(), 1);
        assert_eq!(r.resolvers[0].org.as_deref(), Some("CloudFlare Inc"));
    }

    #[test]
    fn recognises_vpn_adapters_on_windows() {
        for (if_type, description) in [
            (53, "WireGuard Tunnel"),
            (53, "Wintun Userspace Tunnel"),
            (53, "Tailscale Tunnel"),
            (53, "NordLynx Tunnel"),
            (53, "OpenVPN Data Channel Offload"),
            (6, "TAP-Windows Adapter V9"),
            (6, "TAP-ProtonVPN Windows Adapter V9"),
            (6, "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64"),
            (6, "PANGP Virtual Ethernet Adapter"),
            (23, "Work"), // IKEv2: Windows describes it by the connection's name
            (131, "Some Vendor Tunnel"),
        ] {
            assert!(is_tunnel_adapter(if_type, description), "{description}");
        }
        for (if_type, description) in [
            (6, "Intel(R) Ethernet Connection I219-V"),
            (71, "Intel(R) Wi-Fi 6 AX201 160MHz"),
            (71, "Microsoft Wi-Fi Direct Virtual Adapter"),
            (6, "Hyper-V Virtual Ethernet Adapter"),
            (53, "Hyper-V Virtual Switch Extension Adapter"),
            (6, "VirtualBox Host-Only Ethernet Adapter"),
            (6, "VMware Virtual Ethernet Adapter for VMnet8"),
            (6, "Bluetooth Device (Personal Area Network)"),
            (24, "Software Loopback Interface 1"),
            (131, "Teredo Tunneling Pseudo-Interface"),
        ] {
            assert!(!is_tunnel_adapter(if_type, description), "{description}");
        }
    }

    #[test]
    fn recognises_tunnels_on_macos_and_linux() {
        for name in ["utun4", "ipsec0", "ppp0", "wg0-mullvad", "tun0", "tailscale0", "nordlynx", "proton0"] {
            assert!(is_tunnel(name, "", ""), "{name}");
        }
        // Names anyone can choose: the kernel knows better.
        assert!(is_tunnel("home", "DEVTYPE=wireguard\nINTERFACE=home\nIFINDEX=9\n", ""));
        assert!(is_tunnel("CloudflareWARP", "INTERFACE=CloudflareWARP\n", "0x1001\n"));
        for (name, uevent, flags) in [
            ("en0", "", ""),
            ("wlan0", "DEVTYPE=wlan\nINTERFACE=wlan0\n", ""),
            ("docker0", "DEVTYPE=bridge\nINTERFACE=docker0\n", ""),
            ("br-1f2e3d4c5b6a", "DEVTYPE=bridge\n", ""),
            ("veth12ab", "INTERFACE=veth12ab\n", ""),
            ("virbr0", "DEVTYPE=bridge\n", ""),
            ("vboxnet0", "INTERFACE=vboxnet0\n", ""),
            ("vnet0", "INTERFACE=vnet0\n", "0x5002\n"), // a virtual machine's TAP
        ] {
            assert!(!is_tunnel(name, uevent, flags), "{name}");
        }
    }

    #[test]
    fn a_vpn_is_on_only_when_it_carries_internet_traffic() {
        let adapter = |name: &str, ip: &str, tunnel| Adapter { name: name.into(), ipv4: ip.parse().into_iter().collect(), tunnel };
        let list = [
            adapter("Wi-Fi", "192.168.0.5", false),
            adapter("Mullvad", "10.64.0.2", true),
            adapter("Idle VPN", "", true),
        ];
        let on = vpn_from(&list, "10.64.0.2".parse().ok());
        assert!(on.active);
        assert_eq!(on.interface.as_deref(), Some("Mullvad"));
        assert_eq!(on.tunnels, ["Mullvad"]);
        let split = vpn_from(&list, "192.168.0.5".parse().ok());
        assert!(!split.active && split.interface.is_none());
        assert_eq!(split.tunnels, ["Mullvad"]);
        assert!(!vpn_from(&list, None).active, "offline");
    }

    #[test]
    fn classifies_vpn_dns_leaks_correctly() {
        let entry = |ip: &str, org: &str, country: &str| LeakEntry {
            ip: ip.into(),
            org: Some(org.into()),
            country: Some(country.into()),
        };
        let vpn_on = VpnStatus { active: true, interface: Some("utun4".into()), tunnels: vec!["utun4".into()] };
        let vpn_off = VpnStatus::default();

        // VPN active and DNS goes through the VPN provider's own resolver: NO leak.
        let same_as_vpn = LeakResult {
            public: Some(entry("185.213.154.1", "Mullvad VPN", "Sweden")),
            resolvers: vec![entry("185.213.154.2", "Mullvad VPN", "Sweden")],
            vpn: vpn_on.clone(),
            leak: false,
        };
        assert!(!is_dns_leak(&same_as_vpn), "VPN's own DNS resolver must not be flagged as a leak");

        // VPN active and DNS goes through a local ISP instead of the VPN: LEAK.
        let isp_leak = LeakResult {
            public: Some(entry("185.213.154.1", "Mullvad VPN", "Sweden")),
            resolvers: vec![entry("203.2.75.132", "Telstra Internet", "Australia")],
            vpn: vpn_on.clone(),
            leak: false,
        };
        assert!(is_dns_leak(&isp_leak), "local ISP resolver while on VPN is a DNS leak");

        // VPN active and DNS uses a well-known public resolver (Cloudflare): NO leak.
        let public_dns = LeakResult {
            public: Some(entry("185.213.154.1", "Mullvad VPN", "Sweden")),
            resolvers: vec![entry("1.1.1.1", "Cloudflare, Inc.", "Sweden")],
            vpn: vpn_on,
            leak: false,
        };
        assert!(!is_dns_leak(&public_dns), "well-known public resolver is not an ISP leak");

        // VPN off: never flagged as a VPN leak.
        let off = LeakResult {
            public: Some(entry("203.2.75.10", "Telstra Internet", "Australia")),
            resolvers: vec![entry("203.2.75.132", "Telstra Internet", "Australia")],
            vpn: vpn_off,
            leak: false,
        };
        assert!(!is_dns_leak(&off));
    }

    #[test]
    fn rejects_unsafe_traceroute_targets() {
        assert!(traceroute("-n 1.1.1.1").is_err());
        assert!(traceroute("a;b").is_err());
        assert!(traceroute("").is_err());
    }

    /// `cargo test live_ -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_dns_check() {
        let servers = vec![("1.1.1.1".parse().unwrap(), "Cloudflare".to_string()), ("192.168.0.1".parse().unwrap(), "Router".to_string())];
        for r in dns_check(&servers, crate::util::now_ms()) {
            println!("{r:?}");
        }
    }
}
