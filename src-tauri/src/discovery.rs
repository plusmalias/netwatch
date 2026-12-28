//! Active discovery of devices on the local subnet. Nothing here needs
//! elevated privileges: we nudge the OS into resolving every neighbour, read
//! its ARP table, and ask devices to describe themselves over mDNS and SSDP.

#[cfg(not(windows))]
use crate::util::quiet_command;
use crate::util::{is_unicast_mac, norm_mac};
use simple_dns::rdata::RData;
use simple_dns::{Name, Packet, PacketFlag, Question, CLASS, TYPE};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// What the OS currently knows about a neighbour (Linux and Windows).
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub enum NeighbourState {
    /// Answered within the last half minute or so.
    Reachable,
    /// Answered at some point; the device may be long gone.
    Stale,
    /// Being asked whether it's still there.
    Checking,
    /// Set by hand, so it says nothing about the device.
    Fixed,
}

/// How recently a neighbour must have answered to count as here. A little more
/// than the gap between presence checks, whose pings make the OS ask again.
const ANSWERED_RECENTLY_S: u32 = 75;
/// Oldest answer a newly listed neighbour may have. Linux dates one that spoke
/// first a minute back, on top of the gap between readings.
const NEW_ENTRY_S: u32 = 180;
/// The OS waits 5 seconds before asking about a stale neighbour, and gives up
/// about 3 seconds later. Counted from the end of the ping and TCP checks.
pub const NEIGHBOUR_CHECK: Duration = Duration::from_secs(6);

#[derive(Debug, Clone, PartialEq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: String,
    /// macOS only: seconds until the OS stops considering the neighbour
    /// reachable ("Expire(I)"). It jumps back up whenever the device answers
    /// ARP, which sleeping laptops and phones still do via Wi-Fi offload.
    pub heard_expire_s: Option<u32>,
    /// Linux and Windows only.
    pub state: Option<NeighbourState>,
    /// Linux only: seconds since the neighbour last proved it was there.
    pub answered_s: Option<u32>,
}

impl ArpEntry {
    /// Whether the OS itself vouches that the device answered just now. A stale
    /// entry only counts with a recent answer on record.
    fn answered_recently(&self) -> bool {
        let recent = self.answered_s.map(|s| s <= ANSWERED_RECENTLY_S);
        match self.state {
            Some(NeighbourState::Reachable) => recent.unwrap_or(true),
            Some(NeighbourState::Stale | NeighbourState::Checking) => recent.unwrap_or(false),
            Some(NeighbourState::Fixed) | None => false,
        }
    }
}

/// Whether the OS is still asking a neighbour that hasn't shown up otherwise,
/// so the table is worth reading again after `NEIGHBOUR_CHECK`.
pub fn awaits_answer(table: &[ArpEntry], heard: impl Fn(Ipv4Addr) -> bool) -> bool {
    table.iter().any(|e| e.state == Some(NeighbourState::Checking) && !heard(e.ip))
}

/// Remembers the last ARP table reading, to tell a device that just answered
/// from a cached entry. A cached entry can outlive a departed device by many
/// minutes, so only these changes, or
/// the OS's own word, count as evidence that a device is there.
#[derive(Default)]
pub struct ArpMemory {
    seen: HashMap<Ipv4Addr, (String, u64, Option<u32>)>,
    primed: bool,
}

impl ArpMemory {
    /// Addresses that answered ARP since the previous reading: a new or
    /// changed mapping, or (macOS) a reachability timer that was reset.
    /// The very first reading only sets the baseline for these. A neighbour the
    /// OS says answered recently always counts.
    pub fn fresh(&mut self, table: &[ArpEntry], now: u64) -> HashSet<Ipv4Addr> {
        let mut out: HashSet<Ipv4Addr> = table.iter().filter(|e| e.answered_recently()).map(|e| e.ip).collect();
        if self.primed {
            for e in table {
                let answered = match self.seen.get(&e.ip) {
                    // The whole table is new after switching networks, old entries too.
                    None => e.answered_s.is_none_or(|s| s <= NEW_ENTRY_S),
                    Some((mac, _, _)) if *mac != e.mac => true,
                    Some((_, ts, Some(prev))) => e.heard_expire_s.is_some_and(|cur| {
                        let elapsed = (now.saturating_sub(*ts) / 1000) as u32;
                        cur > prev.saturating_sub(elapsed) + 5
                    }),
                    _ => false,
                };
                if answered {
                    out.insert(e.ip);
                }
            }
        }
        self.primed = true;
        self.seen = table
            .iter()
            .map(|e| (e.ip, (e.mac.clone(), now, e.heard_expire_s)))
            .collect();
        out
    }
}

/// Sends one tiny UDP datagram to every host so the OS resolves its MAC
/// address via ARP. The discard port means nothing listens and nothing replies.
pub fn poke_hosts(hosts: &[Ipv4Addr]) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    for (i, h) in hosts.iter().enumerate() {
        let _ = sock.send_to(&[0], (*h, 9));
        if i % 64 == 63 {
            thread::sleep(Duration::from_millis(25));
        }
    }
}

pub fn read_arp_table(iface: &str, local_ip: Ipv4Addr) -> Vec<ArpEntry> {
    #[cfg(target_os = "linux")]
    {
        let _ = local_ip;
        // `/proc/net/arp` has the same entries without their state, for
        // systems without a full `ip`.
        quiet_command("ip")
            .args(["-4", "-s", "neigh", "show", "dev", iface])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_ip_neigh(&String::from_utf8_lossy(&o.stdout)))
            .or_else(|| std::fs::read_to_string("/proc/net/arp").ok().map(|t| parse_linux_arp(&t, iface)))
            .unwrap_or_default()
    }
    #[cfg(windows)]
    {
        let _ = local_ip;
        crate::sys_windows::neighbours(iface)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = local_ip;
        quiet_command("arp")
            .arg("-anl")
            .output()
            .map(|o| parse_bsd_arp_long(&String::from_utf8_lossy(&o.stdout), iface))
            .unwrap_or_default()
    }
}

pub(crate) fn entry(ip: &str, mac: &str) -> Option<ArpEntry> {
    let ip = ip.parse().ok()?;
    let mac = norm_mac(mac).filter(|m| is_unicast_mac(m))?;
    Some(ArpEntry {
        ip,
        mac,
        heard_expire_s: None,
        state: None,
        answered_s: None,
    })
}

/// `2m11s` → 131, `31s` → 31; `(none)` and `expired` → None.
fn parse_expiry(s: &str) -> Option<u32> {
    let mut total = 0u32;
    let mut num = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: u32 = num.parse().ok()?;
        num.clear();
        total += n * match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
    }
    num.is_empty().then_some(total)
}

/// macOS `arp -anl`:
/// `192.168.0.1   a8:29:48:0:a0:5  2m25s  2m11s  en0  1`
/// (neighbour, link-layer address, Expire(O), Expire(I), interface, …)
#[cfg_attr(any(target_os = "linux", windows), allow(dead_code))]
pub fn parse_bsd_arp_long(text: &str, iface: &str) -> Vec<ArpEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 5 || cols[4] != iface {
                return None;
            }
            let mut e = entry(cols[0], cols[1])?;
            e.heard_expire_s = parse_expiry(cols[3]);
            Some(e)
        })
        .collect()
}

/// Linux `ip -4 -s neigh show dev wlan0`:
/// `192.168.0.1 lladdr 02:00:00:00:00:01 ref 1 used 10/8/3 probes 1 REACHABLE`
/// The second number after `used` is seconds since it last answered. Some
/// versions leave out the space before `probes`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_ip_neigh(text: &str) -> Vec<ArpEntry> {
    text.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let after = |key: &str| cols.iter().position(|c| *c == key).and_then(|i| cols.get(i + 1));
            let state = match *cols.last()? {
                "REACHABLE" => NeighbourState::Reachable,
                "STALE" => NeighbourState::Stale,
                "DELAY" | "PROBE" => NeighbourState::Checking,
                "PERMANENT" => NeighbourState::Fixed,
                _ => return None, // FAILED, INCOMPLETE, NOARP
            };
            let mut e = entry(cols[0], after("lladdr")?)?;
            e.state = Some(state);
            e.answered_s = after("used").and_then(|u| u.split('/').nth(1)).and_then(|s| s.parse().ok());
            Some(e)
        })
        .collect()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// `/proc/net/arp`: `IP address  HW type  Flags  HW address  Mask  Device`
pub fn parse_linux_arp(text: &str, iface: &str) -> Vec<ArpEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 6 || cols[2] == "0x0" || cols[5] != iface {
                return None;
            }
            entry(cols[0], cols[3])
        })
        .collect()
}

/// Reverse DNS for each address, giving up on stragglers after `timeout`.
pub fn reverse_lookup(ips: Vec<Ipv4Addr>, timeout: Duration) -> HashMap<Ipv4Addr, String> {
    let (tx, rx) = mpsc::channel();
    for ip in ips {
        let tx = tx.clone();
        thread::spawn(move || {
            if let Ok(name) = dns_lookup::lookup_addr(&IpAddr::V4(ip)) {
                let name = name.trim_end_matches('.').to_string();
                if name.parse::<IpAddr>().is_err() {
                    let _ = tx.send((ip, name));
                }
            }
        });
    }
    drop(tx);
    let deadline = Instant::now() + timeout;
    let mut out = HashMap::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok((ip, name)) => {
                out.insert(ip, name);
            }
            Err(_) => break,
        }
    }
    out
}

// ---------------------------------------------------------------- mDNS

const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_QUERIES: &[&str] = &[
    "_services._dns-sd._udp.local",
    "_device-info._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_spotify-connect._tcp.local",
    "_hap._tcp.local",
    "_matter._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_smb._tcp.local",
    "_ssh._tcp.local",
    "_http._tcp.local",
    "_companion-link._tcp.local",
    "_sonos._tcp.local",
    "_amzn-wplay._tcp.local",
];

#[derive(Debug, Default, Clone, PartialEq)]
pub struct MdnsInfo {
    pub ip: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    pub friendly_name: Option<String>,
    pub model: Option<String>,
    pub services: BTreeSet<String>,
}

/// Joins the mDNS group on our interface. Shares port 5353 with the OS's own
/// responder (mDNSResponder, avahi, Windows' DNS client).
pub fn mdns_socket(local_ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.bind(&SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5353)).into())?;
    s.join_multicast_v4(&MDNS_GROUP, &local_ip)?;
    s.set_multicast_if_v4(&local_ip)?;
    s.set_multicast_loop_v4(false)?;
    Ok(s.into())
}

pub fn send_mdns_queries(sock: &UdpSocket) {
    // A few questions per packet keeps each query well under the MTU.
    for chunk in MDNS_QUERIES.chunks(4) {
        let mut p = Packet::new_query(0);
        for q in chunk {
            p.questions.push(Question::new(
                Name::new_unchecked(q),
                TYPE::PTR.into(),
                CLASS::IN.into(),
                false,
            ));
        }
        if let Ok(bytes) = p.build_bytes_vec() {
            let _ = sock.send_to(&bytes, (MDNS_GROUP, 5353));
        }
    }
}

/// `192.168.0.42` → `42.0.168.192.in-addr.arpa`
fn reverse_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

/// Asks devices for their own `.local` hostname with multicast reverse
/// lookups. Apple devices and most Linux boxes answer even when they
/// advertise no services.
pub fn send_reverse_queries(sock: &UdpSocket, ips: &[Ipv4Addr]) {
    for chunk in ips.chunks(8) {
        let mut p = Packet::new_query(0);
        let names: Vec<String> = chunk.iter().map(|ip| reverse_name(*ip)).collect();
        for n in &names {
            p.questions.push(Question::new(
                Name::new_unchecked(n),
                TYPE::PTR.into(),
                CLASS::IN.into(),
                false,
            ));
        }
        if let Ok(bytes) = p.build_bytes_vec() {
            let _ = sock.send_to(&bytes, (MDNS_GROUP, 5353));
        }
    }
}

fn strip_local(name: &str) -> String {
    name.trim_end_matches('.')
        .trim_end_matches(".local")
        .to_string()
}

/// What an mDNS response says about the device that sent it.
pub fn parse_mdns(src: Ipv4Addr, data: &[u8]) -> Option<MdnsInfo> {
    let pkt = Packet::parse(data).ok()?;
    // Queries carry "known answers": records about *other* devices that the
    // asker already has cached. Only responses describe their sender.
    if !pkt.has_flags(PacketFlag::RESPONSE) {
        return None;
    }
    let mut info = MdnsInfo {
        ip: Some(src),
        ..Default::default()
    };
    let records = || pkt.answers.iter().chain(&pkt.additional_records);
    // A response can describe other hosts too (a Bonjour sleep proxy answers
    // for sleeping Macs). Skip service instances whose host is someone else.
    let key = |n: &str| n.trim_end_matches('.').to_lowercase();
    let mut addr: HashMap<String, Ipv4Addr> = HashMap::new();
    let mut srv_host: HashMap<String, String> = HashMap::new();
    for rr in records() {
        match &rr.rdata {
            RData::A(a) => {
                addr.insert(key(&rr.name.to_string()), Ipv4Addr::from(a.address));
            }
            RData::SRV(srv) => {
                srv_host.insert(key(&rr.name.to_string()), key(&srv.target.to_string()));
            }
            _ => {}
        }
    }
    let foreign_host = |host: &str| addr.get(&key(host)).is_some_and(|ip| *ip != src);
    let foreign = |instance: &str| srv_host.get(&key(instance)).is_some_and(|h| foreign_host(h));
    for rr in records() {
        let owner = rr.name.to_string();
        match &rr.rdata {
            RData::A(a) if Ipv4Addr::from(a.address) == src => {
                info.hostname.get_or_insert_with(|| strip_local(&owner));
            }
            RData::PTR(ptr) if owner.ends_with(".in-addr.arpa") || owner.ends_with(".in-addr.arpa.") => {
                // Answer to a reverse lookup: `42.0.168.192.in-addr.arpa → host.local`.
                if reverse_name(src).trim_end_matches('.') == owner.trim_end_matches('.') {
                    info.hostname.get_or_insert_with(|| strip_local(&ptr.0.to_string()));
                }
            }
            RData::PTR(ptr) => {
                let target = ptr.0.to_string();
                if owner.starts_with("_services._dns-sd") {
                    if let Some(svc) = service_label(&target) {
                        info.services.insert(svc);
                    }
                } else if let Some(svc) = service_label(&owner) {
                    if foreign(&target) {
                        continue;
                    }
                    info.services.insert(svc);
                    let instance = target.split("._").next().unwrap_or("").trim();
                    if !instance.is_empty() && !instance.starts_with('_') {
                        info.friendly_name.get_or_insert_with(|| instance.replace("\\032", " "));
                    }
                }
            }
            RData::SRV(srv) => {
                let host = srv.target.to_string();
                if !foreign_host(&host) {
                    info.hostname.get_or_insert_with(|| strip_local(&host));
                }
            }
            RData::TXT(_) if foreign(&owner) => {}
            RData::TXT(txt) => {
                let attrs = txt.attributes();
                for key in ["md", "model", "usb_MDL", "ty"] {
                    if let Some(Some(v)) = attrs.get(key) {
                        if !v.is_empty() {
                            info.model.get_or_insert_with(|| v.clone());
                            break;
                        }
                    }
                }
                if let Some(Some(v)) = attrs.get("fn") {
                    info.friendly_name.get_or_insert_with(|| v.clone());
                }
            }
            _ => {}
        }
    }
    let empty = info.hostname.is_none()
        && info.friendly_name.is_none()
        && info.model.is_none()
        && info.services.is_empty();
    (!empty).then_some(info)
}

/// `_googlecast._tcp.local` → `googlecast`
fn service_label(name: &str) -> Option<String> {
    let first = name.split('.').next()?;
    let label = first.strip_prefix('_')?;
    (!label.is_empty() && (name.contains("._tcp") || name.contains("._udp")))
        .then(|| label.to_string())
}

// ---------------------------------------------------------------- SSDP / UPnP

#[derive(Debug, Clone)]
pub struct SsdpInfo {
    pub ip: Ipv4Addr,
    pub server: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    /// URL of its UPnP description document.
    pub location: Option<String>,
}

/// Broadcasts an SSDP M-SEARCH and collects UPnP devices' self-descriptions.
pub fn ssdp_search(local_ip: Ipv4Addr, listen_for: Duration) -> Vec<SsdpInfo> {
    let Ok(sock) = UdpSocket::bind((local_ip, 0)) else {
        return vec![];
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    for _ in 0..2 {
        let _ = sock.send_to(msg.as_bytes(), "239.255.255.250:1900");
    }
    let mut found: HashMap<Ipv4Addr, (Option<String>, Option<String>)> = HashMap::new();
    let deadline = Instant::now() + listen_for;
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        let Ok((n, SocketAddr::V4(from))) = sock.recv_from(&mut buf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        let entry = found.entry(*from.ip()).or_default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let v = v.trim().to_string();
            match k.trim().to_ascii_lowercase().as_str() {
                "server" if entry.0.is_none() => entry.0 = Some(v),
                "location" if entry.1.is_none() => entry.1 = Some(v),
                _ => {}
            }
        }
    }
    let handles: Vec<_> = found
        .into_iter()
        .map(|(ip, (server, location))| {
            thread::spawn(move || {
                // Only follow description URLs that point back at the responder.
                let location = location.filter(|u| u.contains(&format!("//{ip}:")) || u.contains(&format!("//{ip}/")));
                let mut info = SsdpInfo {
                    ip,
                    server,
                    friendly_name: None,
                    manufacturer: None,
                    model: None,
                    location: location.clone(),
                };
                if let Some(url) = location {
                    if let Ok(xml) = ureq::get(&url)
                        .timeout(Duration::from_secs(2))
                        .call()
                        .and_then(|r| Ok(r.into_string()?))
                    {
                        info.friendly_name = xml_tag(&xml, "friendlyName");
                        info.manufacturer = xml_tag(&xml, "manufacturer");
                        info.model = xml_tag(&xml, "modelName");
                    }
                }
                info
            })
        })
        .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

/// The text of the first `<tag>…</tag>` in `xml`, trimmed, with `&amp;` decoded.
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    let v = xml[start..end].trim();
    (!v.is_empty()).then(|| v.replace("&amp;", "&"))
}

// ---------------------------------------------------------------- ports

pub const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 139, 443, 445, 548, 554, 631, 1883, 2323, 3389, 5000, 5555, 5900,
    6379, 7000, 8008, 8009, 8080, 8123, 8443, 8883, 9100, 32400, 37777, 49152, 62078,
];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PortProbeResult {
    pub open: Vec<u16>,
    pub banners: BTreeMap<u16, String>,
    /// Something came back: a port accepted or refused. `false` when every
    /// try timed out, as with a device that is asleep or gone.
    pub answered: bool,
}

/// TCP connect check plus safe, read-only banner identification (SSH/FTP/SMTP
/// greetings, HTTP Server/title, RTSP Server) on open ports.
pub fn check_ports_with_banners(ip: Ipv4Addr) -> PortProbeResult {
    let handles: Vec<_> = COMMON_PORTS
        .iter()
        .map(|&port| {
            thread::spawn(move || {
                let addr = SocketAddr::from((ip, port));
                let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(800)) {
                    Ok(s) => s,
                    Err(e) => return (e.kind() == std::io::ErrorKind::ConnectionRefused, None),
                };
                let banner = grab_banner(&mut stream, port);
                (true, Some((port, banner)))
            })
        })
        .collect();
    let mut out = PortProbeResult::default();
    for h in handles {
        let Ok((answered, found)) = h.join() else { continue };
        out.answered |= answered;
        if let Some((port, banner)) = found {
            out.open.push(port);
            if let Some(b) = banner {
                out.banners.insert(port, b);
            }
        }
    }
    out.open.sort_unstable();
    out
}

/// Reads a short, single-line identification banner from an already-connected
/// LAN socket. Never sends credentials or mutating requests.
pub fn grab_banner(stream: &mut TcpStream, port: u16) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    match port {
        21 | 22 | 23 | 25 | 2323 => {
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).ok()?;
            if n == 0 {
                return None;
            }
            clean_banner_line(&buf[..n])
        }
        80 | 5000 | 8008 | 8080 | 8123 => {
            let req = b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: NetWatch\r\nConnection: close\r\n\r\n";
            stream.write_all(req).ok()?;
            let mut buf = [0u8; 4096];
            let mut total = 0;
            while total < buf.len() {
                match stream.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(_) => break,
                }
            }
            if total == 0 {
                return None;
            }
            parse_http_banner(&String::from_utf8_lossy(&buf[..total]))
        }
        554 => {
            let _ = stream.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n");
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).ok()?;
            if n == 0 {
                return None;
            }
            parse_rtsp_banner(&String::from_utf8_lossy(&buf[..n]))
        }
        _ => None,
    }
}

/// Cleans a TCP greeting banner (skipping Telnet IAC negotiation bytes) to one
/// printable line, capped at 96 chars.
pub fn clean_banner_line(raw: &[u8]) -> Option<String> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        // Telnet IAC (0xff) + command + option (3 bytes) or 2-byte command.
        if raw[i] == 0xff {
            i += if i + 1 < raw.len() && matches!(raw[i + 1], 0xfb..=0xfe) { 3 } else { 2 };
            continue;
        }
        if raw[i] == b'\r' || raw[i] == b'\n' {
            if !bytes.is_empty() {
                break;
            }
            i += 1;
            continue;
        }
        if raw[i].is_ascii_graphic() || raw[i] == b' ' {
            bytes.push(raw[i]);
        }
        i += 1;
    }
    let s = String::from_utf8_lossy(&bytes).trim().to_string();
    let s: String = s.chars().take(96).collect();
    (s.len() >= 3).then_some(s)
}

/// Extracts `<title>` and/or `Server:` header from an HTTP response.
pub fn parse_http_banner(raw: &str) -> Option<String> {
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));
    let server = headers
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("server").then(|| v.trim())
        })
        .filter(|s| !s.is_empty());
    let title = extract_html_title(body);
    let combined = match (title.as_deref(), server) {
        (Some(t), Some(s)) if !t.eq_ignore_ascii_case(s) => format!("{t} ({s})"),
        (Some(t), _) => t.to_string(),
        (None, Some(s)) => s.to_string(),
        (None, None) => return None,
    };
    let clean: String = combined
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(96)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let after_open = start_tag + lower[start_tag..].find('>')? + 1;
    let end_rel = lower[after_open..].find("</title>")?;
    let title = html.get(after_open..after_open + end_rel)?;
    let collapsed = title
        .replace("&amp;", "&")
        .replace("&ndash;", "-")
        .replace("&mdash;", "-")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!collapsed.is_empty()).then_some(collapsed)
}

/// Extracts `Server:` header from an RTSP OPTIONS response.
pub fn parse_rtsp_banner(raw: &str) -> Option<String> {
    raw.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("server") {
            let s: String = v.trim().chars().take(96).collect();
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::rdata::{A, PTR, SRV, TXT};
    use simple_dns::ResourceRecord;

    #[test]
    fn a_refused_port_is_an_answer() {
        // This computer refuses closed ports straight away.
        assert!(check_ports_with_banners(Ipv4Addr::LOCALHOST).answered);
    }

    #[test]
    fn parses_macos_arp_with_expiry() {
        let text = "Neighbor                Linklayer Address Expire(O) Expire(I)          Netif Refs Prbs\n\
192.168.0.1             0:11:22:33:44:55  2m25s     2m11s          en0    1\n\
192.168.0.7             (incomplete)      expired   expired        en0    1  3\n\
192.168.0.103           72:00:00:00:a0:01 1m3s      4s             en0    1\n\
192.168.0.255           ff:ff:ff:ff:ff:ff (none)    (none)         en0\n\
224.0.0.251             1:0:5e:0:0:fb     (none)    (none)         en0\n\
10.8.0.2                0:aa:bb:cc:dd:ee  1m0s      1m0s           utun3  1\n";
        assert_eq!(
            parse_bsd_arp_long(text, "en0"),
            vec![
                ArpEntry {
                    ip: Ipv4Addr::new(192, 168, 0, 1),
                    mac: "00:11:22:33:44:55".into(),
                    heard_expire_s: Some(131),
                    state: None,
                    answered_s: None,
                },
                ArpEntry {
                    ip: Ipv4Addr::new(192, 168, 0, 103),
                    mac: "72:00:00:00:a0:01".into(),
                    heard_expire_s: Some(4),
                    state: None,
                    answered_s: None,
                },
            ]
        );
        assert_eq!(parse_expiry("1h2m3s"), Some(3723));
        assert_eq!(parse_expiry("(none)"), None);
        assert_eq!(parse_expiry("12"), None);
    }

    #[test]
    fn arp_memory_spots_fresh_answers_only() {
        let e = |ip: u8, mac: &str, exp: Option<u32>| ArpEntry {
            ip: Ipv4Addr::new(10, 0, 0, ip),
            mac: mac.into(),
            heard_expire_s: exp,
            state: None,
            answered_s: None,
        };
        let mut m = ArpMemory::default();
        // The first reading is a baseline, even for entries that look new.
        assert!(m.fresh(&[e(1, "aa", Some(120)), e(2, "bb", Some(90))], 0).is_empty());
        // 60 s later: .1's timer was reset (it answered), .2's just ran down,
        // and .3 is a new entry.
        let f = m.fresh(&[e(1, "aa", Some(150)), e(2, "bb", Some(30)), e(3, "cc", None)], 60_000);
        assert_eq!(f, HashSet::from([Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 3)]));
        // A different MAC on a known address counts too.
        let f = m.fresh(&[e(2, "dd", Some(10))], 70_000);
        assert_eq!(f, HashSet::from([Ipv4Addr::new(10, 0, 0, 2)]));
    }

    #[test]
    fn parses_ip_neigh_states_and_ages() {
        let text = "192.168.1.1 lladdr 02:00:00:00:00:01 ref 1 used 207/0/207probes 4 REACHABLE \n\
192.168.1.2 dev wlan0 lladdr 02:00:00:00:00:02 used 900/905/880 probes 1 STALE\n\
192.168.1.3 lladdr 02:00:00:00:00:03 router ref 1 used 2/40/2 probes 0 DELAY\n\
192.168.1.4 lladdr 02:00:00:00:00:04 used 9/9/9 probes 6 FAILED\n\
192.168.1.5  used 9/9/9 probes 6 INCOMPLETE\n\
192.168.1.6 lladdr 02:00:00:00:00:06 PERMANENT\n";
        let got: Vec<_> = parse_ip_neigh(text).iter().map(|e| (e.ip.octets()[3], e.state.unwrap(), e.answered_s)).collect();
        use NeighbourState::*;
        assert_eq!(got, [(1, Reachable, Some(0)), (2, Stale, Some(905)), (3, Checking, Some(40)), (6, Fixed, None)]);
    }

    #[test]
    fn neighbour_state_counts_only_with_a_recent_answer() {
        let e = |state, answered_s| ArpEntry { state: Some(state), answered_s, ..entry("10.0.0.7", "02:00:00:00:00:07").unwrap() };
        use NeighbourState::*;
        for (state, age, here) in [
            (Reachable, None, true),
            (Reachable, Some(10), true),
            (Stale, Some(60), true),
            // Long gone, or no way to tell.
            (Stale, Some(900), false),
            (Stale, None, false),
            (Checking, None, false),
            (Checking, Some(900), false),
            (Fixed, Some(1), false),
        ] {
            let mut m = ArpMemory::default();
            // The first reading, and again once the entry is known.
            for now in [0, 60_000] {
                assert_eq!(!m.fresh(&[e(state, age)], now).is_empty(), here, "{state:?} {age:?}");
            }
        }
        // Newly listed since the first reading.
        for (age, here) in [(Some(130), true), (Some(900), false), (None, true)] {
            let mut m = ArpMemory::default();
            m.fresh(&[], 0);
            assert_eq!(!m.fresh(&[e(Stale, age)], 60_000).is_empty(), here, "{age:?}");
        }
        assert!(awaits_answer(&[e(Checking, None)], |_| false));
        assert!(!awaits_answer(&[e(Checking, None)], |_| true));
        assert!(!awaits_answer(&[e(Stale, None)], |_| false));
    }

    #[test]
    fn parses_linux_arp() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
192.168.1.1      0x1         0x2         a4:91:b1:00:00:01     *        wlan0\n\
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        wlan0\n\
172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        docker0\n";
        let e = parse_linux_arp(text, "wlan0");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].mac, "a4:91:b1:00:00:01");
    }

    #[test]
    fn parses_mdns_announcement() {
        let src = Ipv4Addr::new(192, 168, 0, 42);
        let mut p = Packet::new_reply(0);
        p.answers.push(ResourceRecord::new(
            Name::new_unchecked("_googlecast._tcp.local"),
            CLASS::IN,
            120,
            RData::PTR(PTR(Name::new_unchecked("Living Room TV._googlecast._tcp.local"))),
        ));
        let mut txt = TXT::new();
        txt.add_string("md=Chromecast Ultra").unwrap();
        p.additional_records.push(ResourceRecord::new(
            Name::new_unchecked("Living Room TV._googlecast._tcp.local"),
            CLASS::IN,
            120,
            RData::TXT(txt),
        ));
        p.additional_records.push(ResourceRecord::new(
            Name::new_unchecked("Living Room TV._googlecast._tcp.local"),
            CLASS::IN,
            120,
            RData::SRV(SRV {
                priority: 0,
                weight: 0,
                port: 8009,
                target: Name::new_unchecked("chromecast-1234.local"),
            }),
        ));
        p.additional_records.push(ResourceRecord::new(
            Name::new_unchecked("chromecast-1234.local"),
            CLASS::IN,
            120,
            RData::A(A {
                address: u32::from(src),
            }),
        ));
        let info = parse_mdns(src, &p.build_bytes_vec().unwrap()).unwrap();
        assert_eq!(info.hostname.as_deref(), Some("chromecast-1234"));
        assert_eq!(info.friendly_name.as_deref(), Some("Living Room TV"));
        assert_eq!(info.model.as_deref(), Some("Chromecast Ultra"));
        assert_eq!(info.services, BTreeSet::from(["googlecast".to_string()]));
    }

    #[test]
    fn parses_reverse_lookup_answers() {
        let src = Ipv4Addr::new(192, 168, 0, 107);
        let mut p = Packet::new_reply(0);
        p.answers.push(ResourceRecord::new(
            Name::new_unchecked("107.0.168.192.in-addr.arpa"),
            CLASS::IN,
            120,
            RData::PTR(PTR(Name::new_unchecked("Jordens-iPhone.local"))),
        ));
        let info = parse_mdns(src, &p.build_bytes_vec().unwrap()).unwrap();
        assert_eq!(info.hostname.as_deref(), Some("Jordens-iPhone"));
        assert!(info.services.is_empty());
        // An answer about some other address is ignored.
        assert!(parse_mdns(Ipv4Addr::new(192, 168, 0, 9), &p.build_bytes_vec().unwrap()).is_none());
    }

    #[test]
    fn ignores_known_answers_in_other_devices_queries() {
        // An iPad asking for companion-link services lists the ones it knows,
        // including this Mac's; that's not the iPad's own name.
        let mut p = Packet::new_query(0);
        p.questions.push(Question::new(
            Name::new_unchecked("_companion-link._tcp.local"),
            TYPE::PTR.into(),
            CLASS::IN.into(),
            false,
        ));
        p.answers.push(ResourceRecord::new(
            Name::new_unchecked("_companion-link._tcp.local"),
            CLASS::IN,
            4500,
            RData::PTR(PTR(Name::new_unchecked("Alex’s MacBook Pro._companion-link._tcp.local"))),
        ));
        assert!(parse_mdns(Ipv4Addr::new(192, 168, 0, 103), &p.build_bytes_vec().unwrap()).is_none());
    }

    #[test]
    fn skips_services_a_sleep_proxy_answers_for_another_host() {
        let src = Ipv4Addr::new(192, 168, 0, 20);
        let mut p = Packet::new_reply(0);
        p.answers.push(ResourceRecord::new(
            Name::new_unchecked("_smb._tcp.local"),
            CLASS::IN,
            120,
            RData::PTR(PTR(Name::new_unchecked("Office Mac._smb._tcp.local"))),
        ));
        p.additional_records.push(ResourceRecord::new(
            Name::new_unchecked("Office Mac._smb._tcp.local"),
            CLASS::IN,
            120,
            RData::SRV(SRV { priority: 0, weight: 0, port: 445, target: Name::new_unchecked("office-mac.local") }),
        ));
        p.additional_records.push(ResourceRecord::new(
            Name::new_unchecked("office-mac.local"),
            CLASS::IN,
            120,
            RData::A(A { address: u32::from(Ipv4Addr::new(192, 168, 0, 31)) }),
        ));
        assert!(parse_mdns(src, &p.build_bytes_vec().unwrap()).is_none());
        // The Mac itself sending the same response is fine.
        let info = parse_mdns(Ipv4Addr::new(192, 168, 0, 31), &p.build_bytes_vec().unwrap()).unwrap();
        assert_eq!(info.friendly_name.as_deref(), Some("Office Mac"));
        assert_eq!(info.hostname.as_deref(), Some("office-mac"));
    }

    #[test]
    fn ignores_plain_queries() {
        let mut p = Packet::new_query(0);
        p.questions.push(Question::new(
            Name::new_unchecked("_airplay._tcp.local"),
            TYPE::PTR.into(),
            CLASS::IN.into(),
            false,
        ));
        assert!(parse_mdns(Ipv4Addr::new(10, 0, 0, 2), &p.build_bytes_vec().unwrap()).is_none());
    }

    #[test]
    fn extracts_upnp_description_tags() {
        let xml = "<root><device><friendlyName>NAS &amp; Media</friendlyName><manufacturer>Synology</manufacturer><modelName>DS220+</modelName></device></root>";
        assert_eq!(xml_tag(xml, "friendlyName").as_deref(), Some("NAS & Media"));
        assert_eq!(xml_tag(xml, "modelName").as_deref(), Some("DS220+"));
        assert_eq!(xml_tag(xml, "serialNumber"), None);
    }

    #[test]
    fn parses_http_rtsp_and_telnet_banners() {
        let http = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><title>TP-Link &amp; Router</title></head></html>";
        assert_eq!(parse_http_banner(http).as_deref(), Some("TP-Link & Router (nginx/1.24.0)"));
        assert_eq!(parse_http_banner("HTTP/1.0 401 Unauthorized\r\nServer: lighttpd/1.4\r\n\r\n").as_deref(), Some("lighttpd/1.4"));
        assert_eq!(parse_http_banner("not http"), None);

        let rtsp = "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision/1.0\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n";
        assert_eq!(parse_rtsp_banner(rtsp).as_deref(), Some("Hikvision/1.0"));

        // Telnet IAC sequences stripped, SSH greeting preserved.
        let telnet = [0xff, 0xfd, 0x18, 0xff, 0xfb, 0x01, b'B', b'u', b's', b'y', b'B', b'o', b'x', b'\r', b'\n'];
        assert_eq!(clean_banner_line(&telnet).as_deref(), Some("BusyBox"));
        assert_eq!(clean_banner_line(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n").as_deref(), Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"));
    }

    #[test]
    fn grabs_real_loopback_ssh_and_http_banners() {
        let ssh_ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ssh_port = ssh_ln.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = ssh_ln.accept() {
                let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n");
            }
        });
        let mut s = TcpStream::connect(("127.0.0.1", ssh_port)).unwrap();
        assert_eq!(grab_banner(&mut s, 22).as_deref(), Some("SSH-2.0-OpenSSH_9.6"));

        let http_ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http_ln.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = http_ln.accept() {
                let mut req = [0u8; 256];
                let _ = s.read(&mut req);
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\nServer: HomeAssistant\r\n\r\n<title>Home Assistant</title>");
            }
        });
        let mut s = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
        assert_eq!(grab_banner(&mut s, 80).as_deref(), Some("Home Assistant (HomeAssistant)"));
    }
}
