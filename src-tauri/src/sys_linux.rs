//! Linux readers for the details macOS gets from its own tools: Wi-Fi and the
//! DHCP lease from NetworkManager, the firewall, startup items, paired
//! Bluetooth devices from BlueZ, and per-app traffic from `ss`. None of them
//! needs root, and each returns `None` when the tool or service isn't there.
//! The parsers are compiled for tests on every system.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::apps::Row;
use crate::audit::LaunchParsed;
use crate::bluetooth::{BtInfo, Controller, PairedDevice};
use crate::net::Lease;
use crate::wifi::{normalize_bssid, FirewallInfo, Network, WifiInfo};
use std::collections::HashMap;
use std::net::SocketAddr;

/// Runs a command with untranslated output. `None` if it's missing or failed.
fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = crate::util::quiet_command(program).args(args).env("LC_ALL", "C").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

// ---------------------------------------------------------------- Wi-Fi

const WIFI_FIELDS: &str = "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY";

pub fn wifi(interface: &str) -> Option<WifiInfo> {
    let list = run("nmcli", &["-t", "-f", WIFI_FIELDS, "device", "wifi", "list", "ifname", interface, "--rescan", "no"])?;
    let mut info = parse_nmcli_wifi(&list, interface)?;
    if let Some((rssi, noise)) = std::fs::read_to_string("/proc/net/wireless").ok().and_then(|t| parse_proc_wireless(&t, interface)) {
        info.current.rssi = Some(rssi);
        info.current.noise = noise;
    }
    Some(info)
}

/// Splits a line of `nmcli -t`, where a colon inside a value is written `\:`.
fn split_terse(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.last_mut().unwrap().extend(chars.next()),
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

/// NetworkManager's `WPA1 WPA2`, `WPA2 802.1X`, `` … as the app's labels.
fn nm_security(raw: &str) -> String {
    let has = |t: &str| raw.split_whitespace().any(|x| x == t);
    let kind = if has("802.1X") { "Enterprise" } else { "Personal" };
    match (has("WPA1"), has("WPA2"), has("WPA3")) {
        (true, true, _) => format!("WPA/WPA2 {kind}"),
        (true, false, _) => format!("WPA {kind}"),
        (_, true, true) => format!("WPA2/WPA3 {kind}"),
        (_, true, _) => format!("WPA2 {kind}"),
        (_, _, true) => format!("WPA3 {kind}"),
        _ if has("WEP") => "WEP".into(),
        _ if raw.contains("OWE") => "Enhanced Open".into(),
        _ if raw.is_empty() || raw == "--" => "Open (no password)".into(),
        _ => raw.into(),
    }
}

fn parse_nmcli_wifi(text: &str, interface: &str) -> Option<WifiInfo> {
    let mut current = None;
    let mut rate = None;
    let mut nearby = Vec::new();
    for f in text.lines().map(split_terse).filter(|f| f.len() == 8) {
        let mhz: Option<u32> = f[4].split_whitespace().next().and_then(|v| v.parse().ok());
        let n = Network {
            ssid: Some(f[1].clone()).filter(|s| !s.is_empty() && s != "--"),
            bssid: normalize_bssid(&f[2]),
            channel: f[3].parse().ok(),
            band: mhz.and_then(crate::wifi::band_of_mhz),
            security: Some(nm_security(&f[7])),
            // NetworkManager gives 0-100, which it makes from -100 to -50 dBm.
            rssi: f[6].parse::<i32>().ok().map(|q| q / 2 - 100),
            ..Default::default()
        };
        if f[0] == "*" && current.is_none() {
            rate = f[5].split_whitespace().next().and_then(|v| v.parse().ok());
            current = Some(n);
        } else {
            nearby.push(n);
        }
    }
    Some(WifiInfo {
        interface: interface.to_string(),
        current: current?,
        rate_mbps: rate,
        nearby,
        ..Default::default()
    })
}

/// Signal and noise in dBm from `/proc/net/wireless`. Drivers that don't
/// measure noise report -256.
fn parse_proc_wireless(text: &str, interface: &str) -> Option<(i32, Option<i32>)> {
    let line = text.lines().find_map(|l| l.trim().strip_prefix(interface)?.strip_prefix(':'))?;
    let mut cols = line.split_whitespace().skip(2).map(|v| v.trim_end_matches('.').parse::<i32>().ok());
    let level = cols.next()?.filter(|v| (-120..0).contains(v))?;
    Some((level, cols.next().flatten().filter(|v| (-120..0).contains(v))))
}

// ---------------------------------------------------------------- DHCP lease

pub fn dhcp_lease(interface: &str) -> Option<Lease> {
    parse_nmcli_dhcp(&run("nmcli", &["-t", "-f", "DHCP4", "device", "show", interface])?)
}

fn parse_nmcli_dhcp(text: &str) -> Option<Lease> {
    let value = |key: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?.1.split_once(" = ")?;
            (k.trim() == key).then(|| v.trim().replace('\\', "")).filter(|v| !v.is_empty())
        })
    };
    let lease = Lease {
        server: value("dhcp_server_identifier"),
        lease_s: value("dhcp_lease_time").and_then(|v| v.parse().ok()),
        domain: value("domain_name"),
    };
    (lease != Lease::default()).then_some(lease)
}

// ---------------------------------------------------------------- firewall

/// ufw (Ubuntu, Debian, Mint) or firewalld (Fedora, openSUSE). `None` when
/// neither is installed: the rules themselves can only be read by root, so
/// NetWatch doesn't guess.
pub fn firewall() -> Option<FirewallInfo> {
    let ufw = std::fs::read_to_string("/etc/ufw/ufw.conf").ok().map(|t| ufw_enabled(&t));
    let has_firewalld = ["/usr/sbin/firewalld", "/usr/bin/firewalld"].iter().any(|p| std::path::Path::new(p).exists());
    let firewalld = has_firewalld.then(|| run("systemctl", &["is-active", "firewalld"]).is_some());
    if ufw.is_none() && firewalld.is_none() {
        return None;
    }
    Some(FirewallInfo {
        enabled: ufw == Some(true) || firewalld == Some(true),
        ..Default::default()
    })
}

fn ufw_enabled(conf: &str) -> bool {
    conf.lines().any(|l| l.trim().to_lowercase().replace('"', "") == "enabled=yes")
}

// ---------------------------------------------------------------- startup items

/// Reads an autostart `.desktop` file or a systemd `.service` unit.
pub fn parse_startup(text: &str, file_name: &str) -> Option<LaunchParsed> {
    let desktop = file_name.ends_with(".desktop");
    let section = if desktop { "[Desktop Entry]" } else { "[Service]" };
    let mut inside = false;
    let mut exec = None;
    let mut name = None;
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            inside = l == section;
        } else if inside {
            match l.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
                Some(("Exec" | "ExecStart", v)) if exec.is_none() && !v.is_empty() => exec = Some(v.to_string()),
                Some(("Name", v)) if desktop => name = Some(v.to_string()),
                Some(("Hidden", "true")) if desktop => return None,
                _ => {}
            }
        }
    }
    // systemd allows prefixes such as `-` and `@` before the program.
    let exec = exec?;
    let mut words = split_command(exec.trim_start_matches(['-', '@', '+', '!', ':'])).into_iter();
    // `env NAME=value program` runs `program`.
    let mut program = words.next()?;
    while program.ends_with("env") || program.contains('=') {
        program = words.next()?;
    }
    Some(LaunchParsed {
        // Two folders can hold files with one name, so the file name is part of it.
        label: name.map_or_else(|| file_name.to_string(), |n| format!("{n} ({file_name})")),
        program: Some(program),
        args: words.collect(),
        run_at_load: true,
    })
}

/// Splits a command line on spaces outside quotes.
fn split_command(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            None => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

// ---------------------------------------------------------------- Bluetooth

/// Paired devices from BlueZ, asked once over D-Bus. `None` without Bluetooth.
pub fn paired_bluetooth() -> Option<BtInfo> {
    parse_bluez(&run(
        "busctl",
        &["--json=short", "--timeout=5", "call", "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"],
    )?)
}

fn parse_bluez(json: &str) -> Option<BtInfo> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let objects = v.get("data")?.get(0)?.as_object()?;
    let prop = |o: &serde_json::Value, iface: &str, key: &str| o.get(iface)?.get(key)?.get("data").cloned();
    let text = |o: &serde_json::Value, iface: &str, key: &str| prop(o, iface, key)?.as_str().map(String::from);
    let flag = |o: &serde_json::Value, iface: &str, key: &str| prop(o, iface, key).and_then(|v| v.as_bool()).unwrap_or(false);
    const DEV: &str = "org.bluez.Device1";
    const ADAPTER: &str = "org.bluez.Adapter1";
    let controller = objects.values().find(|o| o.get(ADAPTER).is_some()).map(|o| Controller {
        powered: flag(o, ADAPTER, "Powered"),
        chipset: None,
        address: text(o, ADAPTER, "Address"),
        discoverable: flag(o, ADAPTER, "Discoverable"),
    });
    let mut paired: Vec<PairedDevice> = objects
        .values()
        .filter(|o| flag(o, DEV, "Paired"))
        .map(|o| {
            let address = text(o, DEV, "Address").map(|a| a.to_lowercase());
            let name = text(o, DEV, "Alias").or_else(|| address.clone()).unwrap_or_default();
            PairedDevice {
                key: format!("paired:{}", address.as_deref().unwrap_or(&name)),
                connected: flag(o, DEV, "Connected"),
                kind: text(o, DEV, "Icon").map(|i| bluez_kind(&i).to_string()),
                battery: prop(o, "org.bluez.Battery1", "Percentage")
                    .and_then(|p| p.as_u64())
                    .map(|p| vec![("Battery".to_string(), p.min(100) as u8)])
                    .unwrap_or_default(),
                rssi: prop(o, DEV, "RSSI").and_then(|r| r.as_i64()).map(|r| r as i32),
                name,
                address,
                ..Default::default()
            }
        })
        .collect();
    paired.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| a.name.cmp(&b.name)));
    (controller.is_some() || !paired.is_empty()).then_some(BtInfo { controller, paired })
}

/// BlueZ's freedesktop icon name as a word for the page.
fn bluez_kind(icon: &str) -> &str {
    match icon {
        "audio-headphones" => "Headphones",
        "audio-headset" => "Headset",
        "audio-card" => "Speaker",
        "input-keyboard" => "Keyboard",
        "input-mouse" => "Mouse",
        "input-gaming" => "Gamepad",
        "input-tablet" => "Tablet",
        "phone" => "Phone",
        "computer" => "Computer",
        "printer" => "Printer",
        other => other,
    }
}

// ---------------------------------------------------------------- per-app traffic

/// Running totals per process. `ss` lists only sockets that are open now, so
/// the bytes of each socket are added up as they grow and kept after it closes.
#[derive(Default)]
pub struct SocketTotals {
    sockets: HashMap<(u32, String), (u64, u64)>,
    apps: HashMap<u32, (String, u64, u64)>,
}

/// TCP only: Linux keeps no per-socket byte counts for UDP, so QUIC is missed.
pub fn app_rows(totals: &mut SocketTotals) -> Option<Vec<Row>> {
    Some(totals.update(&run("ss", &["-tinpH"])?))
}

impl SocketTotals {
    fn update(&mut self, ss: &str) -> Vec<Row> {
        let mut open = HashMap::new();
        let mut head: Option<(String, u32, String)> = None;
        for line in ss.lines() {
            if !line.starts_with(char::is_whitespace) {
                head = parse_ss_head(line);
                continue;
            }
            let Some((name, pid, ends)) = head.take() else { continue };
            let field = |key: &str| line.split_whitespace().find_map(|w| w.strip_prefix(key)?.parse::<u64>().ok()).unwrap_or(0);
            let (rx, tx) = (field("bytes_received:"), field("bytes_acked:"));
            let key = (pid, ends);
            let (prx, ptx) = self.sockets.get(&key).copied().filter(|p| p.0 <= rx && p.1 <= tx).unwrap_or((0, 0));
            let t = self.apps.entry(pid).or_insert_with(|| (name.clone(), 0, 0));
            if t.0 != name {
                *t = (name, 0, 0); // The pid was reused.
            }
            t.1 += rx - prx;
            t.2 += tx - ptx;
            open.insert(key, (rx, tx));
        }
        self.sockets = open;
        // Forget processes that are gone, but not ones that just have no socket open.
        if cfg!(target_os = "linux") && !cfg!(test) {
            self.apps.retain(|pid, _| std::path::Path::new(&format!("/proc/{pid}")).exists());
        }
        self.apps.iter().map(|(pid, (n, rx, tx))| (n.clone(), *pid, *rx, *tx)).collect()
    }
}

/// `ESTAB 0 0 192.168.0.5:4242 1.2.3.4:443 users:(("firefox",pid=12,fd=4))`
/// → the process, its pid and both ends. Loopback connections are left out.
fn parse_ss_head(line: &str) -> Option<(String, u32, String)> {
    let mut cols = line.split_whitespace();
    let (local, remote) = (cols.nth(3)?, cols.next()?);
    let addr: SocketAddr = remote.parse().ok()?;
    let ip = addr.ip().to_canonical();
    if ip.is_loopback() {
        return None;
    }
    let users = line.split_once("users:((\"")?.1;
    let (name, rest) = users.split_once("\",pid=")?;
    let pid = rest.split(',').next()?.parse().ok()?;
    Some((name.to_string(), pid, format!("{local} {remote}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_current_and_nearby_networks_from_nmcli() {
        let text = "*:Home\\: 5G:02\\:11\\:22\\:33\\:44\\:01:44:5220 MHz:540 Mbit/s:82:WPA2 WPA3\n :Cafe:02\\:11\\:22\\:33\\:44\\:02:6:2437 MHz:130 Mbit/s:40:\n ::02\\:11\\:22\\:33\\:44\\:03:1:2412 MHz:54 Mbit/s:20:WPA1 WPA2\n";
        let w = parse_nmcli_wifi(text, "wlan0").unwrap();
        assert_eq!(w.current.ssid.as_deref(), Some("Home: 5G"));
        assert_eq!(w.current.bssid.as_deref(), Some("02:11:22:33:44:01"));
        assert_eq!((w.current.channel, w.current.band.as_deref()), (Some(44), Some("5 GHz")));
        assert_eq!(w.current.security.as_deref(), Some("WPA2/WPA3 Personal"));
        assert_eq!((w.current.rssi, w.rate_mbps), (Some(-59), Some(540)));
        assert_eq!(w.nearby.len(), 2);
        assert_eq!(w.nearby[0].security.as_deref(), Some("Open (no password)"));
        assert_eq!(w.nearby[1].ssid, None);
        assert_eq!(w.nearby[1].security.as_deref(), Some("WPA/WPA2 Personal"));
        assert_eq!(parse_nmcli_wifi(" :Cafe:02\\:11\\:22\\:33\\:44\\:02:6:2437 MHz:130 Mbit/s:40:\n", "wlan0"), None);
    }

    #[test]
    fn weak_security_keeps_the_labels_the_alerts_look_for() {
        for (raw, weak) in [("", 2), ("WEP", 2), ("WPA1", 1), ("WPA1 WPA2", 1), ("WPA2", 0), ("WPA2 802.1X", 0), ("WPA3", 0)] {
            assert_eq!(crate::wifi::security_weakness(&nm_security(raw)), weak, "{raw:?}");
        }
    }

    #[test]
    fn reads_signal_from_proc() {
        let text = "Inter-| sta-|   Quality        |   Discarded packets\n face | tus | link level noise |  nwid\nwlp2s0: 0000   58.  -52.  -256        0      0\n";
        assert_eq!(parse_proc_wireless(text, "wlp2s0"), Some((-52, None)));
        assert_eq!(parse_proc_wireless(text, "eth0"), None);
    }

    #[test]
    fn reads_the_lease_from_nmcli() {
        let text = "DHCP4.OPTION[1]:dhcp_lease_time = 86400\nDHCP4.OPTION[2]:dhcp_server_identifier = 192.168.0.1\nDHCP4.OPTION[3]:domain_name = home\nDHCP4.OPTION[4]:requested_domain_name = 1\n";
        let l = parse_nmcli_dhcp(text).unwrap();
        assert_eq!((l.server.as_deref(), l.lease_s, l.domain.as_deref()), (Some("192.168.0.1"), Some(86400), Some("home")));
        assert_eq!(parse_nmcli_dhcp(""), None);
    }

    #[test]
    fn reads_ufw_state() {
        assert!(ufw_enabled("# comment\nENABLED=yes\nLOGLEVEL=low\n"));
        assert!(!ufw_enabled("ENABLED=no\n"));
    }

    #[test]
    fn reads_autostart_entries_and_units() {
        let d = parse_startup("[Desktop Entry]\nName=Sync\nExec=env QT=1 \"/opt/My Sync/sync\" --tray\n[Desktop Action x]\nExec=/bin/other\n", "sync.desktop").unwrap();
        assert_eq!((d.label.as_str(), d.program.as_deref()), ("Sync (sync.desktop)", Some("/opt/My Sync/sync")));
        assert_eq!(d.args, ["--tray"]);
        assert_eq!(parse_startup("[Desktop Entry]\nExec=/bin/x\nHidden=true\n", "x.desktop"), None);
        let u = parse_startup("[Unit]\nDescription=x\n[Service]\nExecStartPre=/bin/true\nExecStart=-/tmp/evil --go\n", "evil.service").unwrap();
        assert_eq!((u.label.as_str(), u.program.as_deref()), ("evil.service", Some("/tmp/evil")));
        assert!(crate::audit::launch_risk(&u, None).is_some());
    }

    #[test]
    fn reads_paired_devices_from_bluez() {
        let json = r#"{"type":"a{oa{sa{sv}}}","data":[{"/org/bluez/hci0":{"org.bluez.Adapter1":{"Address":{"type":"s","data":"02:00:00:00:00:01"},"Powered":{"type":"b","data":true},"Discoverable":{"type":"b","data":false}}},
          "/org/bluez/hci0/dev_1":{"org.bluez.Device1":{"Address":{"type":"s","data":"02:00:00:00:00:AA"},"Alias":{"type":"s","data":"Buds"},"Icon":{"type":"s","data":"audio-headset"},"Paired":{"type":"b","data":true},"Connected":{"type":"b","data":true}},"org.bluez.Battery1":{"Percentage":{"type":"y","data":62}}},
          "/org/bluez/hci0/dev_2":{"org.bluez.Device1":{"Address":{"type":"s","data":"02:00:00:00:00:BB"},"Alias":{"type":"s","data":"Stranger"},"Paired":{"type":"b","data":false}}}}]}"#;
        let i = parse_bluez(json).unwrap();
        assert!(i.controller.unwrap().powered);
        assert_eq!(i.paired.len(), 1);
        let p = &i.paired[0];
        assert_eq!((p.name.as_str(), p.kind.as_deref(), p.connected), ("Buds", Some("Headset"), true));
        assert_eq!(p.key, "paired:02:00:00:00:00:aa");
        assert_eq!(p.battery, [("Battery".to_string(), 62)]);
    }

    #[test]
    fn adds_up_bytes_as_sockets_come_and_go() {
        let line = |port: u16, rx: u64, tx: u64| {
            format!("ESTAB 0 0 192.168.0.5:{port} 203.0.113.4:443 users:((\"firefox\",pid=12,fd=4))\n\t cubic rto:204 bytes_sent:{tx} bytes_acked:{tx} bytes_received:{rx} segs_out:9\n")
        };
        let mut t = SocketTotals::default();
        assert_eq!(t.update(&(line(1000, 500, 50) + &line(1001, 100, 10))), [("firefox".to_string(), 12, 600, 60)]);
        // One socket grew and the other closed: its bytes stay counted.
        assert_eq!(t.update(&line(1000, 700, 60)), [("firefox".to_string(), 12, 800, 70)]);
        assert_eq!(t.update(""), [("firefox".to_string(), 12, 800, 70)]);
        // Loopback and sockets without a visible owner are left out.
        let mut t = SocketTotals::default();
        assert!(t.update("ESTAB 0 0 127.0.0.1:5 127.0.0.1:6 users:((\"x\",pid=1,fd=4))\n\t bytes_received:5\nESTAB 0 0 10.0.0.1:5 10.0.0.2:6\n\t bytes_received:5\n").is_empty());
    }
}
