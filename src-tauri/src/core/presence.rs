//! Who is home: a light reachability check of known devices every minute,
//! online/offline transitions, and join/leave alerts for watched devices.
//! Also which networks have a baseline for "new device" alerts.

use super::monitor::{load_json, save_json};
use super::{apply_reply, describe, same_network, Core};
use crate::alerts::{AlertDraft, Severity};
use crate::discovery;
use crate::net;
use crate::ping;
use crate::store::{Device, DeviceStore, ONLINE_WINDOW_MS};
use crate::util::now_ms;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const PRESENCE_INTERVAL: Duration = Duration::from_secs(60);
/// Devices seen this recently also get a TCP probe when they ignore ping, so
/// we notice when they leave. Older ones only get a ping.
const TCP_PROBE_RECENT_MS: u64 = 30 * 60_000;
const MAX_TARGETS: usize = 256;

struct Target {
    ip: Ipv4Addr,
    mac: String,
    recent: bool,
}

impl Core {
    pub(super) fn start_presence(self: &Arc<Self>) {
        let core = self.clone();
        thread::spawn(move || loop {
            thread::sleep(PRESENCE_INTERVAL);
            if !core.scanning.load(Ordering::SeqCst) {
                // Pinging the old addresses after a move would file strangers
                // under the previous network.
                let known = core.net.read().unwrap().clone();
                if known.is_some_and(|k| net::default_net().is_ok_and(|n| !same_network(&k, &n))) {
                    core.check_network();
                }
                core.presence_check();
            }
        });
    }

    fn presence_check(&self) {
        let Some(net) = self.net.read().unwrap().clone() else { return };
        let now = now_ms();
        let targets: Vec<Target> = {
            let store = self.store.lock().unwrap();
            let mut v: Vec<_> = store
                .devices
                .values()
                .filter(|d| !d.is_self && store.holds_ip(d))
                .filter_map(|d| Some((d.ip.parse::<Ipv4Addr>().ok()?, d)))
                .filter(|(ip, _)| self.in_subnet(*ip))
                .collect();
            v.sort_by_key(|(_, d)| Reverse(d.last_seen));
            v.truncate(MAX_TARGETS);
            v.into_iter()
                .map(|(ip, d)| Target {
                    ip,
                    mac: d.mac.clone(),
                    recent: now.saturating_sub(d.last_seen) < TCP_PROBE_RECENT_MS,
                })
                .collect()
        };
        let ips: Vec<Ipv4Addr> = targets.iter().map(|t| t.ip).collect();
        let mut replies = ping::ping_many(&ips, Duration::from_secs(2)).unwrap_or_default();
        let probe: Vec<Ipv4Addr> = targets
            .iter()
            .filter(|t| t.recent && !replies.contains_key(&t.ip))
            .map(|t| t.ip)
            .collect();
        if !probe.is_empty() {
            replies.extend(ping::tcp_probe_many(&probe, Duration::from_millis(900)));
        }
        // The ARP table knows who holds each address right now, which beats
        // our records if a lease moved to another device.
        let mut table = discovery::read_arp_table(&net.interface, net.ip);
        let mut fresh = self.arp_memory.lock().unwrap().fresh(&table, now_ms());
        // Our ping made the OS ask quiet devices whether they're still there.
        // Sleeping phones do answer that, so wait for the outcome.
        if discovery::awaits_answer(&table, |ip| fresh.contains(&ip) || replies.contains_key(&ip)) {
            thread::sleep(discovery::NEIGHBOUR_CHECK);
            table = discovery::read_arp_table(&net.interface, net.ip);
            fresh.extend(self.arp_memory.lock().unwrap().fresh(&table, now_ms()));
        }
        let arp: HashMap<Ipv4Addr, String> = table.iter().map(|e| (e.ip, e.mac.clone())).collect();
        for t in &targets {
            if let Some(reply) = replies.get(&t.ip) {
                let mac = arp.get(&t.ip).unwrap_or(&t.mac);
                self.observe_with(mac, t.ip, "ping", None, |d| apply_reply(d, Some(*reply)));
            }
        }
        // Devices that only answered ARP: usually asleep, but still here.
        for e in table.iter().filter(|e| fresh.contains(&e.ip) && !replies.contains_key(&e.ip)) {
            if self.in_subnet(e.ip) {
                self.observe(&e.mac, e.ip, "arp", None);
            }
        }
        if let Some(mac) = &net.mac {
            self.observe(mac, net.ip, "self", None);
        }
        self.update_presence();
    }

    /// A scan of the network of router `gw` finished: its baseline moves on.
    pub(super) fn network_scanned(&self, gw: &str, started: u64) {
        let joined = {
            let mut book = self.networks.lock().unwrap();
            let before = book.clone();
            let joined = book.scanned(gw, now_ms());
            if *book != before {
                save_json(&self.dir.join("networks.json"), &*book);
            }
            joined
        };
        if joined {
            let store = self.store.lock().unwrap();
            let here = |d: &&Device| !d.is_self && !d.is_gateway && d.last_seen >= started;
            let others = store.devices.values().filter(here).count();
            let router = store.devices.get(gw).map(|d| d.ip.clone());
            drop(store);
            self.alert(new_network_alert(gw, router.as_deref(), others));
        }
    }

    /// Re-evaluates who is online and alerts on watched devices that joined
    /// or left the network this computer is on.
    pub(super) fn update_presence(&self) {
        let here = self.connected_gateway().filter(|g| self.networks.lock().unwrap().is_ready(g));
        let now = now_ms();
        let (flipped, moved) = {
            let mut store = self.store.lock().unwrap();
            let flipped = !store.update_online(now).is_empty();
            (flipped, self.presence.lock().unwrap().step(&store.devices, here.as_deref(), now))
        };
        if flipped {
            self.devices_dirty.store(true, Ordering::SeqCst);
        }
        for d in moved.iter().filter(|d| d.notify_presence) {
            let name = describe(d);
            let (verb, detail) = if d.online {
                ("joined", format!("{name} is back on the network at {}.", d.ip))
            } else {
                let mins = now_ms().saturating_sub(d.last_seen) / 60_000;
                (
                    "left",
                    format!("{name} stopped answering. It was last seen {mins} minutes ago at {}.", d.ip),
                )
            };
            self.alert(AlertDraft {
                severity: Severity::Info,
                kind: "presence",
                key: format!("{}:{verb}", d.mac),
                title: format!("{name} {verb} the network"),
                detail,
            });
        }
    }
}

// ------------------------------------------------------------ networks

/// How long a new network stays quiet. One scan misses sleeping devices, and
/// in a café people keep coming and going.
const SETTLE_MS: u64 = 30 * 60_000;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(super) struct NetworkBook {
    /// Keyed by the router's MAC address, like the DNS and DHCP baselines.
    networks: BTreeMap<String, KnownNetwork>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
struct KnownNetwork {
    first_scan: u64,
    /// The baseline is complete, so a device not seen here before is news.
    ready: bool,
}

impl NetworkBook {
    pub(super) fn is_ready(&self, gw: &str) -> bool {
        self.networks.get(gw).is_some_and(|n| n.ready)
    }

    /// Notes a finished scan. The first network ever is ready after one scan;
    /// later ones after a scan that ends `SETTLE_MS` or more past their first,
    /// so a second visit starts quietly too. Returns whether this is a new
    /// network, joined after others.
    fn scanned(&mut self, gw: &str, now: u64) -> bool {
        let first_ever = self.networks.is_empty();
        if let Some(n) = self.networks.get_mut(gw) {
            n.ready |= now.saturating_sub(n.first_scan) >= SETTLE_MS;
            return false;
        }
        self.networks.insert(gw.to_string(), KnownNetwork { first_scan: now, ready: first_ever });
        !first_ever
    }
}

/// Loads the known networks. The first start after the update builds them from
/// the saved devices: every router in there counts as known, and every device
/// as known on all of them, because a record only holds the last network and
/// they all had their "new device" alert already. `tidy` fills in networks
/// that older records lack.
pub(super) fn load_networks(path: &Path, store: &mut DeviceStore, tidy: impl FnOnce(&mut DeviceStore)) -> NetworkBook {
    // Records last saved by an older version have no list. Done before
    // tidying, whose guess at a network must not settle an unplaced device.
    for d in store.devices.values_mut().filter(|d| d.known_on.is_empty()) {
        d.known_on.extend(d.network.clone());
    }
    tidy(store);
    if path.exists() || store.devices.is_empty() {
        return load_json(path);
    }
    let routers: BTreeSet<String> = store.devices.values().filter_map(|d| d.network.clone()).collect();
    for d in store.devices.values_mut() {
        d.known_on.extend(routers.iter().cloned());
    }
    let known = KnownNetwork { first_scan: now_ms(), ready: true };
    let book = NetworkBook { networks: routers.into_iter().map(|r| (r, known.clone())).collect() };
    store.save();
    save_json(path, &book);
    book
}

fn new_network_alert(gw: &str, router_ip: Option<&str>, others: usize) -> AlertDraft {
    let found = match others {
        0 => "It found no other devices yet.".to_string(),
        1 => "It noted the 1 other device it found there without an alert.".to_string(),
        n => format!("It noted the {n} other devices it found there without an alert for each."),
    };
    AlertDraft {
        severity: Severity::Info,
        kind: "new_network",
        key: gw.to_string(),
        title: "This computer joined a new network".into(),
        detail: format!(
            "NetWatch hasn't been on this network before (router {}{gw}). {found} From half an hour on, it alerts you to devices that are new here. If you replaced your router at home, your device names and trusted devices are kept.",
            router_ip.map(|ip| format!("{ip}, ")).unwrap_or_default()
        ),
    }
}

// ------------------------------------------------------------ joins and leaves

/// A longer pause between looks means this computer slept or lost its
/// connection, and can't tell who came and went meanwhile.
const MAX_GAP_MS: u64 = 3 * 60_000;

/// Notices devices joining and leaving while this computer is there to see it.
#[derive(Default)]
pub(super) struct PresenceWatch {
    /// The network being watched, and since when without interruption.
    since: Option<(String, u64)>,
    last_look: u64,
    /// Whether each device was here at the last look.
    here: HashMap<String, bool>,
}

impl PresenceWatch {
    /// Compares who is here with the last look. `gateway` is the network this
    /// computer is connected to, `None` when it isn't. Returns who joined
    /// (`online`) or left.
    fn step(&mut self, devices: &BTreeMap<String, Device>, gateway: Option<&str>, now: u64) -> Vec<Device> {
        let Some(gw) = gateway else { return Vec::new() };
        if now.saturating_sub(self.last_look) > MAX_GAP_MS || self.since.as_ref().is_none_or(|(g, _)| g != gw) {
            self.since = Some((gw.to_string(), now));
            self.here.clear();
        }
        self.last_look = now;
        let since = self.since.as_ref().map_or(now, |(_, t)| *t);
        let mut moved = Vec::new();
        let mut here = HashMap::new();
        for d in devices.values().filter(|d| !d.is_self) {
            let is_here = d.online && d.network.as_deref() == Some(gw);
            // A device that changed its private address was here under the old one.
            let was_here = std::iter::once(&d.mac).chain(&d.aliases).any(|m| self.here.get(m) == Some(&true));
            // A sleeping device can take a while to show up, so someone who
            // appears right after we start looking may have been here all along.
            let joined = is_here && !was_here && now - since >= ONLINE_WINDOW_MS;
            // Not seen since we started looking: it left while we weren't.
            let left = !is_here && was_here && d.last_seen >= since;
            if joined || left {
                moved.push(d.clone());
            }
            here.insert(d.mac.clone(), is_here);
        }
        self.here = here;
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const HOME: &str = "02:00:00:00:00:aa";
    const CAFE: &str = "02:00:00:00:00:bb";
    const PHONE: &str = "02:00:00:00:00:05";
    const MIN: u64 = 60_000;
    const T0: u64 = 1_000 * MIN;

    /// One minute of NetWatch: `seen` answered on `gw`, then the look.
    fn look(w: &mut PresenceWatch, s: &mut DeviceStore, gw: Option<&str>, seen: &[&str], now: u64) -> Vec<(String, bool)> {
        for mac in seen {
            s.observe(mac, Ipv4Addr::new(192, 168, 1, 5), "ping", now);
            s.devices.get_mut(*mac).unwrap().network = gw.map(String::from);
        }
        s.update_online(now);
        w.step(&s.devices, gw, now).into_iter().map(|d| (d.mac, d.online)).collect()
    }

    fn store() -> DeviceStore {
        DeviceStore::load(PathBuf::from("/nonexistent/netwatch-presence"))
    }

    #[test]
    fn a_device_leaving_and_returning_is_noticed_once_each() {
        let (mut w, mut s) = (PresenceWatch::default(), store());
        for m in 0..10 {
            assert!(look(&mut w, &mut s, Some(HOME), &[PHONE], T0 + m * MIN).is_empty());
        }
        let away: Vec<_> = (10..20).flat_map(|m| look(&mut w, &mut s, Some(HOME), &[], T0 + m * MIN)).collect();
        assert_eq!(away, [(PHONE.to_string(), false)]);
        let back: Vec<_> = (20..30).flat_map(|m| look(&mut w, &mut s, Some(HOME), &[PHONE], T0 + m * MIN)).collect();
        assert_eq!(back, [(PHONE.to_string(), true)]);
    }

    #[test]
    fn this_computer_leaving_or_losing_wifi_moves_nobody() {
        let (mut w, mut s) = (PresenceWatch::default(), store());
        for m in 0..10 {
            look(&mut w, &mut s, Some(HOME), &[PHONE], T0 + m * MIN);
        }
        let mut moved = Vec::new();
        // Wi-Fi drops for 20 minutes, comes back, then a trip to the café and home.
        moved.extend((10..30).flat_map(|m| look(&mut w, &mut s, None, &[], T0 + m * MIN)));
        moved.extend((30..40).flat_map(|m| look(&mut w, &mut s, Some(HOME), &[PHONE], T0 + m * MIN)));
        moved.extend((40..90).flat_map(|m| look(&mut w, &mut s, Some(CAFE), &[], T0 + m * MIN)));
        // The phone went out meanwhile, or sleeps and answers late.
        moved.extend((90..94).flat_map(|m| look(&mut w, &mut s, Some(HOME), &[], T0 + m * MIN)));
        moved.extend((94..100).flat_map(|m| look(&mut w, &mut s, Some(HOME), &[PHONE], T0 + m * MIN)));
        // Asleep all night: no looks at all.
        moved.extend((600..620).flat_map(|m| look(&mut w, &mut s, Some(HOME), &[], T0 + m * MIN)));
        assert_eq!(moved, []);
    }

    #[test]
    fn a_new_private_address_is_not_a_join() {
        let (mut w, mut s) = (PresenceWatch::default(), store());
        for m in 0..10 {
            look(&mut w, &mut s, Some(HOME), &[PHONE], T0 + m * MIN);
        }
        s.devices.get_mut(PHONE).unwrap().aliases.insert("02:00:00:00:00:06".into());
        assert!(look(&mut w, &mut s, Some(HOME), &["02:00:00:00:00:06"], T0 + 10 * MIN).is_empty());
        assert_eq!(s.devices.len(), 1);
    }

    #[test]
    fn a_new_network_is_announced_once_and_settles_first() {
        let mut b = NetworkBook::default();
        assert!(!b.is_ready(HOME));
        assert!(!b.scanned(HOME, T0), "a fresh install says nothing");
        assert!(b.is_ready(HOME));
        assert!(b.scanned(CAFE, T0 + MIN));
        assert!(!b.scanned(CAFE, T0 + 6 * MIN) && !b.is_ready(CAFE));
        assert!(b.is_ready(HOME));
        assert!(!b.scanned(CAFE, T0 + 24 * 60 * MIN) && b.is_ready(CAFE));
    }

    #[test]
    fn saved_devices_move_over_without_alerts() {
        let dir = std::env::temp_dir().join(format!("netwatch-networks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // As written by an older version: no `known_on`, and one record that
        // never got a network.
        std::fs::write(
            dir.join("devices.json"),
            format!(
                r#"[{{"mac":"{HOME}","ip":"192.168.1.1","is_gateway":true,"network":"{HOME}"}},
                    {{"mac":"{CAFE}","ip":"10.0.0.1","is_gateway":true,"network":"{CAFE}"}},
                    {{"mac":"{PHONE}","ip":"10.0.0.5","network":"{CAFE}","label":"Phone","trusted":true}},
                    {{"mac":"02:00:00:00:00:07","ip":"192.168.1.7"}}]"#
            ),
        )
        .unwrap();
        let path = dir.join("networks.json");
        let mut s = DeviceStore::load(dir.join("devices.json"));
        let book = load_networks(&path, &mut s, |s| s.assign_networks());
        assert!(book.is_ready(HOME) && book.is_ready(CAFE));
        assert_eq!(s.devices["02:00:00:00:00:07"].network.as_deref(), Some(HOME));
        assert!(s.devices.keys().all(|m| s.knows_on(m, HOME) && s.knows_on(m, CAFE)));
        assert_eq!(s.devices[PHONE].label.as_deref(), Some("Phone"));

        // The next start keeps what is known. A stranger from the café is
        // still news at home, and an unplaced one everywhere.
        let ip = Ipv4Addr::new(10, 0, 0, 9);
        s.observe("02:00:00:00:00:08", ip, "arp", T0);
        s.devices.get_mut("02:00:00:00:00:08").unwrap().known_on.insert(CAFE.into());
        s.observe("02:00:00:00:00:09", ip, "arp", T0);
        s.save();
        let mut s = DeviceStore::load(dir.join("devices.json"));
        assert_eq!(load_networks(&path, &mut s, |s| s.assign_networks()), book);
        assert!(s.knows_on("02:00:00:00:00:08", CAFE) && !s.knows_on("02:00:00:00:00:08", HOME));
        assert!(!s.knows_on("02:00:00:00:00:09", CAFE));
        std::fs::remove_dir_all(dir).ok();
    }
}
