//! Persistent inventory of devices seen on the LAN, keyed by MAC address.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Device {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    /// Name the user gave the device.
    pub label: Option<String>,
    pub model: Option<String>,
    pub friendly_name: Option<String>,
    pub services: BTreeSet<String>,
    /// How we learned about it: arp, mdns, ssdp, dhcp, capture, self, gateway.
    pub sources: BTreeSet<String>,
    pub open_ports: Option<Vec<u16>>,
    /// Short read-only service banners grabbed from open ports (e.g. SSH version, HTTP title).
    pub port_banners: BTreeMap<u16, String>,
    pub ports_checked_at: Option<u64>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub trusted: bool,
    pub is_self: bool,
    pub is_gateway: bool,
    /// Whether the device answered recently (see `ONLINE_WINDOW_MS`).
    pub online: bool,
    /// Round-trip time of the last ping or TCP probe that reached it.
    pub rtt_ms: Option<f32>,
    /// When it last answered a ping or TCP probe. Online devices that only
    /// answer ARP (most sleeping phones and laptops) have an old value here.
    pub last_reply: u64,
    /// IP TTL of its last ping reply, a hint at the OS family.
    pub ttl: Option<u8>,
    /// DHCP option 60 (vendor class), e.g. `MSFT 5.0` or `android-dhcp-14`.
    pub dhcp_vendor: Option<String>,
    /// DHCP option 55 (parameter request list), an OS fingerprint.
    pub dhcp_params: Option<String>,
    /// Alert when it joins or leaves the network.
    pub notify_presence: bool,
    /// The user's own notes and tags ("kids", "IoT", "guest"…).
    pub notes: Option<String>,
    pub tags: BTreeSet<String>,
    /// Periods it was online, as `[start, end]` in ms, oldest first.
    pub sessions: Vec<[u64; 2]>,
    /// Other MAC addresses this device has used. Phones and laptops pick a
    /// private address per network (and some rotate it), so a sighting of
    /// any of these counts as this device.
    pub aliases: BTreeSet<String>,
    /// MAC of the router of the network it was last seen on.
    pub network: Option<String>,
    /// Routers of every network where it is no news: seen there, or saved
    /// before NetWatch kept devices per network.
    pub known_on: BTreeSet<String>,
    /// The type the user picked, which overrides the guess (see `KINDS`).
    pub kind: Option<String>,
    /// What each merged record held, so a wrong merge can be undone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub merged: Vec<Merged>,
    /// Addresses the user said belong to another device; never merged again.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub not_same: BTreeSet<String>,
}

/// Device types the user can pick. `KIND_LABEL` in ui/app.js names them.
pub const KINDS: &[&str] = &["computer", "phone", "media", "speaker", "camera", "home", "printer", "storage", "device"];

/// A record that was folded into another, and what the other gained from it.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Merged {
    pub device: Device,
    /// Details the surviving record took from this one: field names, and
    /// `service:x`, `source:x`, `tag:x`.
    pub gave: BTreeSet<String>,
    /// Periods both were online, which stay with both after a split.
    pub shared: Vec<[u64; 2]>,
    /// The surviving record's own values before the merge.
    pub into_first_seen: u64,
    pub into_ip: String,
}

/// Merged records kept per device. A phone that rotates its address daily
/// would otherwise collect them for ever.
const MAX_MERGED: usize = 8;

/// A device counts as online if it was seen within this window. Presence
/// checks run every minute, and a sleeping device's ARP answers can be a few
/// minutes apart, so this tolerates gaps without flapping.
pub const ONLINE_WINDOW_MS: u64 = 5 * 60_000;
/// How recently a device must have been seen for details that arrive by IP
/// address (mDNS, SSDP) to be filed under it. Presence checks run every
/// minute, so a device that missed one may have handed its address on.
pub const HOLDER_FRESH_MS: u64 = 2 * 60_000;
const SESSION_KEEP_MS: u64 = 30 * 24 * 3_600_000;
const MAX_SESSIONS: usize = 1000;

/// Records a sighting at `now`, extending the current session or starting one.
fn extend_sessions(sessions: &mut Vec<[u64; 2]>, now: u64) {
    match sessions.last_mut() {
        Some(s) if now <= s[1] => {}
        Some(s) if now - s[1] <= ONLINE_WINDOW_MS => s[1] = now,
        _ => sessions.push([now, now]),
    }
    let cutoff = now.saturating_sub(SESSION_KEEP_MS);
    sessions.retain(|s| s[1] >= cutoff);
    if sessions.len() > MAX_SESSIONS {
        let excess = sessions.len() - MAX_SESSIONS;
        sessions.drain(..excess);
    }
}

pub struct DeviceStore {
    path: PathBuf,
    pub devices: BTreeMap<String, Device>,
    /// Batches of removed devices, newest last, for "Undo". Not saved.
    removed: Vec<Vec<Device>>,
}

pub struct Observed {
    pub is_new: bool,
    /// New device or an IP change — worth pushing to the UI right away.
    pub changed: bool,
}

impl DeviceStore {
    pub fn load(path: PathBuf) -> Self {
        let devices = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<Device>>(&b).ok())
            .map(|v| v.into_iter().map(|d| (d.mac.clone(), d)).collect())
            .unwrap_or_default();
        DeviceStore { path, devices, removed: Vec::new() }
    }

    pub fn save(&self) {
        let all: Vec<&Device> = self.devices.values().collect();
        if let Ok(json) = serde_json::to_vec_pretty(&all) {
            let tmp = self.path.with_extension("tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(tmp, &self.path);
            }
        }
    }

    /// Every device, without the merge records, which only the saved file needs.
    pub fn list(&self) -> Vec<Device> {
        self.devices.values().map(|d| Device { merged: Vec::new(), ..d.clone() }).collect()
    }

    pub fn observe(&mut self, mac: &str, ip: Ipv4Addr, source: &str, now: u64) -> Observed {
        let ip_s = ip.to_string();
        let rekeyed = self.adopt_alias(mac);
        let mut is_new = false;
        let dev = self.devices.entry(mac.to_string()).or_insert_with(|| {
            is_new = true;
            Device {
                mac: mac.to_string(),
                ip: ip_s.clone(),
                first_seen: now,
                ..Default::default()
            }
        });
        let changed = is_new || rekeyed || dev.ip != ip_s || !dev.online;
        dev.ip = ip_s;
        dev.last_seen = dev.last_seen.max(now);
        dev.online = true;
        extend_sessions(&mut dev.sessions, now);
        dev.sources.insert(source.to_string());
        Observed { is_new, changed }
    }

    /// Re-evaluates who is online. Returns the devices whose state flipped.
    pub fn update_online(&mut self, now: u64) -> Vec<Device> {
        let mut flipped = Vec::new();
        for d in self.devices.values_mut() {
            let online = d.is_self || now.saturating_sub(d.last_seen) < ONLINE_WINDOW_MS;
            if online != d.online {
                d.online = online;
                flipped.push(d.clone());
            }
        }
        flipped
    }

    /// The most recently seen device holding `ip`.
    pub fn by_ip_mut(&mut self, ip: Ipv4Addr) -> Option<&mut Device> {
        let ip_s = ip.to_string();
        self.devices
            .values_mut()
            .filter(|d| d.ip == ip_s)
            .max_by_key(|d| d.last_seen)
    }

    /// Whether `mac` has been seen on the network of router `gateway`.
    pub fn knows_on(&self, mac: &str, gateway: &str) -> bool {
        self.resolve(mac).is_some_and(|k| self.devices[&k].known_on.contains(gateway))
    }

    /// The device holding `ip`, if it was seen recently enough to be sure the
    /// address hasn't passed to another device since.
    pub fn sure_holder_mut(&mut self, ip: Ipv4Addr, now: u64) -> Option<&mut Device> {
        self.by_ip_mut(ip).filter(|d| now.saturating_sub(d.last_seen) < HOLDER_FRESH_MS)
    }

    /// Whether `d` still holds its address: nobody was seen there after it.
    pub fn holds_ip(&self, d: &Device) -> bool {
        !self.devices.values().any(|o| o.mac != d.mac && o.ip == d.ip && o.last_seen > d.last_seen)
    }

    /// The address to reach a device at, or why there isn't one.
    pub fn address_of(&self, mac: &str) -> Result<Ipv4Addr, String> {
        let d = self.resolve(mac).map(|k| &self.devices[&k]).ok_or("unknown device")?;
        let ip = d.ip.parse().map_err(|_| "device has no IPv4 address")?;
        if !self.holds_ip(d) {
            return Err(format!("another device is using {ip} now; this one was last seen there before it"));
        }
        Ok(ip)
    }

    /// Stores a name found by reverse DNS for the device `mac` at `ip`. A
    /// router can keep answering with the name of the device that had the
    /// address before, so that name is refused. `.local` names come from the
    /// device itself.
    pub fn set_dns_name(&mut self, mac: &str, ip: Ipv4Addr, name: String) {
        let ip = ip.to_string();
        let short = |n: &str| n.split('.').next().unwrap_or("").to_lowercase();
        let leftover = !name.to_lowercase().ends_with(".local")
            && self
                .devices
                .values()
                .any(|d| d.mac != mac && d.ip == ip && d.hostname.as_deref().is_some_and(|h| short(h) == short(&name)));
        if leftover {
            return;
        }
        if let Some(d) = self.devices.get_mut(mac).filter(|d| d.ip == ip) {
            d.hostname.get_or_insert(name);
        }
    }

    /// Marks exactly the listed devices as trusted.
    pub fn trust(&mut self, macs: &[String]) {
        for mac in macs {
            if let Some(d) = self.resolve(mac).and_then(|k| self.devices.get_mut(&k)) {
                d.trusted = true;
            }
        }
    }

    /// Removes the listed devices as one batch that `undo_remove` can put
    /// back. This computer and routers stay. Returns how many went.
    pub fn remove(&mut self, macs: &[String]) -> usize {
        let mut batch = Vec::new();
        for mac in macs {
            let Some(key) = self.resolve(mac) else { continue };
            let d = &self.devices[&key];
            if !d.is_self && !d.is_gateway {
                batch.extend(self.devices.remove(&key));
            }
        }
        let n = batch.len();
        if n > 0 {
            self.removed.push(batch);
        }
        n
    }

    /// Puts back the last batch removed since NetWatch started. A device that
    /// showed up again meanwhile keeps its old record, brought up to date.
    pub fn undo_remove(&mut self) -> usize {
        let batch = self.removed.pop().unwrap_or_default();
        let n = batch.len();
        for mut old in batch {
            let mac = old.mac.clone();
            if let Some(cur) = self.devices.remove(&mac) {
                old.ip = cur.ip;
                old.last_seen = cur.last_seen;
                old.last_reply = cur.last_reply;
                old.online = cur.online;
                old.network = cur.network.or(old.network);
                old.trusted |= cur.trusted;
                old.known_on.extend(cur.known_on);
                old.label = cur.label.or(old.label);
                old.sessions = merge_sessions(old.sessions, cur.sessions);
            }
            let aliases = old.aliases.clone();
            for d in self.devices.values_mut() {
                d.aliases.retain(|a| *a != mac && !aliases.contains(a));
            }
            self.devices.insert(mac.clone(), old);
            for a in aliases {
                self.fold_into(&mac, &a);
            }
        }
        n
    }

    /// The key of the device that is or was using `mac`.
    pub fn resolve(&self, mac: &str) -> Option<String> {
        if self.devices.contains_key(mac) {
            return Some(mac.to_string());
        }
        self.devices
            .values()
            .find(|d| d.aliases.contains(mac))
            .map(|d| d.mac.clone())
    }

    /// When `mac` is an old address of a known device, re-files that device
    /// under `mac` (the address it uses now). Returns whether it did.
    fn adopt_alias(&mut self, mac: &str) -> bool {
        if self.devices.contains_key(mac) {
            return false;
        }
        let Some(old) = self.resolve(mac) else { return false };
        let mut d = self.devices.remove(&old).expect("resolved");
        d.aliases.remove(mac);
        d.aliases.insert(old);
        d.mac = mac.to_string();
        self.devices.insert(mac.to_string(), d);
        true
    }

    /// Folds device `other` into `keep`; `keep` stays filed under its own
    /// MAC and `other`'s MAC becomes one of its aliases.
    fn fold_into(&mut self, keep: &str, other: &str) -> bool {
        if keep == other || !self.devices.contains_key(keep) {
            return false;
        }
        let Some(from) = self.devices.remove(other) else { return false };
        let into = self.devices.get_mut(keep).expect("checked");
        let mut note = Merged {
            shared: common_sessions(&into.sessions, &from.sessions),
            into_first_seen: into.first_seen,
            into_ip: into.ip.clone(),
            device: Device { merged: Vec::new(), ..from.clone() },
            ..Default::default()
        };
        let from_newer = from.last_seen > into.last_seen;
        into.first_seen = into.first_seen.min(from.first_seen);
        into.last_seen = into.last_seen.max(from.last_seen);
        macro_rules! fill {
            ($($f:ident),*) => { $( if into.$f.is_none() && from.$f.is_some() {
                into.$f = from.$f.clone();
                note.gave.insert(stringify!($f).into());
            } )* };
        }
        fill!(hostname, vendor, label, model, friendly_name, rtt_ms, ttl, dhcp_vendor, dhcp_params, notes, network, kind);
        if from.ports_checked_at > into.ports_checked_at {
            into.open_ports = from.open_ports.clone();
            into.port_banners = from.port_banners.clone();
            into.ports_checked_at = from.ports_checked_at;
            note.gave.insert("ports".into());
        }
        if from_newer && from.last_reply > into.last_reply {
            into.rtt_ms = from.rtt_ms.or(into.rtt_ms);
        }
        into.last_reply = into.last_reply.max(from.last_reply);
        note.gave.extend(from.services.difference(&into.services).map(|s| format!("service:{s}")));
        note.gave.extend(from.sources.difference(&into.sources).map(|s| format!("source:{s}")));
        note.gave.extend(from.tags.difference(&into.tags).map(|t| format!("tag:{t}")));
        for (name, gained) in [
            ("trusted", from.trusted && !into.trusted),
            ("notify_presence", from.notify_presence && !into.notify_presence),
            ("is_self", from.is_self && !into.is_self),
        ] {
            if gained {
                note.gave.insert(name.into());
            }
        }
        into.services.extend(from.services);
        into.sources.extend(from.sources);
        into.tags.extend(from.tags);
        into.known_on.extend(from.known_on);
        into.aliases.extend(from.aliases);
        into.aliases.insert(from.mac);
        into.aliases.remove(keep);
        into.not_same.extend(from.not_same);
        into.not_same.retain(|m| m != keep && !into.aliases.contains(m));
        into.merged.extend(from.merged);
        into.merged.push(note);
        if into.merged.len() > MAX_MERGED {
            let excess = into.merged.len() - MAX_MERGED;
            into.merged.drain(..excess);
        }
        into.trusted |= from.trusted;
        into.notify_presence |= from.notify_presence;
        into.is_self |= from.is_self;
        into.online |= from.online;
        into.sessions = merge_sessions(std::mem::take(&mut into.sessions), from.sessions);
        true
    }

    /// Merges two records of the same device (the user's "Merge" action).
    /// The one seen most recently survives, since its MAC is the one in use.
    /// Returns the surviving key.
    pub fn merge(&mut self, a: &str, b: &str) -> Result<String, String> {
        let a = self.resolve(a).ok_or("unknown device")?;
        let b = self.resolve(b).ok_or("unknown device")?;
        if a == b {
            return Err("that's the same device".into());
        }
        let (da, db) = (&self.devices[&a], &self.devices[&b]);
        if da.is_gateway || db.is_gateway {
            return Err("routers can't be merged".into());
        }
        let (keep, other) = if db.last_seen > da.last_seen { (b, a) } else { (a, b) };
        self.fold_into(&keep, &other);
        Ok(keep)
    }

    /// The user's "Not the same device": takes the address `alias` back out of
    /// device `mac`, restoring both records as far as the merge notes allow,
    /// and keeps the two from being merged again. Returns the MACs of the two
    /// resulting devices, `alias`'s first.
    pub fn split(&mut self, mac: &str, alias: &str) -> Result<(String, String), String> {
        let key = self.resolve(mac).ok_or("unknown device")?;
        let mut d = self.devices[&key].clone();
        if !d.aliases.contains(alias) {
            return Err("that address isn't part of this device".into());
        }
        // A device that went back to an address of a merged record is now
        // filed under it, so the note may be about the current address.
        let at = d
            .merged
            .iter()
            .rposition(|m| m.device.mac == alias)
            .or_else(|| d.merged.iter().rposition(|m| m.device.mac == key && !m.device.aliases.contains(alias)));
        let Some(at) = at else {
            // Merged before notes were kept: all that's known is the address.
            d.aliases.remove(alias);
            d.not_same.insert(alias.to_string());
            let out = Device {
                mac: alias.to_string(),
                first_seen: d.first_seen,
                last_seen: d.first_seen,
                network: d.network.clone(),
                not_same: all_macs(&d),
                ..Default::default()
            };
            self.devices.insert(key.clone(), d);
            self.devices.insert(alias.to_string(), out);
            return Ok((alias.to_string(), key));
        };
        let note = d.merged.remove(at);
        let mut out = note.device.clone();
        let group = all_macs(&out);
        out.is_self &= note.gave.contains("is_self");
        // Records merged after this one may hold what they got from it.
        let mut carried = note.clone();
        carried.device.sessions = minus_sessions(&note.device.sessions, &note.shared);
        for m in d.merged.iter_mut().filter(|m| m.device.aliases.contains(&note.device.mac)) {
            take_back(&mut m.device, &carried);
            m.device.aliases.retain(|a| !group.contains(a));
            carried.gave = carried.gave.intersection(&m.gave).cloned().collect();
            carried.device.sessions = minus_sessions(&carried.device.sessions, &m.shared);
            carried.into_first_seen = m.into_first_seen.min(m.device.first_seen);
        }
        take_back(&mut d, &carried);
        // The notes on records that were merged into this one go with it.
        let (theirs, ours) = std::mem::take(&mut d.merged).into_iter().partition(|m| group.contains(&m.device.mac));
        out.merged = theirs;
        d.merged = ours;
        d.aliases.retain(|a| !group.contains(a));
        if group.contains(&key) {
            // The address in use goes with `out`; `d` returns to its own.
            out.aliases = group.iter().filter(|m| **m != key).cloned().collect();
            out.mac = key.clone();
            out.ip = std::mem::replace(&mut d.ip, note.into_ip);
            out.last_seen = d.last_seen;
            out.last_reply = d.last_reply;
            out.online = d.online;
            // Its own address is the one no merged record brought in.
            let own = |a: &&String| !d.merged.iter().any(|m| all_macs(&m.device).contains(*a));
            d.mac = d.aliases.iter().find(own).or(d.aliases.first()).cloned().unwrap_or_else(|| alias.to_string());
            d.aliases.remove(&d.mac);
        } else {
            out.online &= d.last_seen.saturating_sub(out.last_seen) < ONLINE_WINDOW_MS;
        }
        d.not_same.extend(group);
        out.not_same.extend(all_macs(&d));
        let made = if all_macs(&out).contains(alias) { (out.mac.clone(), d.mac.clone()) } else { (d.mac.clone(), out.mac.clone()) };
        self.devices.remove(&key);
        self.devices.insert(d.mac.clone(), d);
        self.devices.insert(out.mac.clone(), out);
        Ok(made)
    }

    /// Marks `mac` as this computer and folds in the records of addresses
    /// this computer used before. Returns whether any were merged.
    pub fn claim_self(&mut self, mac: &str) -> bool {
        let Some(d) = self.devices.get_mut(mac) else { return false };
        d.is_self = true;
        d.trusted = true;
        let old: Vec<String> = self
            .devices
            .values()
            .filter(|d| d.is_self && d.mac != mac)
            .map(|d| d.mac.clone())
            .collect();
        old.iter().fold(false, |any, o| self.fold_into(mac, o) | any)
    }

    /// Finds records that are really one phone or laptop that switched to a
    /// new private MAC address, and merges them. Two records count as one
    /// device when both use private addresses, share a distinctive hostname,
    /// don't contradict each other's DHCP fingerprint, and were never online
    /// at the same time (two real devices with one name would be). Returns
    /// the `(merged, into)` pairs.
    pub fn merge_rotated(&mut self) -> Vec<(String, String)> {
        let mut groups: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
        for d in self.devices.values() {
            if d.is_self || d.is_gateway || !crate::util::is_randomized_mac(&d.mac) {
                continue;
            }
            if let Some(id) = d.hostname.as_deref().and_then(identity_name) {
                groups.entry(id).or_default().push(d);
            }
        }
        let mut pairs = Vec::new();
        for mut group in groups.into_values().filter(|g| g.len() > 1) {
            group.sort_by_key(|d| d.first_seen);
            let mut chain: Vec<Device> = vec![group[0].clone()];
            // Once the user has told two devices with this name apart, a new
            // address joins one only if it can't be the other.
            let told_apart = group.iter().any(|a| group.iter().any(|b| marked_apart(a, b)));
            for d in &group[1..] {
                let mut fits = chain.iter().enumerate().filter(|(_, c)| same_device(c, d)).map(|(i, _)| i);
                let at = match (told_apart, fits.next(), fits.next()) {
                    (true, Some(only), None) => only,
                    (true, ..) => {
                        chain.push((*d).clone());
                        continue;
                    }
                    (false, ..) => chain.len() - 1,
                };
                let last = &chain[at];
                if same_device(last, d) {
                    pairs.push((last.mac.clone(), d.mac.clone()));
                    // Track the combined history for the next comparison.
                    let mut combined = (*d).clone();
                    combined.sessions = merge_sessions(last.sessions.clone(), d.sessions.clone());
                    combined.dhcp_params = d.dhcp_params.clone().or(last.dhcp_params.clone());
                    combined.aliases.extend(all_macs(last));
                    combined.not_same.extend(last.not_same.clone());
                    chain[at] = combined;
                } else {
                    chain.push((*d).clone());
                }
            }
        }
        // Pairs run oldest → newest, so each merge's survivor is the next
        // pair's older side.
        let mut renamed: BTreeMap<String, String> = BTreeMap::new();
        for (old, new) in &pairs {
            let old = renamed.get(old).cloned().unwrap_or_else(|| old.clone());
            self.fold_into(new, &old);
            renamed.insert(old, new.clone());
        }
        pairs
    }

    /// Fills in `network` for records saved before devices remembered it:
    /// the router whose address shares the device's /24, seen closest in time.
    pub fn assign_networks(&mut self) {
        let gateways: Vec<(String, String, u64)> = self
            .devices
            .values()
            .filter(|d| d.is_gateway)
            .map(|d| (d.mac.clone(), d.ip.clone(), d.last_seen))
            .collect();
        let prefix = |ip: &str| ip.rsplit_once('.').map(|(p, _)| p.to_string());
        for d in self.devices.values_mut().filter(|d| d.network.is_none()) {
            if d.is_gateway {
                d.network = Some(d.mac.clone());
                continue;
            }
            let p = prefix(&d.ip);
            d.network = gateways
                .iter()
                .filter(|(_, ip, _)| p.is_some() && prefix(ip) == p)
                .min_by_key(|(_, _, seen)| seen.abs_diff(d.last_seen))
                .map(|(mac, _, _)| mac.clone());
        }
    }

    /// Drops names this computer advertises from other devices' records. An
    /// earlier version took mDNS records relayed in other devices' queries as
    /// their own, which could label e.g. an iPad with this Mac's name.
    pub fn clear_borrowed_names(&mut self, own: &[String]) -> bool {
        let own: Vec<String> = own.iter().map(|n| n.to_lowercase()).collect();
        let mut any = false;
        for d in self.devices.values_mut().filter(|d| !d.is_self) {
            if d.friendly_name.as_ref().is_some_and(|n| own.contains(&n.to_lowercase())) {
                d.friendly_name = None;
                any = true;
            }
        }
        any
    }

    /// Drops Google Cast services from Apple devices. The same mDNS bug as
    /// in `clear_borrowed_names` filed a TV's Cast records under an iPad
    /// that listed them in its query; Apple devices never advertise Cast.
    pub fn clear_borrowed_services(&mut self) -> bool {
        const APPLE: &[&str] = &["companion-link", "remotepairing", "apple-mobdev2", "airplay", "raop"];
        let cast = |s: &str| {
            s == "googlecast" || s == "androidtvremote2" || (s.len() == 8 && s.chars().all(|c| c.is_ascii_hexdigit()))
        };
        let mut any = false;
        for d in self.devices.values_mut() {
            let host = d.hostname.as_deref().unwrap_or("").to_lowercase();
            let apple = d.services.iter().any(|s| APPLE.contains(&s.as_str()))
                || ["iphone", "ipad", "macbook", "imac"].iter().any(|k| host.contains(k));
            if apple && d.services.iter().any(|s| cast(s)) {
                d.services.retain(|s| !cast(s));
                any = true;
            }
        }
        any
    }
}

/// Hostnames that many unrelated devices share, so they don't identify one.
const GENERIC_NAMES: &[&str] = &[
    "android", "galaxy", "imac", "ipad", "iphone", "localhost", "mac", "macbook", "macbookair",
    "macbookpro", "phone", "pixel", "unknown", "windows", "desktop", "laptop", "espressif",
];

/// A hostname normalised for comparison (`Alexs-iPhone-2.local` →
/// `alexs-iphone`), or `None` when it's too generic to identify a device.
fn identity_name(host: &str) -> Option<String> {
    let mut h = host.trim().trim_end_matches('.').trim_end_matches(".local").to_lowercase();
    // mDNS conflict suffixes: "name-2", "name (2)".
    if let Some((base, n)) = h.rsplit_once(['-', ' ']) {
        let n = n.trim_matches(|c| c == '(' || c == ')');
        if !n.is_empty() && n.len() <= 2 && n.chars().all(|c| c.is_ascii_digit()) {
            h = base.trim().to_string();
        }
    }
    let squashed: String = h.chars().filter(|c| c.is_alphanumeric()).collect();
    (squashed.len() >= 3 && !GENERIC_NAMES.contains(&squashed.as_str())).then_some(h)
}

/// Every address a device is or was filed under.
fn all_macs(d: &Device) -> BTreeSet<String> {
    d.aliases.iter().cloned().chain([d.mac.clone()]).collect()
}

/// Whether the user said `a` and `b` are different devices.
fn marked_apart(a: &Device, b: &Device) -> bool {
    !all_macs(a).is_disjoint(&b.not_same) || !all_macs(b).is_disjoint(&a.not_same)
}

/// Removes from `d` what it gained from a merged record. Anything the user
/// changed since is kept.
fn take_back(d: &mut Device, m: &Merged) {
    let had = |k: &str| m.gave.contains(k);
    macro_rules! clear {
        ($($f:ident),*) => { $( if had(stringify!($f)) && d.$f == m.device.$f { d.$f = None; } )* };
    }
    clear!(hostname, vendor, label, model, friendly_name, dhcp_vendor, dhcp_params, notes, kind);
    if had("ports") && d.ports_checked_at == m.device.ports_checked_at {
        d.open_ports = None;
        d.port_banners.clear();
        d.ports_checked_at = None;
    }
    d.trusted &= !had("trusted");
    d.notify_presence &= !had("notify_presence");
    d.is_self &= !had("is_self");
    d.services.retain(|s| !had(&format!("service:{s}")));
    d.sources.retain(|s| !had(&format!("source:{s}")));
    d.tags.retain(|t| !had(&format!("tag:{t}")));
    d.sessions = minus_sessions(&d.sessions, &m.device.sessions);
    if d.first_seen == m.device.first_seen {
        d.first_seen = m.into_first_seen;
    }
}

/// Periods in both `a` and `b`.
fn common_sessions(a: &[[u64; 2]], b: &[[u64; 2]]) -> Vec<[u64; 2]> {
    a.iter()
        .flat_map(|x| b.iter().map(|y| [x[0].max(y[0]), x[1].min(y[1])]))
        .filter(|s| s[0] <= s[1])
        .collect()
}

/// `a` without the periods in `b`.
fn minus_sessions(a: &[[u64; 2]], b: &[[u64; 2]]) -> Vec<[u64; 2]> {
    let mut out = a.to_vec();
    for cut in b {
        out = out
            .into_iter()
            .flat_map(|s| {
                if cut[1] < s[0] || cut[0] > s[1] {
                    return vec![s];
                }
                let mut left = Vec::new();
                if s[0] < cut[0] {
                    left.push([s[0], cut[0]]);
                }
                if cut[1] < s[1] {
                    left.push([cut[1], s[1]]);
                }
                left
            })
            .collect();
    }
    out
}

/// Whether `a` (older) and `b` look like one device under two addresses.
fn same_device(a: &Device, b: &Device) -> bool {
    if marked_apart(a, b) {
        return false;
    }
    let agree = |x: &Option<String>, y: &Option<String>| x.is_none() || y.is_none() || x == y;
    if !agree(&a.dhcp_params, &b.dhcp_params) || !agree(&a.dhcp_vendor, &b.dhcp_vendor) {
        return false;
    }
    // An old ARP entry can keep the previous address "online" for a few
    // minutes after the switch, so tolerate that much overlap.
    let overlap = |x: &[u64; 2], y: &[u64; 2]| {
        x[0].max(y[0]) + ONLINE_WINDOW_MS < x[1].min(y[1])
    };
    !a.sessions.iter().any(|x| b.sessions.iter().any(|y| overlap(x, y)))
}

/// Two session lists as one, oldest first, with touching periods joined.
fn merge_sessions(a: Vec<[u64; 2]>, b: Vec<[u64; 2]>) -> Vec<[u64; 2]> {
    let mut all: Vec<[u64; 2]> = a.into_iter().chain(b).collect();
    all.sort_by_key(|s| s[0]);
    let mut out: Vec<[u64; 2]> = Vec::with_capacity(all.len());
    for s in all {
        match out.last_mut() {
            Some(l) if s[0] <= l[1] + ONLINE_WINDOW_MS => l[1] = l[1].max(s[1]),
            _ => out.push(s),
        }
    }
    if out.len() > MAX_SESSIONS {
        let excess = out.len() - MAX_SESSIONS;
        out.drain(..excess);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_tracks_new_and_ip_changes() {
        let dir = std::env::temp_dir().join(format!("netwatch-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = DeviceStore::load(dir.join("devices.json"));
        let ip1 = Ipv4Addr::new(10, 0, 0, 5);
        let ip2 = Ipv4Addr::new(10, 0, 0, 6);
        let o = s.observe("aa:bb:cc:00:11:22", ip1, "arp", 1);
        assert!(o.is_new && o.changed);
        let o = s.observe("aa:bb:cc:00:11:22", ip1, "mdns", 2);
        assert!(!o.is_new && !o.changed);
        let o = s.observe("aa:bb:cc:00:11:22", ip2, "arp", 3);
        assert!(!o.is_new && o.changed);
        assert_eq!(s.by_ip_mut(ip2).unwrap().sources.len(), 2);
        s.save();
        let reloaded = DeviceStore::load(dir.join("devices.json"));
        assert_eq!(reloaded.devices["aa:bb:cc:00:11:22"].first_seen, 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sessions_merge_within_window_and_split_after() {
        let mut s = Vec::new();
        extend_sessions(&mut s, 1_000);
        extend_sessions(&mut s, 61_000);
        extend_sessions(&mut s, 61_000 + ONLINE_WINDOW_MS);
        assert_eq!(s, vec![[1_000, 61_000 + ONLINE_WINDOW_MS]]);
        extend_sessions(&mut s, 62_000 + 2 * ONLINE_WINDOW_MS);
        assert_eq!(s.len(), 2);
    }

    fn temp_store(tag: &str) -> (PathBuf, DeviceStore) {
        let dir = std::env::temp_dir().join(format!("netwatch-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = DeviceStore::load(dir.join("devices.json"));
        (dir, s)
    }

    const MIN: u64 = 60_000;

    #[test]
    fn this_computer_keeps_one_record_across_private_addresses() {
        let (dir, mut s) = temp_store("self");
        let home = Ipv4Addr::new(192, 168, 0, 110);
        let hotspot = Ipv4Addr::new(172, 20, 10, 12);
        s.observe("3a:00:00:00:a0:02", home, "self", 0);
        s.claim_self("3a:00:00:00:a0:02");
        s.devices.get_mut("3a:00:00:00:a0:02").unwrap().label = Some("Work Mac".into());
        // Joins the iPhone hotspot with another private address.
        s.observe("a2:00:00:00:a0:03", hotspot, "self", 60 * MIN);
        assert!(s.claim_self("a2:00:00:00:a0:03"));
        assert_eq!(s.devices.len(), 1);
        let d = &s.devices["a2:00:00:00:a0:03"];
        assert_eq!(d.label.as_deref(), Some("Work Mac"));
        assert_eq!(d.first_seen, 0);
        assert!(d.aliases.contains("3a:00:00:00:a0:02"));
        // Back home: the old address is re-adopted, not a new device.
        let o = s.observe("3a:00:00:00:a0:02", home, "self", 120 * MIN);
        assert!(!o.is_new && o.changed);
        assert_eq!(s.devices.len(), 1);
        assert!(s.devices["3a:00:00:00:a0:02"].aliases.contains("a2:00:00:00:a0:03"));
        assert_eq!(s.resolve("a2:00:00:00:a0:03").as_deref(), Some("3a:00:00:00:a0:02"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rotated_private_address_merges_but_two_real_macs_stay_apart() {
        let (dir, mut s) = temp_store("rotate");
        let ip = Ipv4Addr::new(192, 168, 0, 50);
        let host = |s: &mut DeviceStore, mac: &str, h: &str| s.devices.get_mut(mac).unwrap().hostname = Some(h.into());
        // One phone, new address the next day.
        s.observe("12:00:00:00:00:01", ip, "arp", 0);
        host(&mut s, "12:00:00:00:00:01", "Mak");
        s.observe("12:00:00:00:00:02", ip, "arp", 24 * 60 * MIN);
        host(&mut s, "12:00:00:00:00:02", "Mak.local");
        // Two MacBooks with the same default name, online together.
        for t in 0..30 {
            s.observe("22:00:00:00:00:01", ip, "arp", t * MIN);
            s.observe("22:00:00:00:00:02", ip, "arp", t * MIN + 1);
        }
        host(&mut s, "22:00:00:00:00:01", "alexs-MacBook-Pro");
        host(&mut s, "22:00:00:00:00:02", "alexs-MacBook-Pro-2");
        // Generic names never merge.
        s.observe("32:00:00:00:00:01", ip, "arp", 0);
        s.observe("32:00:00:00:00:02", ip, "arp", 9 * 24 * 60 * MIN);
        host(&mut s, "32:00:00:00:00:01", "iPhone");
        host(&mut s, "32:00:00:00:00:02", "iPhone");
        let pairs = s.merge_rotated();
        assert_eq!(pairs, vec![("12:00:00:00:00:01".to_string(), "12:00:00:00:00:02".to_string())]);
        assert_eq!(s.devices.len(), 5);
        assert!(s.devices["12:00:00:00:00:02"].aliases.contains("12:00:00:00:00:01"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn manual_merge_keeps_the_address_in_use_and_refuses_routers() {
        let (dir, mut s) = temp_store("merge");
        let ip = Ipv4Addr::new(10, 0, 0, 9);
        s.observe("aa:00:00:00:00:01", ip, "arp", 0);
        s.observe("aa:00:00:00:00:02", ip, "arp", 10 * MIN);
        s.devices.get_mut("aa:00:00:00:00:01").unwrap().notes = Some("kitchen".into());
        assert_eq!(s.merge("aa:00:00:00:00:01", "aa:00:00:00:00:02").unwrap(), "aa:00:00:00:00:02");
        assert_eq!(s.devices["aa:00:00:00:00:02"].notes.as_deref(), Some("kitchen"));
        assert_eq!(s.devices["aa:00:00:00:00:02"].sessions, vec![[0, 0], [10 * MIN, 10 * MIN]]);
        s.observe("bb:00:00:00:00:01", Ipv4Addr::new(10, 0, 0, 1), "gateway", 0);
        s.devices.get_mut("bb:00:00:00:00:01").unwrap().is_gateway = true;
        assert!(s.merge("aa:00:00:00:00:02", "bb:00:00:00:00:01").is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    const A: &str = "02:00:00:00:00:0a";
    const B: &str = "02:00:00:00:00:0b";
    const C: &str = "02:00:00:00:00:0c";

    #[test]
    fn a_reused_address_does_not_pass_on_names_or_ports() {
        let (dir, mut s) = temp_store("reuse");
        let ip = Ipv4Addr::new(192, 168, 0, 50);
        s.observe(A, ip, "arp", 0);
        let a = s.devices.get_mut(A).unwrap();
        a.hostname = Some("Old-TV".into());
        a.label = Some("Lounge TV".into());
        a.trusted = true;
        assert!(s.sure_holder_mut(ip, MIN).is_some());
        // The TV left; whoever announces itself from there now may not be it.
        assert!(s.sure_holder_mut(ip, 60 * MIN).is_none());
        s.observe(B, ip, "arp", 60 * MIN);
        assert_eq!(s.sure_holder_mut(ip, 60 * MIN).unwrap().mac, B);
        // Checking the TV's ports would reach the newcomer.
        assert!(s.address_of(A).is_err());
        assert_eq!(s.address_of(B), Ok(ip));
        // The router's DNS still answers with the TV's name.
        s.set_dns_name(B, ip, "old-tv.lan".into());
        assert_eq!(s.devices[B].hostname, None);
        s.set_dns_name(B, ip, "new-phone.lan".into());
        assert_eq!(s.devices[B].hostname.as_deref(), Some("new-phone.lan"));
        // The TV keeps what's its own, and works again at its next address.
        let a = &s.devices[A];
        assert!(a.trusted && a.label.is_some() && a.hostname.is_some());
        s.observe(A, Ipv4Addr::new(192, 168, 0, 51), "arp", 61 * MIN);
        assert!(s.address_of(A).is_ok());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn splitting_a_wrong_merge_restores_both_and_keeps_them_apart() {
        let (dir, mut s) = temp_store("split");
        let (ip1, ip2) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        s.observe(A, ip1, "arp", 0);
        s.observe(B, ip2, "mdns", 100 * MIN);
        for (m, host) in [(A, "Mak"), (B, "Mak")] {
            s.devices.get_mut(m).unwrap().hostname = Some(host.into());
        }
        let a = s.devices.get_mut(A).unwrap();
        a.label = Some("Sam's phone".into());
        a.trusted = true;
        a.services.insert("ssh".into());
        assert_eq!(s.merge_rotated(), vec![(A.to_string(), B.to_string())]);
        assert!(s.devices[B].trusted && s.devices[B].label.is_some());
        // The notes survive a restart.
        s.save();
        let mut s = DeviceStore::load(dir.join("devices.json"));
        assert!(s.list().iter().all(|d| d.merged.is_empty()));
        assert_eq!(s.split(B, A).unwrap(), (A.to_string(), B.to_string()));
        let (a, b) = (&s.devices[A], &s.devices[B]);
        assert_eq!((a.label.as_deref(), a.trusted, a.first_seen), (Some("Sam's phone"), true, 0));
        assert_eq!((b.label.as_deref(), b.trusted, b.first_seen), (None, false, 100 * MIN));
        assert!(b.services.is_empty() && !b.sources.contains("arp") && b.aliases.is_empty());
        assert_eq!((&a.sessions, &b.sessions), (&vec![[0, 0]], &vec![[100 * MIN, 100 * MIN]]));
        assert!(s.merge_rotated().is_empty());
        assert!(!s.observe(A, ip1, "arp", 101 * MIN).is_new);
        assert_eq!(s.devices.len(), 2);
        // A third address with that name could be either, so it's left alone.
        s.observe(C, ip1, "arp", 200 * MIN);
        s.devices.get_mut(C).unwrap().hostname = Some("Mak".into());
        assert!(s.merge_rotated().is_empty());
        // The user can still change their mind.
        s.merge(A, B).unwrap();
        assert!(s.devices.values().all(|d| !d.not_same.contains(A) || d.mac == C));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn splitting_works_after_the_entry_changed_address() {
        // Two real devices merged by hand keep taking turns as the entry's address.
        let (dir, mut s) = temp_store("flip");
        let (ip1, ip2) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        s.observe(A, ip1, "arp", 0);
        s.devices.get_mut(A).unwrap().label = Some("TV".into());
        s.observe(B, ip2, "arp", MIN);
        s.merge(A, B).unwrap();
        s.observe(A, ip1, "arp", 2 * MIN);
        assert_eq!(s.devices.keys().collect::<Vec<_>>(), [A]);
        assert_eq!(s.split(A, B).unwrap(), (B.to_string(), A.to_string()));
        assert_eq!((s.devices[A].label.as_deref(), s.devices[A].ip.as_str()), (Some("TV"), "10.0.0.1"));
        assert_eq!((s.devices[B].label.as_deref(), s.devices[B].ip.as_str()), (None, "10.0.0.2"));
        assert!(!s.observe(B, ip2, "arp", 3 * MIN).is_new);
        assert_eq!(s.devices.len(), 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn splitting_an_early_address_out_of_a_chain() {
        let (dir, mut s) = temp_store("chain");
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        for (i, m) in [A, B, C].into_iter().enumerate() {
            s.observe(m, ip, "arp", i as u64 * 100 * MIN);
            s.devices.get_mut(m).unwrap().hostname = Some("Mak".into());
        }
        s.devices.get_mut(A).unwrap().trusted = true;
        assert_eq!(s.merge_rotated().len(), 2);
        assert!(s.devices[C].trusted);
        s.split(C, A).unwrap();
        let c = &s.devices[C];
        assert_eq!((c.trusted, c.first_seen), (false, 100 * MIN));
        assert_eq!(c.aliases, BTreeSet::from([B.to_string()]));
        assert_eq!(c.sessions, vec![[100 * MIN, 100 * MIN], [200 * MIN, 200 * MIN]]);
        assert!(s.devices[A].trusted);
        s.split(C, B).unwrap();
        assert_eq!((s.devices[B].trusted, s.devices[B].aliases.len()), (false, 0));
        assert_eq!(s.devices[C].sessions, vec![[200 * MIN, 200 * MIN]]);
        assert!(s.split(C, B).is_err());
        // Entries merged by older versions have no notes; the address still leaves.
        s.devices.get_mut(C).unwrap().aliases.insert("02:00:00:00:00:0d".into());
        s.split(C, "02:00:00:00:00:0d").unwrap();
        assert!(!s.devices["02:00:00:00:00:0d"].trusted);
        assert_eq!(s.devices.len(), 4);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn removed_devices_can_be_put_back() {
        let (dir, mut s) = temp_store("remove");
        for (i, m) in [A, B, C].into_iter().enumerate() {
            s.observe(m, Ipv4Addr::new(10, 0, 0, i as u8 + 1), "arp", 0);
        }
        s.devices.get_mut(A).unwrap().is_gateway = true;
        s.devices.get_mut(B).unwrap().label = Some("Tablet".into());
        s.devices.get_mut(B).unwrap().trusted = true;
        assert_eq!(s.remove(&[A, B, C].map(String::from)), 2);
        assert_eq!(s.devices.len(), 1, "routers stay");
        // One comes back by itself before the undo.
        assert!(s.observe(B, Ipv4Addr::new(10, 0, 0, 9), "arp", 60 * MIN).is_new);
        assert_eq!(s.undo_remove(), 2);
        assert_eq!(s.undo_remove(), 0);
        let b = &s.devices[B];
        assert_eq!((b.label.as_deref(), b.trusted, b.ip.as_str(), b.last_seen), (Some("Tablet"), true, "10.0.0.9", 60 * MIN));
        assert_eq!(b.first_seen, 0);
        s.trust(&[C.to_string()]);
        assert!(s.devices[C].trusted && !s.devices[A].trusted);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn old_records_get_their_network_and_lose_borrowed_names() {
        let (dir, mut s) = temp_store("nets");
        s.observe("a8:29:48:00:a0:05", Ipv4Addr::new(192, 168, 0, 1), "gateway", 0);
        s.observe("2a:00:00:00:a0:04", Ipv4Addr::new(172, 20, 10, 1), "gateway", 0);
        for d in s.devices.values_mut() {
            d.is_gateway = true;
        }
        s.observe("72:00:00:00:a0:01", Ipv4Addr::new(192, 168, 0, 103), "arp", 0);
        s.devices.get_mut("72:00:00:00:a0:01").unwrap().friendly_name = Some("Alex’s MacBook Pro".into());
        s.assign_networks();
        assert_eq!(s.devices["72:00:00:00:a0:01"].network.as_deref(), Some("a8:29:48:00:a0:05"));
        assert_eq!(s.devices["2a:00:00:00:a0:04"].network.as_deref(), Some("2a:00:00:00:a0:04"));
        assert!(s.clear_borrowed_names(&["Alex’s MacBook Pro".into()]));
        assert!(s.devices["72:00:00:00:a0:01"].friendly_name.is_none());
        let ipad = s.devices.get_mut("72:00:00:00:a0:01").unwrap();
        ipad.hostname = Some("Sams-iPad".into());
        ipad.services = ["C76FE7BD", "companion-link", "googlecast"].map(String::from).into();
        assert!(s.clear_borrowed_services());
        assert_eq!(s.devices["72:00:00:00:a0:01"].services, BTreeSet::from(["companion-link".to_string()]));
        assert!(!s.clear_borrowed_services());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn identity_names_ignore_suffixes_and_generic_names() {
        assert_eq!(identity_name("Alexs-iPhone-2.local").as_deref(), Some("alexs-iphone"));
        assert_eq!(identity_name("Living Room (3)").as_deref(), Some("living room"));
        assert_eq!(identity_name("MacBook-Pro"), None);
        assert_eq!(identity_name("iPhone"), None);
        assert_eq!(identity_name("P660").as_deref(), Some("p660"));
    }

    /// Dry run of the startup repairs on a copy of a real devices.json:
    /// `NETWATCH_DEVICES=/path/copy.json NETWATCH_OWN_NAMES="My Mac" cargo test live_tidy -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_tidy() {
        let path = std::env::var("NETWATCH_DEVICES").expect("NETWATCH_DEVICES");
        let mut s = DeviceStore::load(PathBuf::from(path));
        println!("before: {} records", s.devices.len());
        s.assign_networks();
        let newest = s.devices.values().filter(|d| d.is_self).max_by_key(|d| d.last_seen).map(|d| d.mac.clone());
        println!("self merged: {}", newest.is_some_and(|m| s.claim_self(&m)));
        // This computer's names, comma-separated (`scutil --get ComputerName`).
        let own: Vec<String> = std::env::var("NETWATCH_OWN_NAMES").unwrap_or_default().split(',').map(|n| n.trim().to_string()).collect();
        println!("names cleared: {}", s.clear_borrowed_names(&own));
        println!("services cleared: {}", s.clear_borrowed_services());
        println!("rotated: {:?}", s.merge_rotated());
        for d in s.devices.values() {
            println!("{} {:15} {:?} net={:?} self={} aliases={:?} fn={:?}", d.mac, d.ip, d.hostname, d.network, d.is_self, d.aliases, d.friendly_name);
        }
    }

    #[test]
    fn devices_go_offline_after_the_window() {
        let dir = std::env::temp_dir().join(format!("netwatch-online-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = DeviceStore::load(dir.join("devices.json"));
        s.observe("aa:bb:cc:00:11:22", Ipv4Addr::new(10, 0, 0, 5), "arp", 1_000);
        assert!(s.update_online(2_000).is_empty());
        let flipped = s.update_online(1_000 + ONLINE_WINDOW_MS);
        assert_eq!(flipped.len(), 1);
        assert!(!flipped[0].online);
        std::fs::remove_dir_all(dir).ok();
    }
}

