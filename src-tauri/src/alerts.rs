use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;

use crate::util::{is_private_ip, norm_mac};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Alert {
    pub id: u64,
    pub ts: u64,
    pub last_ts: u64,
    pub count: u32,
    pub severity: Severity,
    pub kind: String,
    /// What the alert is about (an IP, MAC, domain…); repeats with the same kind+key are merged.
    pub key: String,
    pub title: String,
    pub detail: String,
    pub acknowledged: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AlertDraft {
    pub severity: Severity,
    pub kind: &'static str,
    pub key: String,
    pub title: String,
    pub detail: String,
}

const MERGE_WINDOW_MS: u64 = 15 * 60 * 1000;
const MAX_ALERTS: usize = 1000;

pub struct AlertLog {
    path: PathBuf,
    pub alerts: Vec<Alert>,
}

impl AlertLog {
    pub fn load(path: PathBuf) -> Self {
        let alerts = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        AlertLog { path, alerts }
    }

    pub fn save(&self) {
        if let Ok(json) = serde_json::to_vec(&self.alerts) {
            let tmp = self.path.with_extension("tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(tmp, &self.path);
            }
        }
    }

    /// Records the alert, merging it into a recent one with the same kind and
    /// key. An acknowledged alert takes repeats quietly, but only of what was
    /// acknowledged: worse, or about another device, is a new alert. Returns
    /// the stored alert and whether it is new.
    pub fn push(&mut self, d: AlertDraft, now: u64) -> (Alert, bool) {
        let recent = |a: &Alert| a.kind == d.kind && a.key == d.key && now.saturating_sub(a.last_ts) < MERGE_WINDOW_MS;
        let settled = |a: &Alert| {
            a.acknowledged
                && d.severity <= a.severity
                // Each join or leave is an event of its own, not a condition that lasts.
                && a.kind != "presence"
                && a.title == d.title
                && lan_devices(&a.detail) == lan_devices(&d.detail)
        };
        let found = self
            .alerts
            .iter()
            .rposition(|a| recent(a) && settled(a))
            .or_else(|| self.alerts.iter().rposition(|a| recent(a) && !a.acknowledged));
        if let Some(a) = found.map(|i| &mut self.alerts[i]) {
            a.count += 1;
            a.last_ts = now;
            a.detail = d.detail;
            a.severity = a.severity.max(d.severity);
            return (a.clone(), false);
        }
        let id = self.alerts.iter().map(|a| a.id).max().unwrap_or(0) + 1;
        let alert = Alert {
            id,
            ts: now,
            last_ts: now,
            count: 1,
            severity: d.severity,
            kind: d.kind.to_string(),
            key: d.key,
            title: d.title,
            detail: d.detail,
            acknowledged: false,
        };
        self.alerts.push(alert.clone());
        self.trim();
        (alert, true)
    }

    /// Rewrites the newest alert with this kind and key, for something whose
    /// ending is news about the same alert, not another one. An acknowledged
    /// one stays acknowledged. `None` if there isn't one.
    pub fn amend(&mut self, kind: &str, key: &str, title: String, detail: String, now: u64) -> Option<Alert> {
        let a = self.alerts.iter_mut().rev().find(|a| a.kind == kind && a.key == key)?;
        a.title = title;
        a.detail = detail;
        a.last_ts = now;
        Some(a.clone())
    }

    /// Keeps the log at its limit by dropping the least important alerts
    /// first (oldest of those), so routine joins and leaves can't push out a
    /// security alert. The newest alert always stays: `has` relies on it.
    fn trim(&mut self) {
        while self.alerts.len() > MAX_ALERTS {
            let older = &self.alerts[..self.alerts.len() - 1];
            let Some(i) = (0..older.len()).min_by_key(|&i| (keep_rank(&older[i]), i)) else { return };
            self.alerts.remove(i);
        }
    }

    /// Whether an alert with this kind and key was ever raised (and not cleared).
    pub fn has(&self, kind: &str, key: &str) -> bool {
        self.alerts.iter().any(|a| a.kind == kind && a.key == key)
    }

    pub fn acknowledge(&mut self, id: Option<u64>) {
        for a in self.alerts.iter_mut() {
            if id.is_none_or(|id| a.id == id) {
                a.acknowledged = true;
            }
        }
    }

    pub fn acknowledge_many(&mut self, ids: &[u64]) {
        for a in self.alerts.iter_mut().filter(|a| ids.contains(&a.id)) {
            a.acknowledged = true;
        }
    }
}

/// The devices an alert's text names, by MAC or private address. Some keys
/// leave them out: `arp_spoof` has only the claimed address, so a second
/// attacker would otherwise pass as the one already acknowledged.
fn lan_devices(detail: &str) -> BTreeSet<String> {
    detail
        .split(|c: char| !c.is_ascii_hexdigit() && c != ':' && c != '.')
        .map(|w| w.trim_matches(['.', ':']))
        .filter_map(|w| {
            let ip = || w.parse::<IpAddr>().ok().filter(is_private_ip).map(|ip| ip.to_string());
            norm_mac(w).or_else(ip)
        })
        .collect()
}

/// How much an alert deserves its place in a full log: severity first, then
/// whether it's still open.
fn keep_rank(a: &Alert) -> (Severity, bool) {
    (a.severity, !a.acknowledged)
}

/// An alert the user asked not to see again: this kind, about this thing.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Mute {
    pub kind: String,
    pub key: String,
    /// The muted alert's title, to recognise it by in Settings.
    pub title: String,
    pub since: u64,
}

const MAX_MUTES: usize = 200;

pub fn is_muted(mutes: &[Mute], kind: &str, key: &str) -> bool {
    mutes.iter().any(|m| m.kind == kind && m.key == key)
}

/// Adds a mute, newest last. Returns whether it changed anything.
pub fn add_mute(mutes: &mut Vec<Mute>, m: Mute) -> Result<bool, String> {
    if is_muted(mutes, &m.kind, &m.key) {
        return Ok(false);
    }
    if mutes.len() >= MAX_MUTES {
        return Err("You have 200 muted alerts. Unmute some in Settings first.".into());
    }
    mutes.push(m);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(key: &str) -> AlertDraft {
        AlertDraft {
            severity: Severity::Medium,
            kind: "port_scan",
            key: key.into(),
            title: "t".into(),
            detail: "d".into(),
        }
    }

    #[test]
    fn merges_repeats() {
        let mut log = AlertLog::load(std::env::temp_dir().join("netwatch-alerts-test-none.json"));
        log.alerts.clear();
        assert!(log.push(draft("1.2.3.4"), 1_000).1);
        let (a, new) = log.push(draft("1.2.3.4"), 2_000);
        assert!(!new);
        assert_eq!(a.count, 2);
        assert!(log.push(draft("5.6.7.8"), 3_000).1);
        assert!(log.push(draft("5.6.7.8"), 3_000 + MERGE_WINDOW_MS + 1).1);
    }

    #[test]
    fn amending_changes_the_alert_without_adding_one() {
        let mut log = AlertLog::load(std::env::temp_dir().join("netwatch-alerts-test-none3.json"));
        assert!(log.amend("port_scan", "x", "t2".into(), "d2".into(), 5).is_none());
        let id = log.push(draft("x"), 1).0.id;
        log.acknowledge(Some(id));
        let a = log.amend("port_scan", "x", "t2".into(), "d2".into(), 9_000_000).unwrap();
        assert_eq!((a.id, a.ts, a.last_ts, a.count, a.acknowledged), (id, 1, 9_000_000, 1, true));
        assert_eq!((log.alerts.len(), log.alerts[0].title.as_str()), (1, "t2"));
    }

    #[test]
    fn an_acknowledged_alert_stays_acknowledged_while_it_repeats() {
        let mut log = AlertLog { path: PathBuf::new(), alerts: Vec::new() };
        let id = log.push(draft("1.2.3.4"), 0).0.id;
        log.acknowledge(Some(id));
        // Repeats for hours, each within the window of the last.
        let step = MERGE_WINDOW_MS - 1;
        for i in 1..=20 {
            let (a, new) = log.push(draft("1.2.3.4"), i * step);
            assert!(!new && a.acknowledged && a.id == id);
            assert_eq!((a.count, a.last_ts), (i as u32 + 1, i * step));
        }
        let now = 20 * step;
        assert!(log.push(draft("1.2.3.5"), now).1, "another target");
        assert!(log.push(AlertDraft { kind: "beacon", ..draft("1.2.3.4") }, now).1, "another kind");
        // Worse than what was acknowledged, and that alert then collects its own repeats.
        let worse = || AlertDraft { severity: Severity::High, ..draft("1.2.3.4") };
        let (a, new) = log.push(worse(), now + 1);
        assert!(new && !a.acknowledged);
        assert!(!log.push(worse(), now + 2).1);
        log.acknowledge(None);
        // Back after a real gap.
        let (a, new) = log.push(draft("1.2.3.4"), now + 2 + MERGE_WINDOW_MS);
        assert!(new && !a.acknowledged);
    }

    #[test]
    fn acknowledging_one_attacker_does_not_cover_another() {
        let mut log = AlertLog { path: PathBuf::new(), alerts: Vec::new() };
        let spoof = |how: &str, mac: &str| AlertDraft {
            severity: Severity::High,
            kind: "arp_spoof",
            key: "192.168.0.1".into(),
            title: "Router's MAC address changed".into(),
            detail: format!("An ARP {how} says your router 192.168.0.1 is now at {mac} (it was 02:00:00:00:00:01)."),
        };
        let first = log.push(spoof("reply", "02:00:00:00:00:66"), 0).0.id;
        log.acknowledge(None);
        assert!(!log.push(spoof("request", "02:00:00:00:00:66"), 1_000).1);
        let (second, new) = log.push(spoof("reply", "02:00:00:00:00:77"), 2_000);
        assert!(new && !second.acknowledged);
        // Both keep going: each repeat goes to its own alert.
        assert_eq!(log.push(spoof("reply", "02:00:00:00:00:66"), 3_000).0.id, first);
        assert_eq!(log.push(spoof("reply", "02:00:00:00:00:77"), 4_000).0.id, second.id);
        // Same key, another port in the title.
        let app = |port: u16| AlertDraft { title: format!("app started accepting connections (port {port})"), ..draft("app") };
        log.push(app(80), 0);
        log.acknowledge(None);
        assert!(!log.push(app(80), 1).1 && log.push(app(8080), 2).1);
        // Each time a watched device leaves counts.
        let left = || AlertDraft { kind: "presence", ..draft("02:00:00:00:00:05:left") };
        log.push(left(), 0);
        log.acknowledge(None);
        assert!(log.push(left(), 600_000).1);
    }

    #[test]
    fn finds_the_devices_an_alert_names() {
        let found = lan_devices("192.168.0.9 (at 02:00:00:00:00:0A) reached 203.0.113.7 on port 443, 12s ago. fd00::1.");
        assert_eq!(found, ["02:00:00:00:00:0a", "192.168.0.9", "fd00::1"].map(String::from).into());
    }

    #[test]
    fn a_full_log_drops_routine_alerts_before_security_ones() {
        let mut log = AlertLog::load(std::env::temp_dir().join("netwatch-alerts-test-none2.json"));
        let mk = |severity, kind: &'static str, key: String| AlertDraft {
            severity, kind, key, title: "t".into(), detail: "d".into(),
        };
        log.push(mk(Severity::High, "arp_spoof", "router".into()), 1);
        log.push(mk(Severity::Low, "beacon", "b".into()), 2);
        for i in 0..MAX_ALERTS as u64 + 200 {
            log.push(mk(Severity::Info, "presence", format!("dev{i}")), 10 + i);
        }
        assert_eq!(log.alerts.len(), MAX_ALERTS);
        assert!(log.has("arp_spoof", "router") && log.has("beacon", "b"));
        assert!(!log.has("presence", "dev0"), "the oldest routine alert goes first");
        // In a log of nothing but worse alerts, a new one is still recorded.
        for a in log.alerts.iter_mut() {
            a.severity = Severity::High;
        }
        log.push(mk(Severity::Info, "daily_summary", "today".into()), 99_999);
        assert!(log.has("daily_summary", "today"));
        assert_eq!(log.alerts.len(), MAX_ALERTS);
    }

    #[test]
    fn mutes_cover_one_kind_about_one_thing() {
        let m = |kind: &str, key: &str| Mute { kind: kind.into(), key: key.into(), title: "t".into(), since: 1 };
        let mut v = Vec::new();
        assert_eq!(add_mute(&mut v, m("beacon", "1.2.3.4:443")), Ok(true));
        assert_eq!(add_mute(&mut v, m("beacon", "1.2.3.4:443")), Ok(false));
        assert!(is_muted(&v, "beacon", "1.2.3.4:443"));
        assert!(!is_muted(&v, "beacon", "1.2.3.5:443") && !is_muted(&v, "c2_traffic", "1.2.3.4:443"));
    }

    #[test]
    fn saves_and_reloads_atomically_without_leaving_tmp() {
        let dir = std::env::temp_dir().join(format!("netwatch-alerts-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("alerts.json");
        let mut log = AlertLog::load(path.clone());
        log.push(draft("10.0.0.5"), 12_345);
        log.save();
        assert!(!path.with_extension("tmp").exists());
        let back = AlertLog::load(path);
        assert_eq!(back.alerts.len(), 1);
        assert_eq!(back.alerts[0].key, "10.0.0.5");
        let _ = std::fs::remove_dir_all(dir);
    }
}
