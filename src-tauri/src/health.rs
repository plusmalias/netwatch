//! Connection health: periodic latency to the router and the internet, and
//! an outage log built from consecutive failed checks.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Internet targets: Cloudflare and Google DNS. Either answering counts.
pub const INTERNET_TARGETS: [[u8; 4]; 2] = [[1, 1, 1, 1], [8, 8, 8, 8]];
/// Failed checks in a row before the connection counts as down.
const FAILS_TO_DECLARE: u32 = 3;
/// After waking, Wi-Fi needs a moment to rejoin; failures until then don't count.
const WAKE_SETTLE_MS: u64 = 30_000;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct HealthSample {
    pub ts: u64,
    pub gateway_ms: Option<f32>,
    pub internet_ms: Option<f32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Outage {
    pub start: u64,
    /// `None` while it's still going on.
    pub end: Option<u64>,
    /// "internet" when the router answered but the internet didn't;
    /// "router" when the router didn't answer either; "unknown" when the
    /// router ignores our checks, so its silence says nothing.
    pub kind: String,
    /// How long the connection was really being checked, when the computer slept
    /// through most of the time between start and end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_ms: Option<u64>,
    /// NetWatch itself wasn't running for some of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_closed: Option<AppClosed>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum AppClosed {
    /// Closed before the connection came back: `end` is the last failed check,
    /// not when it really ended.
    End,
    /// Closed for a while in the middle; `checked_ms` leaves that time out.
    Part,
}

/// An outage still going on, as written to disk while it happens.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SavedOutage {
    pub outage: Outage,
    pub last_fail: u64,
    pub checked: u64,
    #[serde(default)]
    pub router: RouterId,
}

/// A connection still down this long after NetWatch closed is a new outage:
/// too much could have happened in between to call it one.
pub const RESUME_MAX_MS: u64 = 12 * 3_600_000;

impl SavedOutage {
    /// Whether an outage seen now, on this network, can be the same one.
    pub fn resumable(&self, now: u64, router: &RouterId) -> bool {
        now.saturating_sub(self.last_fail) <= RESUME_MAX_MS && self.router.same(router)
    }

    /// The outage as far as it was seen, for when the rest never will be.
    pub fn close(self) -> Outage {
        let mut o = self.outage;
        let span = self.last_fail.saturating_sub(o.start);
        o.end = Some(self.last_fail);
        o.checked_ms = match o.app_closed {
            Some(_) => Some(self.checked),
            None => mostly_asleep(self.checked, span),
        };
        o.app_closed = Some(AppClosed::End);
        o
    }
}

impl Outage {
    /// How long the connection is known to have been down.
    pub fn known_ms(&self) -> u64 {
        self.checked_ms.unwrap_or_else(|| self.end.unwrap_or(self.start).saturating_sub(self.start))
    }
}

#[derive(Debug, PartialEq)]
pub enum OutageEvent {
    Started(Outage),
    Ended(Outage),
}

#[derive(Default)]
pub struct OutageTracker {
    fails: u32,
    first_fail: u64,
    last_ts: u64,
    settle_until: u64,
    /// The last failed check that wasn't just after waking.
    last_fail: u64,
    /// Time spent checking during the open outage, leaving out sleep.
    checked: u64,
    open: Option<Outage>,
    router: RouterId,
    /// The open outage as it was saved before a restart, until a check shows
    /// whether it's still going on.
    resumed: Option<SavedOutage>,
}

impl OutageTracker {
    /// Feeds one check. `interval_ms` is the normal gap between checks; a much
    /// longer gap means the computer slept, which isn't an outage. One already
    /// going on carries over: a computer that wakes briefly all night with the
    /// router off has seen one outage, not dozens. `kind` is the outage's kind
    /// if this check starts one (see `RouterHabits::blame`).
    pub fn update(&mut self, s: &HealthSample, interval_ms: u64, kind: &str) -> Option<OutageEvent> {
        let gap = s.ts.saturating_sub(self.last_ts);
        // The time NetWatch was closed is as unseen as a sleep, however short.
        let restarted = self.resumed.is_some() && self.last_ts == 0;
        let slept = restarted || self.last_ts > 0 && gap > interval_ms * 3;
        self.last_ts = s.ts;
        if slept {
            self.fails = 0;
            self.settle_until = s.ts + WAKE_SETTLE_MS;
        } else {
            self.checked += gap;
        }
        let settling = self.settling(s.ts);
        if s.internet_ms.is_some() {
            self.fails = 0;
            let mut o = self.open.take()?;
            if let Some(saved) = self.resumed.take() {
                return Some(OutageEvent::Ended(saved.close()));
            }
            // Working straight after waking: it came back at some point during
            // the sleep, so only the part that was seen counts.
            let end = if settling { self.last_fail } else { s.ts };
            o.end = Some(end);
            o.checked_ms = known_part(&o, self.checked, end);
            return Some(OutageEvent::Ended(o));
        }
        if settling {
            return None;
        }
        self.last_fail = s.ts;
        if self.fails == 0 {
            self.first_fail = s.ts;
        }
        self.fails += 1;
        if let Some(o) = &mut self.open {
            if self.resumed.take().is_some() {
                o.app_closed = Some(AppClosed::Part);
            }
            o.checked_ms = known_part(o, self.checked, s.ts);
        } else if self.fails >= FAILS_TO_DECLARE {
            self.checked = s.ts.saturating_sub(self.first_fail);
            let o = Outage {
                start: self.first_fail,
                end: None,
                kind: kind.into(),
                checked_ms: None,
                app_closed: None,
            };
            self.open = Some(o.clone());
            return Some(OutageEvent::Started(o));
        }
        None
    }

    /// Just woke up, so failed checks say little about the connection.
    pub fn settling(&self, now: u64) -> bool {
        now < self.settle_until
    }

    pub fn current(&self) -> Option<&Outage> {
        self.open.as_ref()
    }

    /// How long the open outage has been seen for.
    pub fn seen_ms(&self) -> Option<u64> {
        let o = self.open.as_ref()?;
        Some(o.checked_ms.unwrap_or_else(|| self.last_fail.saturating_sub(o.start)))
    }

    /// No failed check is being counted, so the next would be the first.
    pub fn all_well(&self) -> bool {
        self.fails == 0
    }

    /// One more failed check would start an outage.
    pub fn about_to_declare(&self) -> bool {
        self.open.is_none() && self.fails + 1 >= FAILS_TO_DECLARE
    }

    /// The open outage, to be written to disk so a restart doesn't lose it.
    pub fn saved(&self) -> Option<SavedOutage> {
        if self.resumed.is_some() {
            return self.resumed.clone();
        }
        Some(SavedOutage {
            outage: self.open.clone()?,
            last_fail: self.last_fail,
            checked: self.checked,
            router: self.router.clone(),
        })
    }

    /// Picks up an outage that was going on when NetWatch last closed.
    pub fn resume(&mut self, saved: SavedOutage) {
        self.open = Some(saved.outage.clone());
        self.last_fail = saved.last_fail;
        self.checked = saved.checked;
        self.router = saved.router.clone();
        self.last_ts = 0;
        self.resumed = Some(saved);
    }

    /// The network the checks run on, saved with an outage.
    pub fn set_router(&mut self, router: &RouterId) {
        if self.open.is_none() {
            self.router = router.clone();
        }
    }
}

/// The part of an outage up to `end` that was really seen, when that's less
/// than all of it.
fn known_part(o: &Outage, checked: u64, end: u64) -> Option<u64> {
    match o.app_closed {
        Some(_) => Some(checked),
        None => mostly_asleep(checked, end.saturating_sub(o.start)),
    }
}

// ------------------------------------------------------------ who to blame

/// Which router the checks go to. The MAC goes missing while it's unreachable.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RouterId {
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<String>,
}

impl RouterId {
    pub fn same(&self, other: &RouterId) -> bool {
        self.ip == other.ip && !matches!((&self.mac, &other.mac), (Some(a), Some(b)) if a != b)
    }
}

/// Checks in a row that reach the internet but get no ping reply from the
/// router, before it counts as one that ignores ping.
const SILENT_CHECKS: u32 = 6;
/// Then look for it another way again this often (30 min of checks).
const SIGNS_EVERY: u32 = 180;

/// Signs of a router other than a ping reply.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RouterSigns {
    /// It accepted or refused a TCP connection.
    pub tcp: bool,
    /// The system's neighbour table has its hardware address.
    pub listed: bool,
    /// That entry is proof it's there now, not just a memory of it.
    #[serde(skip)]
    pub heard: bool,
}

/// How this network's router behaves while everything works, so its silence
/// in an outage can be read. Kept across restarts.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RouterHabits {
    router: RouterId,
    answers_ping: bool,
    signs: RouterSigns,
    /// Checks in a row that reached the internet with the router silent.
    #[serde(skip)]
    silent: u32,
}

impl RouterHabits {
    /// Learns from one check. True when the router ignores ping and it's time
    /// to see what else it answers (`learn_signs`).
    pub fn learn(&mut self, router: &RouterId, s: &HealthSample) -> bool {
        if !self.router.same(router) {
            *self = RouterHabits { router: router.clone(), ..Default::default() };
        } else if self.router.mac.is_none() {
            self.router.mac = router.mac.clone();
        }
        if s.gateway_ms.is_some() {
            self.answers_ping = true;
            self.silent = 0;
            return false;
        }
        // With the internet down too, silence may just be the outage.
        if s.internet_ms.is_none() || router.ip.is_none() {
            return false;
        }
        self.silent += 1;
        if self.silent < SILENT_CHECKS {
            return false;
        }
        self.answers_ping = false;
        (self.silent - SILENT_CHECKS) % SIGNS_EVERY == 0
    }

    /// Worth saving again: something other than the running count changed.
    pub fn differs(&self, was: &RouterHabits) -> bool {
        (&self.router, self.answers_ping, self.signs) != (&was.router, was.answers_ping, was.signs)
    }

    pub fn learn_signs(&mut self, signs: RouterSigns) {
        self.signs = RouterSigns { heard: false, ..signs };
    }

    /// The kind of outage a failed check points to. `look` checks for the
    /// router another way, and only runs when a missing ping reply proves nothing.
    pub fn blame(&self, router: &RouterId, s: &HealthSample, look: impl FnOnce() -> RouterSigns) -> &'static str {
        if s.gateway_ms.is_some() {
            return "internet";
        }
        if router.ip.is_none() {
            return "unknown";
        }
        let known = self.router.same(router);
        if known && self.answers_ping {
            return "router";
        }
        let now = look();
        if now.tcp || now.heard {
            "internet"
        } else if known && (self.signs.tcp || self.signs.listed && !now.listed) {
            // Something it normally does has stopped.
            "router"
        } else {
            "unknown"
        }
    }
}

// ------------------------------------------------------------ DNS

/// Looked up through the system's own resolver. Both are sites the HTTPS check
/// already contacts; the second is only asked when the first fails, so one
/// site's own trouble isn't taken for broken DNS.
const DNS_NAMES: [&str; 2] = ["www.cloudflare.com", "www.apple.com"];
const DNS_EVERY_MS: u64 = 2 * 60_000;
const DNS_RETRY_MS: u64 = 30_000;
const DNS_FAILS_TO_DECLARE: u32 = 3;

pub fn dns_works(lookup: impl Fn(&str) -> bool) -> bool {
    DNS_NAMES.iter().any(|n| lookup(n))
}

#[derive(Debug, PartialEq)]
pub enum DnsEvent {
    Down { since: u64 },
    Up { since: u64 },
}

/// Tells "names can't be looked up" apart from "the internet is down".
#[derive(Default)]
pub struct DnsTracker {
    fails: u32,
    first_fail: u64,
    down: Option<u64>,
}

impl DnsTracker {
    /// Feeds one lookup. `online` means the internet itself answered around
    /// then; without that a failed lookup says nothing about DNS.
    pub fn update(&mut self, ts: u64, online: bool, resolved: bool) -> Option<DnsEvent> {
        if resolved {
            self.fails = 0;
            return self.down.take().map(|since| DnsEvent::Up { since });
        }
        if !online {
            self.fails = 0;
            return None;
        }
        if self.fails == 0 {
            self.first_fail = ts;
        }
        self.fails += 1;
        if self.down.is_some() || self.fails < DNS_FAILS_TO_DECLARE {
            return None;
        }
        self.down = Some(self.first_fail);
        Some(DnsEvent::Down { since: self.first_fail })
    }

    /// Picks up a failure that was going on when NetWatch last closed.
    pub fn resume(&mut self, since: u64) {
        self.down = Some(since);
    }

    pub fn down_since(&self) -> Option<u64> {
        self.down
    }

    /// Down, or the last lookup failed while the internet worked.
    pub fn failing(&self) -> bool {
        self.fails > 0 || self.down.is_some()
    }

    /// Whether to look up again. `hurry`: something else just failed to.
    pub fn due(&self, since_last_ms: u64, hurry: bool) -> bool {
        since_last_ms >= if self.failing() || hurry { DNS_RETRY_MS } else { DNS_EVERY_MS }
    }
}

/// `checked`, if it covers less than half of `span`.
pub fn mostly_asleep(checked: u64, span: u64) -> Option<u64> {
    (checked < span / 2).then_some(checked)
}

/// `125_000` → `2m 5s`
pub fn fmt_duration(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m {}s", s / 60, s % 60),
        _ => format!("{}h {}m", s / 3600, (s % 3600) / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl OutageTracker {
        /// `update` with a router that normally answers ping.
        fn feed(&mut self, s: &HealthSample, interval_ms: u64) -> Option<OutageEvent> {
            self.update(s, interval_ms, if s.gateway_ms.is_some() { "internet" } else { "router" })
        }
    }

    fn router(mac: Option<&str>) -> RouterId {
        RouterId { ip: Some(Ipv4Addr::new(192, 168, 0, 1)), mac: mac.map(Into::into) }
    }

    /// Down from 10 s, checked up to 60 s, then written out and read back.
    fn interrupted() -> SavedOutage {
        let mut t = OutageTracker::default();
        t.set_router(&router(Some("02:00:00:00:00:01")));
        for i in 1..=6 {
            t.feed(&sample(i * 10_000, true, false), 10_000);
        }
        let json = serde_json::to_string(&t.saved().unwrap()).unwrap();
        serde_json::from_str(&json).unwrap()
    }

    fn ended(e: Option<OutageEvent>) -> Outage {
        match e {
            Some(OutageEvent::Ended(o)) => o,
            other => panic!("expected end, got {other:?}"),
        }
    }

    #[test]
    fn an_outage_over_by_the_next_start_ends_where_it_was_last_seen() {
        let mut t = OutageTracker::default();
        t.resume(interrupted());
        assert_eq!(t.current().unwrap().start, 10_000);
        let o = ended(t.feed(&sample(3_600_000, true, true), 10_000));
        assert_eq!((o.start, o.end, o.known_ms(), o.app_closed), (10_000, Some(60_000), 50_000, Some(AppClosed::End)));
        // Failures while Wi-Fi rejoins after the restart prove nothing.
        let mut t = OutageTracker::default();
        t.resume(interrupted());
        for ts in [70_000, 80_000, 90_000] {
            assert_eq!(t.feed(&sample(ts, false, false), 10_000), None);
            assert_eq!(t.saved(), Some(interrupted()));
        }
        let o = ended(t.feed(&sample(101_000, true, true), 10_000));
        assert_eq!((o.end, o.known_ms()), (Some(60_000), 50_000));
        assert_eq!((t.saved(), t.current()), (None, None));
    }

    #[test]
    fn an_outage_still_on_after_a_restart_carries_on_without_the_gap() {
        let mut t = OutageTracker::default();
        t.resume(interrupted());
        // Closed for 40 s. 30 s of settling, then failures that count.
        let mut ts = 100_000;
        while ts <= 200_000 {
            assert_eq!(t.feed(&sample(ts, true, false), 10_000), None, "no second start");
            ts += 10_000;
        }
        assert_eq!(t.current().unwrap().app_closed, Some(AppClosed::Part));
        // Even closed and opened a second time.
        let mut again = OutageTracker::default();
        again.resume(t.saved().unwrap());
        assert_eq!(ended(again.feed(&sample(900_000, true, true), 10_000)).known_ms(), 150_000);
        let o = ended(t.feed(&sample(ts, true, true), 10_000));
        assert_eq!((o.start, o.end, o.app_closed), (10_000, Some(210_000), Some(AppClosed::Part)));
        assert_eq!(o.checked_ms, Some(160_000), "200 s less the 40 s closed");
    }

    #[test]
    fn an_old_outage_or_one_from_another_network_is_not_resumed() {
        let s = interrupted();
        assert!(s.resumable(3_600_000, &router(None)));
        assert!(!s.resumable(24 * 3_600_000, &router(None)));
        assert!(!s.resumable(3_600_000, &router(Some("02:00:00:00:00:02"))));
        assert!(!s.resumable(3_600_000, &RouterId::default()));
        assert_eq!(s.close().end, Some(60_000));
    }

    #[test]
    fn outages_saved_by_older_versions_still_load() {
        let o: Outage = serde_json::from_str(r#"{"start":1,"end":5,"kind":"internet"}"#).unwrap();
        assert_eq!((o.app_closed, o.known_ms()), (None, 4));
        assert!(!serde_json::to_string(&o).unwrap().contains("app_closed"));
    }

    #[test]
    fn knows_how_long_an_open_outage_has_been_seen() {
        let mut t = OutageTracker::default();
        assert!(t.all_well() && !t.about_to_declare());
        for ts in [10_000, 20_000] {
            t.feed(&sample(ts, true, false), 10_000);
        }
        assert!(t.about_to_declare() && t.seen_ms().is_none());
        t.feed(&sample(30_000, true, false), 10_000);
        assert_eq!(t.seen_ms(), Some(20_000));
        t.feed(&sample(40_000, true, false), 10_000);
        assert_eq!(t.seen_ms(), Some(30_000));
    }

    const NOTHING: RouterSigns = RouterSigns { tcp: false, listed: false, heard: false };

    #[test]
    fn a_router_that_answers_ping_is_blamed_for_silence_without_looking_further() {
        let (r, mut h) = (router(None), RouterHabits::default());
        h.learn(&r, &sample(0, true, true));
        let not_needed = || -> RouterSigns { panic!("looked") };
        assert_eq!(h.blame(&r, &sample(1, false, false), not_needed), "router");
        assert_eq!(h.blame(&r, &sample(1, true, false), not_needed), "internet");
        // A few lost replies don't change that, nor does an outage.
        for i in 0..5 {
            assert!(!h.learn(&r, &sample(i, false, true)));
        }
        for i in 0..50 {
            assert!(!h.learn(&r, &sample(i, false, false)));
        }
        assert_eq!(h.blame(&r, &sample(1, false, false), not_needed), "router");
    }

    #[test]
    fn a_router_that_ignores_ping_is_checked_another_way() {
        let (r, mut h) = (router(None), RouterHabits::default());
        let due: Vec<u64> = (0..200).filter(|&i| h.learn(&r, &sample(i, false, true))).collect();
        assert_eq!(due, [5, 185]);
        let was = h.clone();
        h.learn(&r, &sample(200, false, true));
        assert!(!h.differs(&was), "nothing to write for one more silent check");
        let down = sample(1, false, false);
        let tcp = RouterSigns { tcp: true, ..NOTHING };
        let heard = RouterSigns { listed: true, heard: true, ..NOTHING };
        let stale = RouterSigns { listed: true, ..NOTHING };
        assert_eq!(h.blame(&r, &down, || tcp), "internet");
        assert_eq!(h.blame(&r, &down, || heard), "internet");
        // Nothing it was ever seen to do: say so rather than blame the Wi-Fi.
        assert_eq!(h.blame(&r, &down, || NOTHING), "unknown");
        h.learn_signs(tcp);
        assert_eq!(h.blame(&r, &down, || NOTHING), "router");
        h.learn_signs(heard);
        assert_eq!(h.blame(&r, &down, || NOTHING), "router");
        assert_eq!(h.blame(&r, &down, || stale), "unknown");
        // It survives a restart, but not a move to another network.
        let h: RouterHabits = serde_json::from_str(&serde_json::to_string(&h).unwrap()).unwrap();
        assert_eq!(h.blame(&r, &down, || NOTHING), "router");
        let elsewhere = RouterId { ip: Some(Ipv4Addr::new(10, 0, 0, 1)), mac: None };
        assert_eq!(h.blame(&elsewhere, &down, || NOTHING), "unknown");
        assert_eq!(h.blame(&RouterId::default(), &down, || tcp), "unknown");
    }

    #[test]
    fn dns_is_down_only_while_the_internet_answers() {
        let mut d = DnsTracker::default();
        // The internet is down: lookups fail too, but that isn't DNS.
        for ts in 0..10 {
            assert_eq!(d.update(ts, false, false), None);
        }
        assert!(!d.failing());
        assert_eq!(d.update(100, true, false), None);
        assert_eq!(d.update(200, true, false), None);
        assert!(d.failing() && d.down_since().is_none());
        assert_eq!(d.update(300, true, false), Some(DnsEvent::Down { since: 100 }));
        assert_eq!(d.update(400, true, false), None, "said once");
        assert_eq!(d.update(500, false, false), None);
        assert_eq!(d.down_since(), Some(100));
        assert_eq!(d.update(600, true, true), Some(DnsEvent::Up { since: 100 }));
        assert_eq!((d.update(700, true, true), d.failing()), (None, false));
        // One that recovers in between isn't reported.
        for (ts, ok) in [(1, false), (2, false), (3, true), (4, false), (5, false)] {
            assert_eq!(d.update(ts, true, ok), None);
        }
        // Left over from before a restart.
        let mut d = DnsTracker::default();
        d.resume(50);
        assert_eq!(d.update(900, true, true), Some(DnsEvent::Up { since: 50 }));
    }

    #[test]
    fn dns_lookups_stay_rare() {
        let mut d = DnsTracker::default();
        assert!(!d.due(60_000, false) && d.due(120_000, false) && d.due(30_000, true) && !d.due(20_000, true));
        d.update(1, true, false);
        assert!(d.due(30_000, false));
        // The second name is only asked when the first fails.
        let asked = std::cell::RefCell::new(Vec::new());
        assert!(dns_works(|n| { asked.borrow_mut().push(n.to_string()); true }));
        assert_eq!(asked.borrow().len(), 1);
        assert!(dns_works(|n| n == DNS_NAMES[1]) && !dns_works(|_| false));
        // Only names NetWatch contacts anyway.
        assert!(DNS_NAMES.iter().all(|n| crate::certs::INTERCEPT_HOSTS.contains(n)));
    }

    fn sample(ts: u64, gw: bool, inet: bool) -> HealthSample {
        HealthSample {
            ts,
            gateway_ms: gw.then_some(3.0),
            internet_ms: inet.then_some(30.0),
        }
    }

    #[test]
    fn declares_outage_after_three_failures_and_closes_it() {
        let mut t = OutageTracker::default();
        assert_eq!(t.feed(&sample(0, true, true), 10_000), None);
        assert_eq!(t.feed(&sample(10_000, true, false), 10_000), None);
        assert_eq!(t.feed(&sample(20_000, true, false), 10_000), None);
        let started = t.feed(&sample(30_000, true, false), 10_000);
        assert_eq!(
            started,
            Some(OutageEvent::Started(Outage { start: 10_000, end: None, kind: "internet".into(), checked_ms: None, app_closed: None }))
        );
        assert_eq!(t.feed(&sample(40_000, false, false), 10_000), None);
        match t.feed(&sample(50_000, true, true), 10_000) {
            Some(OutageEvent::Ended(o)) => assert_eq!((o.start, o.end), (10_000, Some(50_000))),
            other => panic!("expected end, got {other:?}"),
        }
        assert!(t.current().is_none());
    }

    #[test]
    fn a_blip_or_sleep_is_not_an_outage() {
        let mut t = OutageTracker::default();
        t.feed(&sample(0, true, false), 10_000);
        t.feed(&sample(10_000, true, false), 10_000);
        assert_eq!(t.feed(&sample(20_000, true, true), 10_000), None);
        t.feed(&sample(30_000, false, false), 10_000);
        t.feed(&sample(40_000, false, false), 10_000);
        // Woke from sleep 10 minutes later: the failure count starts over.
        assert_eq!(t.feed(&sample(640_000, false, false), 10_000), None);
    }

    #[test]
    fn an_outage_over_before_waking_ends_at_the_last_failed_check() {
        let mut t = OutageTracker::default();
        for ts in [10_000, 20_000, 30_000, 40_000] {
            t.feed(&sample(ts, true, false), 10_000);
        }
        // Fifteen hours asleep must not become a fifteen-hour outage.
        match t.feed(&sample(15 * 3_600_000, true, true), 10_000) {
            Some(OutageEvent::Ended(o)) => assert_eq!((o.start, o.end, o.checked_ms), (10_000, Some(40_000), None)),
            other => panic!("expected end, got {other:?}"),
        }
        assert!(t.current().is_none());
    }

    #[test]
    fn a_night_of_brief_wakes_with_the_router_off_is_one_outage() {
        let mut t = OutageTracker::default();
        t.feed(&sample(10_000, true, true), 10_000);
        let (mut started, mut ended) = (0, Vec::new());
        let mut feed = |t: &mut OutageTracker, ts, ok| match t.feed(&sample(ts, ok, ok), 10_000) {
            Some(OutageEvent::Started(_)) => started += 1,
            Some(OutageEvent::Ended(o)) => ended.push(o),
            None => {}
        };
        let mut ts = 0;
        for wake in 1..=20u64 {
            for check in 0..8 {
                ts = wake * 40 * 60_000 + check * 10_000;
                feed(&mut t, ts, false);
            }
        }
        // Awake for good, and the router comes back a minute later.
        for check in 1..=6 {
            feed(&mut t, ts + check * 10_000, false);
        }
        feed(&mut t, ts + 70_000, true);
        assert_eq!((started, ended.len()), (1, 1));
        let o = &ended[0];
        let span = o.end.unwrap() - o.start;
        assert!(span > 12 * 3_600_000);
        // About 70 s in each of 20 wakes plus the last minute.
        let checked = o.checked_ms.expect("mostly asleep");
        assert!((20 * 60_000..=25 * 60_000).contains(&checked), "{checked}");
        assert_eq!(o.known_ms(), checked);
    }

    #[test]
    fn brief_wakes_are_not_outages_but_a_lasting_failure_is() {
        let mut t = OutageTracker::default();
        t.feed(&sample(10_000, true, true), 10_000);
        // Woken briefly overnight with Wi-Fi off.
        let wake = 3_600_000;
        for i in 0..3 {
            assert_eq!(t.feed(&sample(wake + i * 10_000, false, false), 10_000), None);
        }
        // Still failing once Wi-Fi has had time to rejoin: a real outage.
        let mut started = None;
        for i in 3..6 {
            started = started.or(t.feed(&sample(wake + i * 10_000, false, false), 10_000));
        }
        assert!(matches!(started, Some(OutageEvent::Started(_))));
    }

    #[test]
    fn formats_durations() {
        assert_eq!(fmt_duration(42_000), "42s");
        assert_eq!(fmt_duration(125_000), "2m 5s");
        assert_eq!(fmt_duration(3_720_000), "1h 2m");
    }
}
