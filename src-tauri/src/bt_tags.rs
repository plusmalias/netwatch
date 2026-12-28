//! Unknown item trackers over time: whether one has really stayed with this
//! computer, and whether it came along to another place. Plain rules over
//! plain data; `core/bluetooth.rs` feeds them. Tag sightings are kept in
//! memory only, and nothing here looks anything up or contacts anyone.

use std::collections::HashMap;

// ------------------------------------------------------------ staying close

// Tags away from their owner advertise every few seconds, so one that is
// really with you gets many chances a minute to be heard, but a bag, a body or
// a car boot can swallow most of them. The rules are therefore generous about
// silence and strict about time: half the minutes is enough, but they have to
// be spread over the whole period, not one sighting at each end.

/// Time is cut into slots this long; one advertisement marks a slot as heard.
const SLOT_MS: u64 = 60_000;
/// An unknown tag around this long raises an alert…
pub const STAY_MS: u64 = 15 * 60_000;
/// …if it was heard in at least this many of the last 15 one-minute slots. A
/// weak tag heard every other minute passes; one that goes by three or four
/// times doesn't.
const STAY_SLOTS: u32 = 8;
const RECENT_SLOTS: u64 = 15;
/// Silent this long while NetWatch was listening: it left. Start over.
const LEFT_MS: u64 = 5 * 60_000;
/// Longer than this by the clock also starts over, even if NetWatch couldn't
/// listen (asleep, Bluetooth off): nobody knows where the tag was meanwhile.
const UNKNOWN_MS: u64 = 30 * 60_000;

/// How steadily a tag has been around. Times are on the "listening clock",
/// which only runs while the scan does, so a short sleep or a scan restart
/// doesn't count as the tag being away (nor as it being here).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stay {
    start: u64,
    last: u64,
    /// When it was last heard, by the ordinary clock. 0 = never.
    pub heard_at: u64,
    /// One bit per slot, newest lowest: heard in it or not.
    slots: u32,
}

impl Stay {
    pub fn hear(&mut self, listened: u64, now: u64) {
        if self.slots == 0 || listened.saturating_sub(self.last) >= LEFT_MS || now.saturating_sub(self.heard_at) >= UNKNOWN_MS {
            *self = Stay { start: listened, last: listened, heard_at: now, slots: 1 };
            return;
        }
        let passed = (listened / SLOT_MS).saturating_sub(self.last / SLOT_MS);
        self.slots = (self.slots << passed) | 1;
        self.last = listened;
        self.heard_at = now;
    }

    pub fn length_ms(&self) -> u64 {
        self.last.saturating_sub(self.start)
    }

    /// It has been here throughout the last 15 minutes or more.
    pub fn stayed(&self) -> bool {
        self.length_ms() >= STAY_MS && (self.slots & ((1 << RECENT_SLOTS) - 1)).count_ones() >= STAY_SLOTS
    }

    /// Continues an earlier identifier's stay as this one.
    fn follow_on(&mut self, before: &Stay) {
        let passed = (self.last / SLOT_MS).saturating_sub(before.last / SLOT_MS) as u32;
        self.slots |= before.slots.checked_shl(passed).unwrap_or(0);
        self.start = before.start;
    }
}

// Tags change their identifier: once a day when long away from their owner,
// but some (a SmartTag in its first day away) every 15 minutes, which would
// restart the 15 minutes above each time. So when one tag goes silent just as
// another of the same make starts, they are taken to be one tag. Only when
// there is exactly one candidate on each side: in a crowd it would be a guess.

/// Look at a new tag once NetWatch has listened this long since it appeared,
/// so that it is clear whether the earlier one really went silent.
const SETTLE_MS: u64 = 90_000;
/// The new identifier starts within this long of the old one's last advert…
const SWAP_GAP_MS: u64 = 60_000;
/// …or slightly before it (both may be in the air for a moment).
const SWAP_OVERLAP_MS: u64 = 5_000;
/// The earlier one must have been around this long: passers-by don't chain up.
const SWAP_MIN_STAY_MS: u64 = 5 * 60_000;

/// An unknown tag as the rules see it.
#[derive(Clone, Debug)]
pub struct Tag {
    pub id: String,
    /// "Tile", "Apple Find My"…
    pub make: String,
    pub stay: Stay,
    /// Already checked for an earlier identifier.
    pub settled: bool,
}

/// What to do about tags that have been around long enough to judge:
/// (new id, the id it used before if it is a tag that changed identifier).
pub fn settle(tags: &[Tag], listened: u64) -> Vec<(String, Option<String>)> {
    let took_over = |new: &Tag, old: &Tag| {
        new.id != old.id
            && new.make == old.make
            && old.stay.length_ms() >= SWAP_MIN_STAY_MS
            && old.stay.last <= new.stay.start + SWAP_OVERLAP_MS
            && new.stay.start <= old.stay.last + SWAP_GAP_MS
    };
    tags.iter()
        .filter(|t| !t.settled && listened.saturating_sub(t.stay.start) >= SETTLE_MS)
        .map(|new| {
            let mut before = tags.iter().filter(|old| took_over(new, old));
            let old = match (before.next(), before.next()) {
                (Some(o), None) if tags.iter().filter(|t| took_over(t, o)).count() == 1 => Some(o.id.clone()),
                _ => None,
            };
            (new.id.clone(), old)
        })
        .collect()
}

/// Continues `before`'s stay under the new identifier.
pub fn join(new: &mut Stay, before: &Stay) {
    new.follow_on(before);
}

// ------------------------------------------------------- moving to another place

// Without a location, the router tells one place from another. Another router
// is not enough, though: at home people hop between Wi-Fi and cable, a guest
// network, an extender or a phone's hotspot, with a neighbour's tag in range
// all along. Going somewhere takes time off the network; hopping takes seconds.

/// Off the old network at least this long before joining the new one: moved.
/// Any quicker and both networks are taken to be at the same place, for good.
const MOVE_MIN_MS: u64 = 2 * 60_000;
/// Readings further apart than this don't connect (asleep or offline between).
const READING_GAP_MS: u64 = 60_000;
/// A new router has to be read again after this long before it counts. Right
/// after waking, the system can still report the previous network.
const CONFIRM_MS: u64 = 5_000;
/// For the same reason, a network has to be in use this long before anything is
/// concluded from having been on it.
const SETTLED_MS: u64 = 60_000;
const MAX_PAIRS: usize = 64;

#[derive(Clone, Debug, PartialEq)]
struct Place {
    router: String,
    since: u64,
    last: u64,
}

/// Which network this computer is on, as a stand-in for where it is.
#[derive(Clone, Debug, Default)]
pub struct PlaceWatch {
    now: Option<Place>,
    /// A router read once, waiting to be confirmed.
    seen_once: Option<(String, u64)>,
    /// Routers known to be at the same place, oldest pair first.
    pub same: Vec<(String, String)>,
}

/// The router's address, if it says anything about where this computer is.
/// `known` is whether this network was already in use on an earlier day.
pub fn place_id(router: &str, gateway_ip: Option<std::net::Ipv4Addr>, known: bool) -> Option<&str> {
    // An iPhone hotspot always uses this address; it travels with you.
    let hotspot = gateway_ip.is_some_and(|g| g.octets()[..3] == [172, 20, 10]);
    // Android invents a random address for its hotspot. Some real routers have
    // such an address too, but keep it, so those count from the next day.
    let made_up = crate::util::is_randomized_mac(router) && !known;
    // OpenVPN's Windows adapter reports a gateway of its own.
    (!hotspot && !made_up && !router.starts_with("00:ff:")).then_some(router)
}

/// One router's networks (main, guest, 5 GHz) have addresses that differ only
/// in the first or last part.
fn same_box(a: &str, b: &str) -> bool {
    a == b || (a.len() == 17 && b.len() == 17 && a.is_ascii() && b.is_ascii() && a[3..14] == b[3..14])
}

impl PlaceWatch {
    pub fn new(same: Vec<(String, String)>) -> Self {
        PlaceWatch { same, ..Default::default() }
    }

    /// Takes a reading of the router, a few times a minute. Returns true when
    /// `same` grew, so that it can be saved.
    pub fn read(&mut self, router: Option<&str>, now: u64) -> bool {
        let Some(router) = router else {
            self.seen_once = None;
            return false;
        };
        if let Some(p) = self.now.as_mut().filter(|p| p.router == router && now.saturating_sub(p.last) <= READING_GAP_MS) {
            p.last = now;
            self.seen_once = None;
            return false;
        }
        let first = match &self.seen_once {
            Some((r, t)) if r == router && now.saturating_sub(*t) <= READING_GAP_MS => *t,
            _ => {
                self.seen_once = Some((router.to_string(), now));
                return false;
            }
        };
        if now.saturating_sub(first) < CONFIRM_MS {
            return false;
        }
        self.seen_once = None;
        let hopped_from = self
            .now
            .replace(Place { router: router.to_string(), since: now, last: now })
            .filter(|p| p.last.saturating_sub(p.since) >= SETTLED_MS && first.saturating_sub(p.last) < MOVE_MIN_MS)
            .map(|p| p.router)
            .filter(|p| !self.same_place(p, router));
        let Some(from) = hopped_from else { return false };
        self.same.push((from, router.to_string()));
        if self.same.len() > MAX_PAIRS {
            self.same.remove(0);
        }
        true
    }

    /// The router this computer is on right now, and since when.
    pub fn current(&self, now: u64) -> Option<(&str, u64)> {
        let p = self.now.as_ref().filter(|p| self.seen_once.is_none() && now.saturating_sub(p.last) <= READING_GAP_MS)?;
        Some((&p.router, p.since))
    }

    pub fn same_place(&self, a: &str, b: &str) -> bool {
        same_box(a, b) || self.same.iter().any(|(x, y)| (x == a && y == b) || (x == b && y == a))
    }
}

/// First and later sightings at least this far apart, as with Location.
const TRAVEL_MIN_MS: u64 = crate::location::FOLLOW_MIN_GAP_MS;
/// Sightings are kept this long. It has to outlast a commute with the lid
/// closed; after a day a tag has a new identifier anyway.
const TRAVEL_KEEP_MS: u64 = 24 * 3_600_000;

#[derive(Clone, Debug)]
struct FirstSeen {
    router: String,
    ts: u64,
    last: u64,
}

/// Where each unknown tag was first heard. Memory only.
#[derive(Default, Debug)]
pub struct TravelWatch {
    first: HashMap<String, FirstSeen>,
}

impl TravelWatch {
    /// A tag was heard at `heard_at`. Returns how many minutes ago it was
    /// first heard if that was at another place, 15 minutes ago or more.
    pub fn hear(&mut self, id: &str, heard_at: u64, places: &PlaceWatch, now: u64) -> Option<u64> {
        let (router, since) = places.current(now)?;
        // Heard before this computer got here, or not lately: says nothing about here.
        if heard_at < since || now.saturating_sub(heard_at) > READING_GAP_MS {
            return None;
        }
        if !self.first.contains_key(id) && heard_at < since + SETTLED_MS {
            return None;
        }
        let f = self.first.entry(id.to_string()).or_insert_with(|| FirstSeen { router: router.to_string(), ts: heard_at, last: heard_at });
        f.last = heard_at;
        let apart = heard_at.saturating_sub(f.ts);
        (apart >= TRAVEL_MIN_MS && !places.same_place(&f.router, router)).then_some(apart / 60_000)
    }

    /// A tag changed its identifier; it was first heard where the old one was.
    pub fn renamed(&mut self, old: &str, new: &str) {
        if let Some(f) = self.first.get(old).cloned() {
            self.first.insert(new.to_string(), f);
        }
    }

    pub fn forget(&mut self, id: &str) {
        self.first.remove(id);
    }

    pub fn prune(&mut self, now: u64) {
        self.first.retain(|_, f| now.saturating_sub(f.last) < TRAVEL_KEEP_MS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;
    const SEC: u64 = 1_000;
    const T0: u64 = 1_000_000 * MIN;

    /// A stay heard at these seconds, listening all along.
    fn stay(at: impl IntoIterator<Item = u64>) -> Stay {
        let mut s = Stay::default();
        for t in at {
            s.hear(t * SEC, T0 + t * SEC);
        }
        s
    }

    #[test]
    fn two_sightings_far_apart_are_not_a_stay() {
        assert!(!stay([0, 15 * 60]).stayed());
        assert!(!stay([0, 20 * 60]).stayed());
        // Even within the gap that counts as leaving: a few passes aren't enough.
        assert!(!stay([0, 240, 480, 720, 960]).stayed());
        // Two visits of four minutes each, ten minutes apart.
        assert!(!stay((0..240).step_by(5).chain((840..1080).step_by(5))).stayed());
        // Every third minute: at the very edge of range, not on you.
        assert!(!stay((0..3600).step_by(180)).stayed());
    }

    #[test]
    fn a_tag_that_stays_is_noticed_at_fifteen_minutes() {
        assert!(!stay((0..15 * 60).step_by(2)).stayed());
        assert!(stay((0..=15 * 60).step_by(2)).stayed());
    }

    #[test]
    fn a_muffled_tag_heard_now_and_then_still_counts() {
        // One advertisement every other minute.
        assert!(stay((0..=16 * 60).step_by(120)).stayed());
        // Uneven, with silences of up to four minutes.
        assert!(stay([0, 1, 2, 3, 7, 8, 9, 10, 11, 15].map(|m| m * 60)).stayed());
        // Near the edge for an hour, then close for a quarter: the hour doesn't dilute it.
        assert!(stay((0..3600).step_by(240).chain((3600..=4500).step_by(20))).stayed());
    }

    #[test]
    fn leaving_starts_the_count_again() {
        let s = stay((0..=600).step_by(10).chain((600 + 301..1400).step_by(10)));
        assert!(!s.stayed());
        assert!(s.length_ms() < 9 * MIN);
        // Four and a half minutes of silence isn't leaving.
        assert!(stay((0..=600).step_by(10).chain((870..=1200).step_by(10))).stayed());
    }

    #[test]
    fn time_not_listening_counts_neither_way() {
        let mut s = Stay::default();
        for t in 0..10 * 60 {
            s.hear(t * SEC, T0 + t * SEC);
        }
        // Asleep for 20 minutes: the listening clock stood still.
        let before = s.clone();
        s.hear(600 * SEC, T0 + 30 * MIN);
        assert_eq!(s.start, before.start);
        assert!(!s.stayed(), "the sleep itself isn't time together");
        for t in 600..=900 {
            s.hear(t * SEC, T0 + 20 * MIN + t * SEC);
        }
        assert!(s.stayed());
        // A long sleep starts over.
        s.hear(901 * SEC, T0 + 5 * 60 * MIN);
        assert_eq!(s.length_ms(), 0);
    }

    fn tag(id: &str, make: &str, at: std::ops::Range<u64>, settled: bool) -> Tag {
        Tag { id: id.into(), make: make.into(), stay: stay(at.step_by(2)), settled }
    }

    #[test]
    fn a_tag_that_changes_identifier_keeps_its_time() {
        // Changes every 15 minutes, so neither identifier is around long enough.
        let old = tag("a", "Samsung SmartTag", 0..800, true);
        let mut new = tag("b", "Samsung SmartTag", 802..902, false);
        assert!(!old.stay.stayed() && !new.stay.stayed());
        assert_eq!(settle(&[old.clone(), new.clone()], 850 * SEC), []);
        assert_eq!(settle(&[old.clone(), new.clone()], 900 * SEC), [("b".to_string(), Some("a".to_string()))]);
        join(&mut new.stay, &old.stay);
        assert!(new.stay.stayed());
        // Judged once only.
        new.settled = true;
        assert_eq!(settle(&[old, new], 910 * SEC), []);
    }

    #[test]
    fn different_tags_are_not_joined() {
        let alone = |tags: &[Tag]| settle(tags, 1000 * SEC).iter().all(|(_, old)| old.is_none());
        let new = || tag("b", "Tile", 802..902, false);
        // Another make; one that is still there; one long gone; one only passing by.
        assert!(alone(&[tag("a", "Apple Find My", 0..800, true), new()]));
        assert!(alone(&[tag("a", "Tile", 0..900, true), new()]));
        assert!(alone(&[tag("a", "Tile", 0..700, true), new()]));
        assert!(alone(&[tag("a", "Tile", 600..800, true), new()]));
        // Two that could have been it, or two that could be it now.
        assert!(alone(&[tag("a", "Tile", 0..800, true), tag("c", "Tile", 0..790, true), new()]));
        assert!(alone(&[tag("a", "Tile", 0..800, true), new(), tag("c", "Tile", 810..900, false)]));
    }

    const HOME: &str = "00:00:00:aa:00:01";
    const HOME_GUEST: &str = "06:00:00:aa:00:02";
    const HOME_CABLE: &str = "00:00:00:cc:00:01";
    const WORK: &str = "00:00:00:bb:00:01";

    /// Reads the router every 10 seconds over these minutes.
    fn at(p: &mut PlaceWatch, router: &str, from: u64, to: u64) {
        for t in (from * MIN..to * MIN).step_by(10_000) {
            p.read(Some(router), T0 + t);
        }
    }

    #[test]
    fn a_tag_heard_at_home_and_at_work_is_travelling() {
        let (mut p, mut w) = (PlaceWatch::default(), TravelWatch::default());
        at(&mut p, HOME, 0, 5);
        assert_eq!(w.hear("tag", T0 + 4 * MIN, &p, T0 + 5 * MIN - SEC), None);
        // Lid closed for 40 minutes, then opened at work.
        at(&mut p, WORK, 45, 47);
        assert_eq!(w.hear("tag", T0 + 47 * MIN - SEC, &p, T0 + 47 * MIN - SEC), Some(42));
        // A tag that is only at work isn't.
        assert_eq!(w.hear("other", T0 + 47 * MIN - SEC, &p, T0 + 47 * MIN - SEC), None);
        // Back home with a tag that stays at home: nothing to say about that one.
        let (mut p, mut w) = (PlaceWatch::default(), TravelWatch::default());
        at(&mut p, HOME, 0, 5);
        w.hear("neighbour", T0 + 4 * MIN, &p, T0 + 5 * MIN - SEC);
        at(&mut p, WORK, 45, 60);
        at(&mut p, HOME, 90, 95);
        assert_eq!(w.hear("neighbour", T0 + 94 * MIN, &p, T0 + 95 * MIN - SEC), None);
    }

    #[test]
    fn travel_needs_time_and_a_sighting_at_each_place() {
        let (mut p, mut w) = (PlaceWatch::default(), TravelWatch::default());
        at(&mut p, HOME, 0, 5);
        w.hear("tag", T0 + 4 * MIN, &p, T0 + 5 * MIN - SEC);
        at(&mut p, WORK, 10, 20);
        // Six minutes apart: too soon. Sixteen: yes.
        assert_eq!(w.hear("tag", T0 + 12 * MIN, &p, T0 + 12 * MIN), None);
        assert_eq!(w.hear("tag", T0 + 20 * MIN, &p, T0 + 20 * MIN), Some(16));
        // Last heard before getting here, or minutes ago: not heard here.
        assert_eq!(w.hear("tag", T0 + 9 * MIN, &p, T0 + 20 * MIN), None);
        // On no network at all there's no place, so nothing is noted.
        assert_eq!(w.hear("train", T0 + 40 * MIN, &p, T0 + 40 * MIN), None);
        assert!(!w.first.contains_key("train"));
    }

    #[test]
    fn hopping_between_networks_at_home_is_not_travel() {
        let (mut p, mut w) = (PlaceWatch::default(), TravelWatch::default());
        at(&mut p, HOME, 0, 5);
        w.hear("neighbour", T0 + 4 * MIN, &p, T0 + 5 * MIN - SEC);
        // From Wi-Fi to a cable on another router within seconds: same place…
        at(&mut p, HOME_CABLE, 5, 30);
        assert_eq!(p.same.len(), 1);
        assert_eq!(w.hear("neighbour", T0 + 29 * MIN, &p, T0 + 30 * MIN - SEC), None);
        // …and it stays so after a night's sleep.
        at(&mut p, HOME, 600, 605);
        assert_eq!(w.hear("neighbour", T0 + 604 * MIN, &p, T0 + 605 * MIN - SEC), None);
        // The guest network of the same router never needs learning.
        at(&mut p, HOME_GUEST, 700, 705);
        assert_eq!(w.hear("neighbour", T0 + 704 * MIN, &p, T0 + 705 * MIN - SEC), None);
        assert_eq!(p.same.len(), 1);
    }

    #[test]
    fn the_old_network_reported_just_after_waking_teaches_nothing() {
        let mut p = PlaceWatch::default();
        at(&mut p, HOME, 0, 5);
        // Awake at work; the system still says home for a few readings.
        for s in [0, 10, 20] {
            p.read(Some(HOME), T0 + 45 * MIN + s * SEC);
        }
        at(&mut p, WORK, 46, 48);
        assert!(p.same.is_empty() && !p.same_place(HOME, WORK));
        assert_eq!(p.current(T0 + 48 * MIN).unwrap().0, WORK);
        // Nor does a colleague's tag heard in those seconds count as heard at home.
        let (mut q, mut w) = (PlaceWatch::default(), TravelWatch::default());
        for s in (0..40).step_by(10) {
            q.read(Some(HOME), T0 + s * SEC);
            assert_eq!(w.hear("colleague", T0 + s * SEC, &q, T0 + s * SEC), None);
        }
        at(&mut q, WORK, 1, 30);
        assert_eq!(w.hear("colleague", T0 + 30 * MIN - SEC, &q, T0 + 30 * MIN - SEC), None);
        // A single odd reading doesn't move this computer.
        p.read(Some(HOME), T0 + 48 * MIN);
        assert_eq!(p.current(T0 + 48 * MIN), None);
        p.read(Some(WORK), T0 + 48 * MIN + 10 * SEC);
        assert_eq!(p.current(T0 + 48 * MIN + 10 * SEC).unwrap().0, WORK);
    }

    #[test]
    fn only_routers_that_stay_put_are_places() {
        let ip = |s: &str| Some(s.parse().unwrap());
        assert_eq!(place_id(HOME, ip("192.168.0.1"), false), Some(HOME));
        assert_eq!(place_id(HOME, ip("172.20.10.1"), true), None);
        assert_eq!(place_id("02:00:00:00:00:01", ip("192.168.43.1"), false), None);
        assert_eq!(place_id("02:00:00:00:00:01", ip("192.168.0.1"), true), Some("02:00:00:00:00:01"));
        assert_eq!(place_id("00:ff:00:00:00:01", ip("10.8.0.1"), false), None);
    }

    #[test]
    fn a_new_identifier_keeps_where_the_tag_was_first_heard() {
        let (mut p, mut w) = (PlaceWatch::default(), TravelWatch::default());
        at(&mut p, HOME, 0, 5);
        w.hear("a", T0 + 4 * MIN, &p, T0 + 5 * MIN - SEC);
        w.renamed("a", "b");
        at(&mut p, WORK, 30, 32);
        assert!(w.hear("b", T0 + 32 * MIN - SEC, &p, T0 + 32 * MIN - SEC).is_some());
        // Forgotten after a day, or when marked as the user's own.
        w.forget("b");
        w.prune(T0 + 23 * 60 * MIN);
        assert_eq!(w.first.len(), 1);
        w.prune(T0 + 25 * 60 * MIN);
        assert!(w.first.is_empty());
    }
}
