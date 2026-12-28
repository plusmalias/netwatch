//! Threat-intel lists: malware domains (URLhaus, via malware-filter), botnet and
//! C2 IPs (C2IntelFeeds, Feodo Tracker), both from ThreatFox when the user adds
//! their abuse.ch key, and the user's own entries.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq)]
enum Format {
    /// Hosts-file lines, bare domains or bare IPs.
    Hosts,
    /// CSV rows whose first column is an IP address (C2IntelFeeds).
    IpCsv,
    /// The ThreatFox API: fetched with the user's Auth-Key and kept as our own
    /// `indicator # first-fetched-ms` lines, because the API only looks back 7 days.
    ThreatFoxApi,
}

struct Feed {
    /// Stable id for the UI and for matching errors to feeds.
    id: &'static str,
    name: &'static str,
    file: &'static str,
    url: &'static str,
    /// How alerts name the list ("… is on {source}").
    source: &'static str,
    format: Format,
    /// Don't download again before the saved copy is this old, to spare
    /// metered connections.
    max_age_hours: u64,
}

// abuse.ch closed its keyless file exports on 21 October 2026 (HTTP 410).
// URLhaus comes from the malware-filter project, which republishes it without
// the popular sites (GitHub, Google Drive…) that the raw list contains.
const FEEDS: &[Feed] = &[
    Feed {
        id: "urlhaus",
        name: "URLhaus malware sites",
        file: "urlhaus.txt",
        url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt",
        source: "the URLhaus malware list",
        format: Format::Hosts,
        max_age_hours: 24,
    },
    Feed {
        id: "c2intel",
        name: "C2IntelFeeds command-and-control servers",
        file: "c2intel.csv",
        url: "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv",
        source: "the C2IntelFeeds command-and-control list",
        format: Format::IpCsv,
        max_age_hours: 24,
    },
    Feed {
        id: "feodo",
        name: "Feodo Tracker botnet servers",
        file: "feodo.txt",
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        source: "the abuse.ch Feodo Tracker botnet list",
        format: Format::Hosts,
        max_age_hours: 24,
    },
    Feed {
        id: "threatfox",
        name: "ThreatFox malware and botnet servers",
        file: "threatfox.txt",
        url: "https://threatfox-api.abuse.ch/api/v1/",
        source: "the abuse.ch ThreatFox malware list",
        format: Format::ThreatFoxApi,
        max_age_hours: 24,
    },
];
/// The last ThreatFox exports from before abuse.ch asked for a key. Still worth
/// matching, until ThreatFox's own six-month expiry.
const LEGACY_THREATFOX: [&str; 2] = ["threatfox-domains.txt", "threatfox-ips.csv"];
/// ThreatFox expires indicators after six months; so do we.
const THREATFOX_KEEP_MS: u64 = 180 * 24 * 3_600_000;
/// ThreatFox's own 0–100 rating; below this is guesswork.
const THREATFOX_MIN_CONFIDENCE: u64 = 50;
/// A list this many times older than its refresh interval is out of date.
const STALE_AFTER_INTERVALS: u64 = 3;
const KEY_FILE: &str = "abusech-key.txt";
/// Larger than any of these lists gets; stops a broken server filling the disk.
const MAX_FEED_BYTES: u64 = 40 * 1024 * 1024;
pub const CUSTOM_SOURCE: &str = "your alert list";
pub const CUSTOM_FILE: &str = "custom.txt";

#[derive(Default)]
pub struct Blocklist {
    /// Entry → which list it came from, for alert text.
    domains: HashMap<String, &'static str>,
    ips: HashMap<IpAddr, &'static str>,
}

#[derive(Serialize, Clone)]
pub struct BlocklistInfo {
    pub domains: usize,
    pub ips: usize,
}

/// How one threat list is doing, for Settings and the security checkup.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct FeedStatus {
    pub id: &'static str,
    pub name: &'static str,
    /// "ok", "stale" (too old to rely on), "missing" (never downloaded) or
    /// "needs_key" (works only with the user's free abuse.ch key).
    pub state: &'static str,
    pub entries: usize,
    pub updated: Option<u64>,
    /// Why the last download failed, if it did.
    pub error: Option<String>,
}

impl Blocklist {
    pub fn load(dir: &Path) -> Self {
        let mut bl = Blocklist::default();
        let threatfox = FEEDS.iter().find(|f| f.id == "threatfox").map_or("", |f| f.source);
        for file in LEGACY_THREATFOX {
            let path = dir.join(file);
            if file_age_secs(&path).is_some_and(|a| a * 1000 < THREATFOX_KEEP_MS) {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                if file.ends_with(".csv") {
                    bl.add_threatfox_csv(&text, threatfox);
                } else {
                    bl.add_list(&text, threatfox);
                }
            }
        }
        for feed in FEEDS {
            if let Ok(text) = std::fs::read_to_string(dir.join(feed.file)) {
                bl.add_feed(&text, feed);
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join(CUSTOM_FILE)) {
            bl.add_list(&text, CUSTOM_SOURCE);
        }
        bl
    }

    fn add_feed(&mut self, text: &str, feed: &Feed) {
        match feed.format {
            Format::Hosts | Format::ThreatFoxApi => self.add_list(text, feed.source),
            Format::IpCsv => {
                for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
                    if let Some(ip) = csv_fields(line).first().and_then(|f| f.parse().ok()) {
                        self.ips.insert(ip, feed.source);
                    }
                }
            }
        }
    }

    fn len(&self) -> usize {
        self.domains.len() + self.ips.len()
    }

    /// Accepts hosts-file lines (`127.0.0.1 evil.com`), bare domains and bare IPs.
    pub fn add_list(&mut self, text: &str, source: &'static str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut tokens = line.split_whitespace();
            let (Some(first), second) = (tokens.next(), tokens.next()) else {
                continue;
            };
            let entry = match second {
                Some(domain) if first.parse::<IpAddr>().is_ok() => domain,
                _ => first,
            };
            match entry.parse::<IpAddr>() {
                Ok(ip) => {
                    self.ips.insert(ip, source);
                }
                Err(_) => {
                    let d = entry.trim_end_matches('.').to_ascii_lowercase();
                    if d.contains('.') && d != "localhost" {
                        self.domains.insert(d, source);
                    }
                }
            }
        }
    }

    /// Reads the ThreatFox `ip:port` CSV export: comment lines start with `#`,
    /// and each row has the indicator as `ip:port` in the `ioc_value` column.
    /// The port is dropped (lists match addresses). Rather than trusting a
    /// column number, this takes the first field of a row that is an
    /// `ip:port`, so a reordered export still parses.
    pub fn add_threatfox_csv(&mut self, text: &str, source: &'static str) {
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            if let Some(ip) = csv_fields(line).iter().find_map(|f| ip_from_ip_port(f)) {
                self.ips.insert(ip, source);
            }
        }
    }

    /// The listed entry matching `name` or one of its parent domains, and its list.
    pub fn match_domain(&self, name: &str) -> Option<(String, &'static str)> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut candidate = name.as_str();
        loop {
            if let Some(source) = self.domains.get(candidate) {
                return Some((candidate.to_string(), source));
            }
            match candidate.split_once('.') {
                Some((_, rest)) if rest.contains('.') => candidate = rest,
                _ => return None,
            }
        }
    }

    /// Which list `ip` is on, if any.
    pub fn match_ip(&self, ip: &IpAddr) -> Option<&'static str> {
        self.ips.get(ip).copied()
    }

    /// The user's own entries, sorted.
    pub fn custom_entries(&self) -> Vec<String> {
        let domains = self.domains.iter().filter(|(_, s)| **s == CUSTOM_SOURCE).map(|(d, _)| d.clone());
        let ips = self.ips.iter().filter(|(_, s)| **s == CUSTOM_SOURCE).map(|(ip, _)| ip.to_string());
        let mut out: Vec<String> = domains.chain(ips).collect();
        out.sort();
        out
    }

    pub fn info(&self) -> BlocklistInfo {
        BlocklistInfo {
            domains: self.domains.len(),
            ips: self.ips.len(),
        }
    }
}

/// "blocklisted domain", or for the user's own entries "domain on your alert list".
pub fn listed_as(thing: &str, source: &str) -> String {
    if source == CUSTOM_SOURCE { format!("{thing} on your alert list:") } else { format!("blocklisted {thing}") }
}

/// Validates and appends a single domain or IP to `custom.txt` unless it is
/// already listed. Returns `Ok(true)` if newly added, `Ok(false)` if already present.
pub fn append_custom_entry(path: &Path, entry: &str) -> Result<bool, String> {
    let clean = entry.trim().trim_end_matches('.').to_ascii_lowercase();
    let is_ip = clean.parse::<IpAddr>().is_ok();
    let is_domain = !is_ip
        && !clean.is_empty()
        && clean.len() <= 253
        && clean.contains('.')
        && clean != "localhost"
        && !clean.starts_with(['-', '.'])
        && clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if !is_ip && !is_domain {
        return Err("Enter a valid domain name or IP address.".into());
    }
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut bl = Blocklist::default();
    bl.add_list(&existing, CUSTOM_SOURCE);
    let present = if is_ip {
        clean.parse::<IpAddr>().ok().is_some_and(|ip| bl.ips.contains_key(&ip))
    } else {
        bl.domains.contains_key(&clean)
    };
    if present {
        return Ok(false);
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&clean);
    updated.push('\n');
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, updated).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Whether a feed saved `age_secs` ago (`None` if never) is due again.
fn feed_due(age_secs: Option<u64>, max_age_hours: u64) -> bool {
    age_secs.is_none_or(|a| a >= max_age_hours * 3600)
}

/// Splits a CSV line into fields. Handles quotes, commas inside quotes, and
/// ThreatFox's `", "` separators.
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

/// `1.2.3.4:443` or `[2001:db8::1]:443` → the address.
fn ip_from_ip_port(field: &str) -> Option<IpAddr> {
    let (host, port) = field.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    host.trim_start_matches('[').trim_end_matches(']').parse().ok()
}

fn file_age_secs(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs())
}

fn file_mtime_ms(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

/// The user's abuse.ch Auth-Key, if they saved one.
pub fn auth_key(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join(KEY_FILE))
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
}

/// Saves the Auth-Key readable only by this user, or removes it when empty.
/// It is never put in the settings, which the window and exports can see.
pub fn set_auth_key(dir: &Path, key: &str) -> Result<(), String> {
    let path = dir.join(KEY_FILE);
    let key = key.trim();
    if key.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        };
    }
    if !(16..=128).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) {
        return Err("That doesn't look like an abuse.ch Auth-Key. Copy the whole key from auth.abuse.ch.".into());
    }
    let _ = std::fs::remove_file(&path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&path).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut f, key.as_bytes()).map_err(|e| e.to_string())
}

fn needs_key(feed: &Feed, has_key: bool) -> bool {
    feed.format == Format::ThreatFoxApi && !has_key
}

/// Whether any feed we can fetch is missing or older than its refresh interval.
pub fn any_due(dir: &Path) -> bool {
    let has_key = auth_key(dir).is_some();
    FEEDS
        .iter()
        .any(|f| !needs_key(f, has_key) && feed_due(file_age_secs(&dir.join(f.file)), f.max_age_hours))
}

fn feed_state(needs_key: bool, age_secs: Option<u64>, max_age_hours: u64) -> &'static str {
    match age_secs {
        _ if needs_key => "needs_key",
        None => "missing",
        Some(a) if a > max_age_hours * 3600 * STALE_AFTER_INTERVALS => "stale",
        Some(_) => "ok",
    }
}

/// Each list's own age and health. `errors` holds the last failure per feed id.
pub fn status(dir: &Path, errors: &HashMap<&'static str, String>) -> Vec<FeedStatus> {
    let has_key = auth_key(dir).is_some();
    FEEDS
        .iter()
        .map(|f| {
            let path = dir.join(f.file);
            let mut bl = Blocklist::default();
            bl.add_feed(&std::fs::read_to_string(&path).unwrap_or_default(), f);
            FeedStatus {
                id: f.id,
                name: f.name,
                state: feed_state(needs_key(f, has_key), file_age_secs(&path), f.max_age_hours),
                entries: bl.len(),
                updated: file_mtime_ms(&path),
                error: errors.get(f.id).cloned(),
            }
        })
        .collect()
}

/// A download must hold entries, or at least look like an (empty) list: an
/// error page must never replace a good copy.
fn check_body(feed: &Feed, body: &str) -> Result<(), String> {
    let mut bl = Blocklist::default();
    let markup = body.trim_start().starts_with('<');
    if !markup {
        bl.add_feed(body, feed);
    }
    if bl.len() > 0 || (!markup && body.trim_start().starts_with('#')) {
        Ok(())
    } else {
        Err("the server didn't send a list".into())
    }
}

/// Domains and C2 addresses from a ThreatFox `get_iocs` reply. URLs are left
/// out: they are often on shared hosts, where the whole site isn't malicious.
fn parse_threatfox(json: &str) -> Result<Vec<String>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "ThreatFox sent something unexpected")?;
    match v["query_status"].as_str() {
        Some("ok") => {}
        Some("no_result") => return Ok(Vec::new()),
        Some(s) => return Err(format!("ThreatFox said: {}", s.chars().take(80).collect::<String>())),
        None => return Err("ThreatFox sent something unexpected".into()),
    }
    let rows = v["data"].as_array().ok_or("ThreatFox sent something unexpected")?;
    Ok(rows
        .iter()
        .filter(|r| r["confidence_level"].as_u64().is_none_or(|c| c >= THREATFOX_MIN_CONFIDENCE))
        .filter_map(|r| {
            let ioc = r["ioc"].as_str()?.trim();
            match r["ioc_type"].as_str()? {
                "domain" if ioc.contains('.') && !ioc.contains(char::is_whitespace) => Some(ioc.to_ascii_lowercase()),
                "ip:port" => ip_from_ip_port(ioc).map(|ip| ip.to_string()),
                _ => None,
            }
        })
        .collect())
}

/// Adds new indicators to the saved ones and drops those past ThreatFox's expiry.
fn merge_threatfox(saved: &str, fresh: &[String], now: u64) -> String {
    let mut all: BTreeMap<String, u64> = saved
        .lines()
        .filter_map(|l| {
            let (ioc, ts) = l.split_once(" # ")?;
            Some((ioc.to_string(), ts.trim().parse().ok()?))
        })
        .filter(|(_, ts): &(String, u64)| now.saturating_sub(*ts) < THREATFOX_KEEP_MS)
        .collect();
    all.extend(fresh.iter().map(|i| (i.clone(), now)));
    let mut out = String::from("# ThreatFox indicators, with when NetWatch last fetched each\n");
    for (ioc, ts) in all {
        out += &format!("{ioc} # {ts}\n");
    }
    out
}

fn read_body(r: ureq::Response) -> Result<String, String> {
    use std::io::Read;
    let mut body = String::new();
    r.into_reader()
        .take(MAX_FEED_BYTES)
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    Ok(body)
}

fn describe_error(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(401 | 403, _) => "the server refused the request (check the Auth-Key)".into(),
        ureq::Error::Status(410, _) => "this list has been discontinued at its address".into(),
        ureq::Error::Status(code, _) => format!("the server answered with error {code}"),
        ureq::Error::Transport(t) => format!("couldn't connect ({})", t.kind()),
    }
}

fn fetch(feed: &Feed, path: &Path, key: Option<&str>) -> Result<String, String> {
    let timeout = Duration::from_secs(60);
    if feed.format != Format::ThreatFoxApi {
        return read_body(ureq::get(feed.url).timeout(timeout).call().map_err(describe_error)?);
    }
    let key = key.ok_or("needs an abuse.ch Auth-Key")?;
    // Catch up on the days missed, up to the API's limit of 7.
    let days = file_age_secs(path).map_or(7, |a| (a / 86_400 + 1).min(7));
    let reply = ureq::post(feed.url)
        .timeout(timeout)
        .set("Auth-Key", key)
        .set("Content-Type", "application/json")
        .send_string(&format!(r#"{{"query":"get_iocs","days":{days}}}"#))
        .map_err(describe_error)?;
    let fresh = parse_threatfox(&read_body(reply)?)?;
    Ok(merge_threatfox(&std::fs::read_to_string(path).unwrap_or_default(), &fresh, crate::util::now_ms()))
}

/// Downloads the feeds that are due (all of them with `force`, when the user
/// pressed "Update now") and returns how each one tried went. A feed that
/// fails keeps its previous copy.
pub fn download(dir: &Path, force: bool) -> Vec<(&'static str, Result<(), String>)> {
    let key = auth_key(dir);
    let mut results = Vec::new();
    for feed in FEEDS {
        let path = dir.join(feed.file);
        if needs_key(feed, key.is_some()) || !(force || feed_due(file_age_secs(&path), feed.max_age_hours)) {
            continue;
        }
        let result = fetch(feed, &path, key.as_deref()).and_then(|body| {
            check_body(feed, &body)?;
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
        });
        results.push((feed.id, result));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mixed_lists_and_matches_parents() {
        let mut bl = Blocklist::default();
        bl.add_list("# hosts\n127.0.0.1\tbad.example.com\n0.0.0.0 evil.test # trailing\n", "feed");
        bl.add_list("50.16.16.211\n\nmalware.org.\nlocalhost\n", CUSTOM_SOURCE);
        assert_eq!(bl.info().domains, 3);
        assert_eq!(bl.info().ips, 1);
        assert_eq!(bl.match_domain("cdn.bad.example.com"), Some(("bad.example.com".into(), "feed")));
        assert_eq!(bl.match_domain("EVIL.test."), Some(("evil.test".into(), "feed")));
        assert_eq!(bl.match_domain("x.malware.org"), Some(("malware.org".into(), CUSTOM_SOURCE)));
        assert_eq!(bl.match_domain("example.com"), None);
        assert_eq!(bl.match_domain("com"), None);
        assert_eq!(bl.match_ip(&"50.16.16.211".parse().unwrap()), Some(CUSTOM_SOURCE));
        // Only the user's own entries, not a feed's.
        bl.add_list("feed.example\n", "a feed");
        assert_eq!(bl.custom_entries(), ["50.16.16.211", "malware.org"]);
        assert_eq!(bl.match_ip(&"127.0.0.1".parse().unwrap()), None);
    }

    // Real rows from https://threatfox.abuse.ch/export/csv/ip-port/recent/
    const THREATFOX_CSV: &str = r#"################################################################
# ThreatFox IOCs: recent ip-port - CSV format                  #
# Last updated: 2026-10-03 12:05:06 UTC                        #
################################################################
#
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"
"2026-10-03 12:05:06", "1948616", "156.254.20.47:5998", "ip:port", "botnet_cc", "win.cobalt_strike", "Agentemis,BEACON,CobaltStrike,cobeacon", "Cobalt Strike", "", "100", "True", "None", "cobaltstrike", "1", "anonymous"
"2026-10-03 10:13:38", "1948398", "94.154.43.138:48101", "ip:port", "botnet_cc", "elf.mirai", "Katana", "Mirai", "", "100", "False", "", "mirai", "0", "redrabytes"

"2026-10-03 09:00:00", "1948000", "[2001:db8::1]:443", "ip:port", "botnet_cc", "win.x", "None", "X", "", "75", "False", "http://203.0.113.9:8080/x", "", "0", "someone"
"2026-10-03 08:00:00", "1947000", "evil.example.com:443", "domain", "botnet_cc", "win.y", "None", "Y", "", "75", "False", "", "", "0", "someone"
"bad line without an address"
"#;

    #[test]
    fn parses_threatfox_ip_port_csv() {
        let mut bl = Blocklist::default();
        bl.add_threatfox_csv(THREATFOX_CSV, "tf");
        assert_eq!(bl.info().ips, 3);
        assert_eq!(bl.info().domains, 0);
        assert_eq!(bl.match_ip(&"156.254.20.47".parse().unwrap()), Some("tf"));
        assert_eq!(bl.match_ip(&"94.154.43.138".parse().unwrap()), Some("tf"));
        assert_eq!(bl.match_ip(&"2001:db8::1".parse().unwrap()), Some("tf"));
        // Not an indicator: a URL in the reference column, a hostname, the timestamp.
        assert_eq!(bl.match_ip(&"203.0.113.9".parse().unwrap()), None);
        // A feed the user's own list overlaps with keeps working side by side.
        bl.add_list("156.254.20.47\n", CUSTOM_SOURCE);
        assert_eq!(bl.match_ip(&"156.254.20.47".parse().unwrap()), Some(CUSTOM_SOURCE));
    }

    #[test]
    fn csv_fields_handle_quotes_and_commas() {
        assert_eq!(csv_fields(r#""a", "b,c", "d ""q"" e", f"#), vec!["a", "b,c", "d \"q\" e", "f"]);
        assert_eq!(csv_fields("x,,y"), vec!["x", "", "y"]);
        assert_eq!(ip_from_ip_port("1.2.3.4:80"), Some("1.2.3.4".parse().unwrap()));
        assert_eq!(ip_from_ip_port("1.2.3.4"), None);
        assert_eq!(ip_from_ip_port("1.2.3.4:http"), None);
        assert_eq!(ip_from_ip_port("2026-10-03 12:05:06"), None);
    }

    #[test]
    fn parses_the_threatfox_host_file() {
        let mut bl = Blocklist::default();
        bl.add_list("# ThreatFox IOCs: host file\n#\n127.0.0.1\tj6vfh2b2.thelogicofmoney.com\n127.0.0.1\tgrillrecipespro.com\n", "tf");
        assert_eq!(bl.info().domains, 2);
        assert_eq!(bl.match_domain("cdn.grillrecipespro.com"), Some(("grillrecipespro.com".into(), "tf")));
    }

    #[test]
    fn feeds_refresh_on_their_own_schedule() {
        let hours = |h: u64| Some(h * 3600);
        assert!(feed_due(None, 72));
        assert!(!feed_due(hours(71), 72));
        assert!(feed_due(hours(72), 72));
        assert!(!feed_due(hours(23), 24));
        assert!(feed_due(hours(25), 24));
        assert!(FEEDS.iter().all(|f| f.url.starts_with("https://")));
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("netwatch-feeds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn age(dir: &Path, file: &str, hours: u64) {
        let p = dir.join(file);
        if !p.exists() {
            std::fs::write(&p, "bad.example.com\n").unwrap();
        }
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(hours * 3600)).unwrap();
    }

    #[test]
    fn one_fresh_list_does_not_hide_a_stale_one() {
        let dir = temp_dir("status");
        age(&dir, "feodo.txt", 1);
        age(&dir, "urlhaus.txt", 59 * 24);
        let errors = HashMap::from([("urlhaus", "gone".to_string())]);
        let st = status(&dir, &errors);
        let get = |id: &str| st.iter().find(|f| f.id == id).unwrap();
        assert_eq!((get("feodo").state, get("feodo").entries), ("ok", 1));
        assert_eq!((get("urlhaus").state, get("urlhaus").error.as_deref()), ("stale", Some("gone")));
        assert_eq!(get("c2intel").state, "missing");
        assert_eq!(get("threatfox").state, "needs_key");
        set_auth_key(&dir, "0123456789abcdef0123").unwrap();
        assert_eq!(status(&dir, &errors).iter().find(|f| f.id == "threatfox").unwrap().state, "missing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_key_is_private_and_removable() {
        let dir = temp_dir("key");
        assert_eq!(auth_key(&dir), None);
        assert!(set_auth_key(&dir, "short").is_err());
        assert!(set_auth_key(&dir, "0123456789abcdef\r\nX-Evil: 1").is_err());
        set_auth_key(&dir, "  0123456789abcdef0123 \n").unwrap();
        assert_eq!(auth_key(&dir).as_deref(), Some("0123456789abcdef0123"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(KEY_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        set_auth_key(&dir, "").unwrap();
        set_auth_key(&dir, "").unwrap();
        assert_eq!(auth_key(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn error_pages_never_replace_a_list() {
        let feed = |id: &str| FEEDS.iter().find(|f| f.id == id).unwrap();
        assert!(check_body(feed("urlhaus"), "<!doctype html><p>sign.in here</p>").is_err());
        assert!(check_body(feed("urlhaus"), "").is_err());
        assert!(check_body(feed("urlhaus"), "0.0.0.0 bad.example.com\n").is_ok());
        assert!(check_body(feed("c2intel"), "#ip,ioc\n1.14.181.139,Possible Cobaltstrike C2 IP\n").is_ok());
        assert!(check_body(feed("c2intel"), "404: Not Found").is_err());
        // Feodo Tracker is sometimes legitimately empty.
        assert!(check_body(feed("feodo"), "# Feodo Tracker\n# END 0 entries\n").is_ok());
    }

    // The shape documented at https://threatfox.abuse.ch/api/
    #[test]
    fn reads_threatfox_api_replies() {
        let json = r#"{"query_status":"ok","data":[
            {"id":"41","ioc":"Gaga.com","ioc_type":"domain","confidence_level":100},
            {"id":"42","ioc":"139.180.203.104:443","ioc_type":"ip:port","confidence_level":75},
            {"id":"43","ioc":"weak.example","ioc_type":"domain","confidence_level":25},
            {"id":"44","ioc":"https://drive.google.com/x","ioc_type":"url","confidence_level":100}]}"#;
        assert_eq!(parse_threatfox(json).unwrap(), vec!["gaga.com", "139.180.203.104"]);
        assert_eq!(parse_threatfox(r#"{"query_status":"no_result"}"#).unwrap(), Vec::<String>::new());
        assert!(parse_threatfox(r#"{"query_status":"unknown_auth_key"}"#).unwrap_err().contains("unknown_auth_key"));
        assert!(parse_threatfox("<html>").is_err());
    }

    #[test]
    fn threatfox_indicators_accumulate_and_expire() {
        let day = 86_400_000;
        let now = 400 * day;
        let first = merge_threatfox("", &["old.example".into()], now - 181 * day);
        let second = merge_threatfox(&first, &["kept.example".into(), "1.2.3.4".into()], now - 10 * day);
        let third = merge_threatfox(&second, &["new.example".into()], now);
        let mut bl = Blocklist::default();
        bl.add_list(&third, "tf");
        assert_eq!((bl.domains.len(), bl.ips.len()), (2, 1));
        assert!(bl.match_domain("old.example").is_none() && bl.match_domain("kept.example").is_some());
    }

    #[test]
    fn any_due_ignores_the_list_we_have_no_key_for() {
        let dir = temp_dir("due");
        assert!(any_due(&dir), "missing files are due");
        for f in FEEDS.iter().filter(|f| f.id != "threatfox") {
            age(&dir, f.file, 1);
        }
        assert!(!any_due(&dir));
        age(&dir, "c2intel.csv", 25);
        assert!(any_due(&dir));
        age(&dir, "c2intel.csv", 1);
        set_auth_key(&dir, "0123456789abcdef0123").unwrap();
        assert!(any_due(&dir), "with a key, ThreatFox is due");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "uses the network"]
    fn live_keyless_feeds_download() {
        let dir = temp_dir("live");
        let results = download(&dir, true);
        assert_eq!(results.len(), 3);
        for (id, r) in &results {
            assert!(r.is_ok(), "{id}: {r:?}");
        }
        for f in status(&dir, &HashMap::new()) {
            println!("{}: {} ({} entries)", f.id, f.state, f.entries);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
