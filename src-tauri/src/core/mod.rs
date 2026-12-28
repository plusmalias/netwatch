//! Shared app state and the background workers: periodic scans, the mDNS
//! listener, packet capture, the connection watcher and feed updates.

mod audit;
mod block;
mod bluetooth;
mod location;
mod mini;
mod monitor;
mod presence;

pub use audit::AuditSnapshot;
pub use bluetooth::BtSnapshot;
pub use location::LocationInfo;
pub use mini::MiniSummary;
pub use monitor::MonitorSnapshot;

use crate::alerts::{self, Alert, AlertDraft, AlertLog, Mute, Severity};
use crate::apps::AppTracker;
use crate::settings::Settings;
use crate::usage::UsageLog;
use monitor::MonitorState;
use crate::blocklist::{self, Blocklist, BlocklistInfo, FeedStatus};
use crate::capture::{self, CaptureStatus};
use crate::conns::{self, Conn};
use crate::detect::{self, Analyzer, DnsEntry, Event, TrafficSnapshot};
use crate::export::{self, ExportConfig, Exporter};
use crate::discovery::{self, MdnsInfo, SsdpInfo};
use crate::net::{self, NetInfo};
use crate::oui::{self, Oui};
use crate::ping;
use crate::store::{Device, DeviceStore, HOLDER_FRESH_MS};
use crate::util::{is_randomized_mac, now_ms};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};

const SCAN_INTERVAL: Duration = Duration::from_secs(5 * 60);
const CONN_WATCH_INTERVAL: Duration = Duration::from_secs(15);
/// How often to look for a network when NetWatch started without one.
const NET_POLL: Duration = Duration::from_secs(5);
/// How often to check that capture is alive and the network hasn't changed.
const SUPERVISE_INTERVAL: Duration = Duration::from_secs(10);
/// How long a DHCP answer from outside this network waits, to see whether
/// this computer is simply moving to another one.
const DHCP_SETTLE: Duration = Duration::from_secs(8);
const VENDOR_DB_MAX_AGE_MS: u64 = 30 * 24 * 3_600_000;
const DNS_LOG_LEN: usize = 500;
const DEVICE_SAVE_INTERVAL_MS: u64 = 30_000;
/// Open ports that usually shouldn't be reachable on a home device.
const RISKY_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (2323, "Telnet (alt)"),
    (3389, "Remote Desktop"),
    (5555, "Android ADB"),
    (5900, "VNC"),
];

pub struct Core {
    app: AppHandle,
    dir: PathBuf,
    net: RwLock<Option<NetInfo>>,
    store: Mutex<DeviceStore>,
    alerts: Mutex<AlertLog>,
    /// Writes new alerts to the log file and forwards them to a SIEM, off the alert path.
    export: Exporter,
    blocklist: Arc<RwLock<Blocklist>>,
    oui: RwLock<Oui>,
    dns_names: Arc<RwLock<HashMap<IpAddr, String>>>,
    dns_log: Mutex<VecDeque<DnsEntry>>,
    dns_pending: Mutex<Vec<DnsEntry>>,
    traffic: Mutex<TrafficSnapshot>,
    capture: Mutex<(CaptureStatus, Option<Arc<AtomicBool>>)>,
    pending_mdns: Mutex<PendingMdns>,
    mdns_sock: Mutex<Option<UdpSocket>>,
    mdns_generation: AtomicU64,
    sys: Mutex<sysinfo::System>,
    scanning: AtomicBool,
    feeds_updating: AtomicBool,
    /// The last failed download per threat list, and the vendor database's.
    feed_errors: Mutex<(HashMap<&'static str, String>, Option<String>)>,
    /// Alerts the user doesn't want to see again (`muted.json`).
    mutes: Mutex<Vec<Mute>>,
    /// Held while comparing and restarting on a network change.
    net_check: Mutex<()>,
    /// The networks this computer has been on, and which ones have a baseline
    /// that makes a newcomer worth an alert (`networks.json`).
    networks: Mutex<presence::NetworkBook>,
    /// Who was here at the last look, for join/leave alerts.
    presence: Mutex<presence::PresenceWatch>,
    devices_dirty: AtomicBool,
    arp_memory: Mutex<discovery::ArpMemory>,
    settings: RwLock<Settings>,
    mon: Mutex<MonitorState>,
    /// What the security audits remember (see `audit.rs`).
    audit: Mutex<crate::audit::AuditState>,
    usage: Mutex<UsageLog>,
    apps: Mutex<AppTracker>,
    bt: Mutex<bluetooth::BtState>,
    /// Location permission, and where this Mac was when each unknown tracker was first heard.
    loc: Mutex<location::LocationState>,
    history: Mutex<crate::history::History>,
    /// Ask the public-address monitor to look again (network changed).
    public_refresh: AtomicBool,
    /// Ask the Wi-Fi monitor to look again now (Location permission changed).
    wifi_refresh: AtomicBool,
    /// Set on a quiet login start: the first time capture turns out to need
    /// permission, a notification says so (once).
    quiet_start: AtomicBool,
}

#[derive(Serialize, Clone)]
pub struct FeedInfo {
    pub blocklist: BlocklistInfo,
    /// The user's own alert entries, so the tables can show which are on it.
    pub custom: Vec<String>,
    /// Each threat list's own age and health.
    pub lists: Vec<FeedStatus>,
    /// Whether an abuse.ch Auth-Key is saved (never the key itself).
    pub has_key: bool,
    pub vendors: usize,
    pub updating: bool,
    /// Why the vendor database couldn't be refreshed, if it couldn't.
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub net: Option<NetInfo>,
    pub devices: Vec<Device>,
    pub alerts: Vec<Alert>,
    pub mutes: Vec<Mute>,
    pub capture: CaptureStatus,
    pub feeds: FeedInfo,
    pub traffic: TrafficSnapshot,
    pub dns: Vec<DnsEntry>,
    pub scanning: bool,
    pub data_dir: String,
    pub settings: Settings,
    #[serde(flatten)]
    pub monitor: MonitorSnapshot,
    pub bt: BtSnapshot,
    pub audit: AuditSnapshot,
    pub location: LocationInfo,
    pub device_risks: std::collections::BTreeMap<String, crate::risk::DeviceRisk>,
}

#[derive(Serialize, Clone)]
struct AlertEvent {
    alert: Alert,
    is_new: bool,
}

#[derive(Serialize, Clone)]
struct ScanEvent {
    running: bool,
    phase: String,
}

impl Core {
    pub fn new(app: AppHandle, dir: PathBuf) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&dir);
        let mut store = DeviceStore::load(dir.join("devices.json"));
        let networks = presence::load_networks(&dir.join("networks.json"), &mut store, tidy_store);
        // Online flags on disk are from the last run; recompute them quietly.
        store.update_online(now_ms());
        let settings = Settings::load(&dir.join("settings.json"));
        let export = Exporter::start(dir.clone(), ExportConfig::from_settings(&settings));
        Arc::new(Core {
            app,
            net: RwLock::new(None),
            store: Mutex::new(store),
            alerts: Mutex::new(AlertLog::load(dir.join("alerts.json"))),
            export,
            blocklist: Arc::new(RwLock::new(Blocklist::load(&dir))),
            oui: RwLock::new(Oui::load(&dir.join("manuf.txt"))),
            dns_names: Arc::default(),
            dns_log: Mutex::new(VecDeque::new()),
            dns_pending: Mutex::new(Vec::new()),
            traffic: Mutex::new(TrafficSnapshot::default()),
            capture: Mutex::new((CaptureStatus::Stopped, None)),
            pending_mdns: Mutex::default(),
            mdns_sock: Mutex::new(None),
            mdns_generation: AtomicU64::new(0),
            sys: Mutex::new(sysinfo::System::new()),
            scanning: AtomicBool::new(false),
            feeds_updating: AtomicBool::new(false),
            feed_errors: Mutex::default(),
            mutes: Mutex::new(monitor::load_json(&dir.join("muted.json"))),
            net_check: Mutex::new(()),
            networks: Mutex::new(networks),
            presence: Mutex::default(),
            devices_dirty: AtomicBool::new(false),
            arp_memory: Mutex::default(),
            settings: RwLock::new(settings),
            mon: Mutex::new(MonitorState::load(&dir)),
            audit: Mutex::new(monitor::load_json(&dir.join("audit.json"))),
            usage: Mutex::new(UsageLog::load(dir.join("usage.json"))),
            apps: Mutex::new(AppTracker::default()),
            bt: Mutex::new(bluetooth::BtState::load(&dir)),
            loc: Mutex::default(),
            history: Mutex::new(crate::history::History::load(dir.join("history.json"))),
            public_refresh: AtomicBool::new(false),
            wifi_refresh: AtomicBool::new(false),
            quiet_start: AtomicBool::new(false),
            dir,
        })
    }

    /// Kicks off every background worker. Called once at startup. `quiet` is
    /// a login start, where blocked packet capture is worth a notification.
    pub fn start(self: &Arc<Self>, quiet: bool) {
        self.quiet_start.store(quiet, Ordering::SeqCst);
        self.refresh_net();
        self.start_mdns();
        self.update_feeds(false);
        self.start_capture();
        if self.net.read().unwrap().is_none() {
            self.start_when_online();
        }

        let core = self.clone();
        thread::spawn(move || loop {
            core.scan();
            thread::sleep(SCAN_INTERVAL);
        });

        let core = self.clone();
        thread::spawn(move || {
            let mut unsaved = false;
            let mut last_save = now_ms();
            let mut last_tray = String::new();
            let mut last_title: Option<String> = None;
            loop {
                thread::sleep(Duration::from_secs(2));
                let line = core.tray_status();
                if line != last_tray {
                    if let Some(t) = core.app.try_state::<crate::tray::TrayStatus<tauri::Wry>>() {
                        let _ = t.0.set_text(&line);
                    }
                    last_tray = line;
                }
                let title = core.tray_title();
                if title != last_title {
                    crate::tray::set_title(&core.app, title.as_deref());
                    last_title = title;
                }
                if core.devices_dirty.swap(false, Ordering::SeqCst) {
                    core.merge_rotated();
                    unsaved = true;
                    core.emit_devices();
                }
                // Sightings arrive constantly; write them out at a calmer pace.
                if unsaved && now_ms() - last_save >= DEVICE_SAVE_INTERVAL_MS {
                    core.store.lock().unwrap().save();
                    unsaved = false;
                    last_save = now_ms();
                }
            }
        });

        let core = self.clone();
        thread::spawn(move || core.supervise_loop());

        self.start_presence();
        self.start_monitors();
        self.start_bluetooth();
        self.start_location();
        self.start_audits();

        // Feeds only refresh when a list is due, so an hourly look keeps the
        // daily and 3-day schedules true for an app that runs for weeks.
        let core = self.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(3600));
            core.update_feeds(false);
        });

        let core = self.clone();
        thread::spawn(move || loop {
            thread::sleep(CONN_WATCH_INTERVAL);
            let _ = core.connections();
        });
    }

    /// A login start can beat Wi-Fi. Until a network shows up, look for one
    /// every few seconds, then start what needs it: mDNS, capture, a first scan.
    fn start_when_online(self: &Arc<Self>) {
        let core = self.clone();
        thread::spawn(move || {
            while net::default_net().is_err() {
                thread::sleep(NET_POLL);
            }
            core.refresh_net();
            core.start_mdns();
            core.start_capture();
            core.refresh_public();
            core.scan();
        });
    }

    fn emit<S: Serialize + Clone>(&self, event: &str, payload: S) {
        let _ = self.app.emit(event, payload);
    }

    fn emit_devices(&self) {
        let devices = self.store.lock().unwrap().list();
        self.emit("devices", devices);
    }

    fn emit_scan(&self, running: bool, phase: impl Into<String>) {
        self.emit(
            "scan",
            ScanEvent {
                running,
                phase: phase.into(),
            },
        );
    }

    pub fn snapshot(&self) -> Snapshot {
        // Built first: it reads the settings itself, and the guards taken in the
        // literal below live until the end of the function.
        let monitor = self.monitor_snapshot();
        let location = self.location_info();
        let net = self.net.read().unwrap().clone();
        let devices = self.store.lock().unwrap().list();
        let alerts = self.alerts.lock().unwrap().alerts.clone();
        let device_risks = self.device_risks();
        Snapshot {
            net,
            devices,
            alerts,
            mutes: self.mutes.lock().unwrap().clone(),
            capture: self.capture.lock().unwrap().0.clone(),
            feeds: self.feed_info(),
            traffic: self.traffic.lock().unwrap().clone(),
            dns: self.dns_log.lock().unwrap().iter().cloned().collect(),
            scanning: self.scanning.load(Ordering::SeqCst),
            data_dir: self.dir.display().to_string(),
            settings: self.settings.read().unwrap().clone(),
            monitor,
            bt: self.bt_snapshot(),
            audit: self.audit_snapshot(),
            location,
            device_risks,
        }
    }

    /// Every device's risk score. The only place the app works them out, so the
    /// window, the map and incident reports always agree.
    pub fn device_risks(&self) -> std::collections::BTreeMap<String, crate::risk::DeviceRisk> {
        let gateway = self.net.read().unwrap().as_ref().and_then(|n| n.gateway_mac.clone());
        let devices = self.store.lock().unwrap().list();
        let alerts = self.alerts.lock().unwrap().alerts.clone();
        let forwards = self.mon.lock().unwrap().router.mappings.clone().unwrap_or_default();
        crate::risk::assess_all(&devices, &alerts, &forwards, gateway.as_deref())
    }

    fn refresh_net(&self) -> Option<NetInfo> {
        match net::default_net() {
            Ok(n) => {
                *self.net.write().unwrap() = Some(n.clone());
                self.emit("net", n.clone());
                Some(n)
            }
            Err(e) => {
                eprintln!("network info: {e}");
                self.net.read().unwrap().clone()
            }
        }
    }

    /// The router of the network this computer is on right now, or `None` when
    /// it isn't connected or has just moved. `net` alone can be some seconds
    /// behind and outlives a lost connection.
    fn connected_gateway(&self) -> Option<String> {
        let known = self.net.read().unwrap().clone()?;
        let now = net::default_net().ok()?;
        known.gateway_mac.clone().filter(|_| same_network(&known, &now))
    }

    fn in_subnet(&self, ip: Ipv4Addr) -> bool {
        self.net.read().unwrap().as_ref().is_some_and(|n| {
            let mask = u32::MAX.checked_shl(32 - n.prefix as u32).unwrap_or(0);
            u32::from(ip) & mask == u32::from(n.ip) & mask && ip != n.ip
        })
    }

    // ------------------------------------------------------------ alerts

    pub fn alert(&self, draft: AlertDraft) {
        if alerts::is_muted(&self.mutes.lock().unwrap(), draft.kind, &draft.key) {
            return;
        }
        let (alert, is_new) = {
            let mut log = self.alerts.lock().unwrap();
            let r = log.push(draft, now_ms());
            log.save();
            r
        };
        if is_new {
            self.export.alert(&alert);
            self.notify(&alert);
        }
        self.emit("alert", AlertEvent { alert, is_new });
    }

    /// Updates an alert already raised, quietly. False if there is none.
    pub(crate) fn amend_alert(&self, kind: &str, key: &str, title: &str, detail: &str) -> bool {
        let alert = {
            let mut log = self.alerts.lock().unwrap();
            let a = log.amend(kind, key, title.into(), detail.into(), now_ms());
            if a.is_some() {
                log.save();
            }
            a
        };
        let found = alert.is_some();
        if let Some(alert) = alert {
            self.emit("alert", AlertEvent { alert, is_new: false });
        }
        found
    }

    /// Shows a system notification for a new alert, if settings allow and the
    /// window isn't already in front (it shows its own toast then).
    fn notify(&self, a: &Alert) {
        let min = match self.settings.read().unwrap().notify.as_str() {
            "off" => return,
            "high" => Severity::High,
            "low" => Severity::Low,
            _ => Severity::Medium,
        };
        // Join/leave alerts are only raised for devices the user chose to
        // watch, and the morning summary is something they asked for.
        if a.severity < min && a.kind != "presence" && a.kind != "daily_summary" {
            return;
        }
        if let Some(w) = self.app.get_webview_window("main") {
            if w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false) {
                return;
            }
        }
        self.show_notification(&a.title, &a.detail);
    }

    fn show_notification(&self, title: &str, body: &str) {
        use tauri_plugin_notification::NotificationExt;
        let _ = self.app.notification().builder().title(title).body(body).show();
    }

    /// After a login start macOS has reset packet-capture access. Says so
    /// once, unless the user switched system notifications off.
    fn notify_capture_blocked(self: &Arc<Self>) {
        if self.settings.read().unwrap().notify == "off" {
            return;
        }
        let core = self.clone();
        thread::spawn(move || {
            // Let the desktop finish logging in first.
            thread::sleep(Duration::from_secs(3));
            core.show_notification(
                "Traffic monitoring needs access",
                crate::tray::ACCESS_HINT,
            );
        });
    }

    /// One line for the tray menu: who's online and what needs attention.
    fn tray_status(&self) -> String {
        let online = self.store.lock().unwrap().devices.values().filter(|d| d.online).count();
        let open = self
            .alerts
            .lock()
            .unwrap()
            .alerts
            .iter()
            .filter(|a| !a.acknowledged && a.severity > Severity::Info)
            .count();
        let down = self.connection_problem();
        let mut s = format!("{online} device{} online", if online == 1 { "" } else { "s" });
        if open > 0 {
            s += &format!(" · {open} alert{}", if open == 1 { "" } else { "s" });
        }
        if let Some(kind) = down {
            s += match kind.as_str() {
                "router" => " · router unreachable",
                "dns" => " · DNS isn't working",
                _ => " · internet down",
            };
        }
        s
    }

    pub fn acknowledge(&self, id: Option<u64>) {
        let mut log = self.alerts.lock().unwrap();
        log.acknowledge(id);
        log.save();
        self.emit("alerts", log.alerts.clone());
    }

    pub fn acknowledge_many(&self, ids: &[u64]) {
        let mut log = self.alerts.lock().unwrap();
        log.acknowledge_many(ids);
        log.save();
        self.emit("alerts", log.alerts.clone());
    }

    /// Stops alerts like this one (same kind, same thing) from now on, and
    /// acknowledges the ones already open.
    pub fn mute_alert(&self, id: u64) -> Result<(), String> {
        let (mute, ids) = {
            let log = self.alerts.lock().unwrap();
            let a = log.alerts.iter().find(|a| a.id == id).ok_or("That alert is no longer in the log.")?;
            let same = log.alerts.iter().filter(|b| b.kind == a.kind && b.key == a.key).map(|b| b.id);
            let mute = Mute { kind: a.kind.clone(), key: a.key.clone(), title: a.title.clone(), since: now_ms() };
            (mute, same.collect::<Vec<_>>())
        };
        self.change_mutes(|m| alerts::add_mute(m, mute).map(|_| ()))?;
        self.acknowledge_many(&ids);
        Ok(())
    }

    pub fn unmute(&self, kind: &str, key: &str) -> Result<(), String> {
        self.change_mutes(|m| {
            m.retain(|x| x.kind != kind || x.key != key);
            Ok(())
        })
    }

    fn change_mutes(&self, f: impl FnOnce(&mut Vec<Mute>) -> Result<(), String>) -> Result<(), String> {
        let mut m = self.mutes.lock().unwrap();
        f(&mut m)?;
        monitor::save_json(&self.dir.join("muted.json"), &*m);
        self.emit("mutes", m.clone());
        Ok(())
    }

    pub fn clear_alerts(&self) {
        let mut log = self.alerts.lock().unwrap();
        log.alerts.clear();
        log.save();
        self.emit("alerts", log.alerts.clone());
    }

    // ------------------------------------------------------------ devices

    fn vendor_for(&self, mac: &str) -> Option<String> {
        if is_randomized_mac(mac) {
            return None;
        }
        self.oui.read().unwrap().lookup(mac)
    }

    /// Records a sighting of `mac` at `ip`, alerting if it's a newcomer.
    fn observe(&self, mac: &str, ip: Ipv4Addr, source: &str, hostname: Option<String>) {
        self.observe_with(mac, ip, source, hostname, |_| false)
    }

    /// Like `observe`, then lets `extra` fill in more details. `extra`
    /// returns whether it changed anything worth showing right away.
    fn observe_with(
        &self,
        mac: &str,
        ip: Ipv4Addr,
        source: &str,
        hostname: Option<String>,
        extra: impl FnOnce(&mut Device) -> bool,
    ) {
        let mut gateway = self.net.read().unwrap().as_ref().and_then(|n| n.gateway_mac.clone());
        let ready = gateway.as_deref().is_some_and(|g| self.networks.lock().unwrap().is_ready(g));
        // A newcomer may be a stranger on a network this computer moved to a
        // moment ago. If so, leave it for the next sighting to place.
        if ready && gateway.as_deref().is_some_and(|g| !self.store.lock().unwrap().knows_on(mac, g)) {
            gateway = self.connected_gateway().filter(|g| Some(g) == gateway.as_ref());
        }
        let mut store = self.store.lock().unwrap();
        let seen = store.observe(mac, ip, source, now_ms());
        // This computer's private Wi-Fi address differs per network; keep
        // one record for it.
        let mut changed = source == "self" && store.claim_self(mac);
        let dev = store.devices.get_mut(mac).expect("just observed");
        changed |= seen.changed | extra(dev);
        let newcomer = gateway.as_ref().is_some_and(|g| dev.known_on.insert(g.clone()));
        if gateway.is_some() && dev.network != gateway {
            dev.network = gateway;
        }
        if dev.vendor.is_none() {
            dev.vendor = self.vendor_for(mac);
            changed |= dev.vendor.is_some();
        }
        if let Some(h) = hostname.filter(|_| dev.hostname.is_none()) {
            dev.hostname = Some(h);
            changed = true;
        }
        if let Some(info) = self.pending_mdns.lock().unwrap().take(ip, now_ms()) {
            changed |= apply_mdns(dev, &info);
        }
        let new_alert = (newcomer && ready && !dev.trusted)
            .then(|| new_device_alert(dev));
        drop(store);
        self.devices_dirty.store(true, Ordering::SeqCst);
        if changed {
            self.emit_devices();
        }
        if let Some(a) = new_alert {
            self.alert(a);
        }
    }

    fn on_mdns(&self, info: MdnsInfo) {
        let Some(ip) = info.ip else { return };
        if !self.in_subnet(ip) {
            return;
        }
        let mut store = self.store.lock().unwrap();
        match store.sure_holder_mut(ip, now_ms()) {
            Some(dev) => {
                if apply_mdns(dev, &info) {
                    drop(store);
                    self.devices_dirty.store(true, Ordering::SeqCst);
                    self.emit_devices();
                }
            }
            // Nobody is known to hold the address right now. Keep the details
            // for whoever is seen there next.
            None => self.pending_mdns.lock().unwrap().park(ip, info, now_ms()),
        }
    }

    pub fn update_device(&self, mac: &str, f: impl FnOnce(&mut Device)) -> Result<(), String> {
        let mut store = self.store.lock().unwrap();
        let key = store.resolve(mac).ok_or("unknown device")?;
        let dev = store.devices.get_mut(&key).ok_or("unknown device")?;
        f(dev);
        store.save();
        drop(store);
        self.emit_devices();
        Ok(())
    }

    /// "Trust all": the devices the user was asked about.
    pub fn trust_all(&self, macs: &[String]) {
        let mut store = self.store.lock().unwrap();
        store.trust(macs);
        store.save();
        drop(store);
        self.emit_devices();
    }

    /// Removes devices ("Forget device", "Clean up"). Returns how many went.
    pub fn remove_devices(&self, macs: &[String]) -> usize {
        let mut store = self.store.lock().unwrap();
        let n = store.remove(macs);
        store.save();
        drop(store);
        self.emit_devices();
        n
    }

    /// Puts back the devices removed last. Returns how many.
    pub fn undo_remove(&self) -> usize {
        let mut store = self.store.lock().unwrap();
        let n = store.undo_remove();
        store.save();
        drop(store);
        self.emit_devices();
        n
    }

    /// The user says one of a device's addresses is a different device.
    pub fn split_device(&self, mac: &str, alias: &str) -> Result<(String, String), String> {
        let mut store = self.store.lock().unwrap();
        let made = store.split(mac, alias)?;
        store.save();
        drop(store);
        self.emit_devices();
        Ok(made)
    }

    /// The user says two records are one device. Returns the surviving MAC.
    pub fn merge_devices(&self, a: &str, b: &str) -> Result<String, String> {
        let mut store = self.store.lock().unwrap();
        let keep = store.merge(a, b)?;
        store.save();
        drop(store);
        self.emit_devices();
        Ok(keep)
    }

    /// Merges records of devices that switched private MAC address and
    /// settles the "new device" alerts those switches raised.
    fn merge_rotated(&self) {
        let pairs = self.store.lock().unwrap().merge_rotated();
        if pairs.is_empty() {
            return;
        }
        let mut log = self.alerts.lock().unwrap();
        for a in log.alerts.iter_mut() {
            if a.kind == "new_device" && pairs.iter().any(|(_, new)| *new == a.key) {
                a.acknowledged = true;
            }
        }
        log.save();
        self.emit("alerts", log.alerts.clone());
    }

    /// Pings one device a few times, for the "Ping now" button. Falls back
    /// to TCP probes where unprivileged ICMP isn't available. `None` = lost.
    pub fn ping_device(&self, mac: &str, count: usize) -> Result<Vec<Option<f32>>, String> {
        let ip = self.store.lock().unwrap().address_of(mac)?;
        if !self.in_subnet(ip) {
            return Err("that device isn't on the network you're connected to".into());
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count.clamp(1, 20) {
            if i > 0 {
                thread::sleep(Duration::from_millis(400));
            }
            let reply = match ping::ping_many(&[ip], Duration::from_millis(1500)) {
                Ok(r) => r.get(&ip).copied(),
                Err(_) => ping::tcp_probe_many(&[ip], Duration::from_millis(1500)).get(&ip).copied(),
            };
            out.push(reply.map(|r| (r.rtt_ms * 10.0).round() / 10.0));
        }
        if out.iter().any(Option::is_some) {
            let last = out.iter().rev().flatten().next().copied();
            let mut store = self.store.lock().unwrap();
            if let Some(d) = store.resolve(mac).and_then(|k| store.devices.get_mut(&k)) {
                d.last_reply = now_ms();
                d.rtt_ms = last;
            }
            drop(store);
            self.devices_dirty.store(true, Ordering::SeqCst);
        }
        Ok(out)
    }

    pub fn check_ports(self: &Arc<Self>, mac: String) -> Result<(), String> {
        let ip = self.store.lock().unwrap().address_of(&mac)?;
        if !self.in_subnet(ip) && self.net.read().unwrap().as_ref().map(|n| n.ip) != Some(ip) {
            return Err("only devices on your own network can be checked".into());
        }
        let core = self.clone();
        thread::spawn(move || {
            let probe = discovery::check_ports_with_banners(ip);
            let risky: Vec<String> = RISKY_PORTS
                .iter()
                .filter(|(p, _)| probe.open.contains(p))
                .map(|(p, name)| format!("{name} ({p})"))
                .collect();
            let mut described = None;
            let _ = core.update_device(&mac, |d| {
                d.open_ports = Some(probe.open);
                d.port_banners = probe.banners;
                d.ports_checked_at = Some(now_ms());
                described = Some(describe(d));
            });
            if let (false, Some(name)) = (risky.is_empty(), described) {
                core.alert(AlertDraft {
                    severity: Severity::Low,
                    kind: "exposed_service",
                    key: mac.clone(),
                    title: format!("Remote-access service open on {name}"),
                    detail: format!(
                        "{name} at {ip} accepts connections on {}. These services are often unencrypted or weakly protected — turn them off if you don't use them.",
                        risky.join(", ")
                    ),
                });
            }
        });
        Ok(())
    }

    // ------------------------------------------------------------ scanning

    pub fn scan(self: &Arc<Self>) -> bool {
        if self.scanning.swap(true, Ordering::SeqCst) {
            return false;
        }
        let core = self.clone();
        thread::spawn(move || {
            let result = core.run_scan();
            core.scanning.store(false, Ordering::SeqCst);
            core.emit_scan(false, result.unwrap_or_else(|e| e));
        });
        true
    }

    fn run_scan(self: &Arc<Self>) -> Result<String, String> {
        let started = now_ms();
        self.emit_scan(true, "Reading network settings");
        let net = self.check_network().ok_or("Not connected to a network")?;

        if let Some(mac) = &net.mac {
            let host = sysinfo::System::host_name()
                .map(|h| h.trim_end_matches(".local").to_string());
            self.observe(mac, net.ip, "self", host);
        }
        if let (Some(ip), Some(mac)) = (net.gateway_ip, &net.gateway_mac) {
            self.observe(mac, ip, "gateway", None);
            let _ = self.update_device(mac, |d| d.is_gateway = true);
        }

        let hosts = net::subnet_hosts(net.ip, net.prefix);
        self.emit_scan(true, format!("Probing {} addresses", hosts.len()));
        let local_ip = net.ip;
        let ssdp = thread::spawn(move || discovery::ssdp_search(local_ip, Duration::from_secs(4)));
        if let Some(sock) = self.mdns_sock.lock().unwrap().as_ref() {
            discovery::send_mdns_queries(sock);
        }
        // The ARP table keeps entries for many minutes after a device leaves,
        // so an entry alone doesn't prove a device is here. Only fresh
        // evidence counts: a reply, or an ARP answer (see `ArpMemory`).
        let before = discovery::read_arp_table(&net.interface, net.ip);
        let mut fresh = self.arp_memory.lock().unwrap().fresh(&before, now_ms());
        // Pinging every address also makes the OS resolve each one via ARP.
        let mut replies = match ping::ping_many(&hosts, Duration::from_millis(2500)) {
            Ok(r) => r,
            Err(_) => {
                discovery::poke_hosts(&hosts);
                thread::sleep(Duration::from_millis(1500));
                // A second pass catches devices that were slow to wake their radios.
                discovery::poke_hosts(&hosts);
                thread::sleep(Duration::from_millis(1500));
                HashMap::new()
            }
        };

        self.emit_scan(true, "Reading ARP table");
        let table: Vec<_> = discovery::read_arp_table(&net.interface, net.ip)
            .into_iter()
            .filter(|e| self.in_subnet(e.ip))
            .collect();
        fresh.extend(self.arp_memory.lock().unwrap().fresh(&table, now_ms()));
        let unconfirmed: Vec<Ipv4Addr> = table
            .iter()
            .filter(|e| !replies.contains_key(&e.ip) && !fresh.contains(&e.ip))
            .map(|e| e.ip)
            .collect();
        if !unconfirmed.is_empty() {
            self.emit_scan(true, "Checking devices that ignore ping");
            replies.extend(ping::tcp_probe_many(&unconfirmed, Duration::from_millis(900)));
        }
        for e in &table {
            let reply = replies.get(&e.ip).copied();
            if fresh.contains(&e.ip) || reply.is_some() {
                self.observe_with(&e.mac, e.ip, "arp", None, |d| apply_reply(d, reply));
            }
        }

        self.emit_scan(true, "Asking devices to identify themselves");
        for info in ssdp.join().unwrap_or_default() {
            if Some(info.ip) == net.gateway_ip {
                if let Some(url) = &info.location {
                    self.set_router_hint(url.clone());
                }
            }
            self.apply_ssdp(info);
        }

        self.emit_scan(true, "Resolving names");
        let unnamed: Vec<(Ipv4Addr, String)> = {
            let store = self.store.lock().unwrap();
            store
                .devices
                .values()
                .filter(|d| d.last_seen >= started && d.hostname.is_none())
                .filter_map(|d| Some((d.ip.parse().ok()?, d.mac.clone())))
                .collect()
        };
        let ips: Vec<Ipv4Addr> = unnamed.iter().map(|(ip, _)| *ip).collect();
        if let Some(sock) = self.mdns_sock.lock().unwrap().as_ref() {
            discovery::send_reverse_queries(sock, &ips);
        }
        let names = discovery::reverse_lookup(ips, Duration::from_secs(5));
        {
            let mut store = self.store.lock().unwrap();
            for (ip, mac) in &unnamed {
                if let Some(name) = names.get(ip) {
                    store.set_dns_name(mac, *ip, name.clone());
                }
            }
            store.save();
        }
        if let Some(gw) = self.connected_gateway().filter(|g| Some(g) == net.gateway_mac.as_ref()) {
            self.network_scanned(&gw, started);
        }
        self.update_presence();
        self.emit_devices();

        let online = self
            .store
            .lock()
            .unwrap()
            .devices
            .values()
            .filter(|d| d.last_seen >= started)
            .count();
        Ok(format!("Found {online} devices online"))
    }

    fn apply_ssdp(&self, info: SsdpInfo) {
        let mut store = self.store.lock().unwrap();
        let Some(d) = store.sure_holder_mut(info.ip, now_ms()) else { return };
        d.services.insert("upnp".into());
        if d.friendly_name.is_none() {
            d.friendly_name = info.friendly_name;
        }
        if d.model.is_none() {
            d.model = info.model.or(info.server);
        }
        if d.vendor.is_none() {
            d.vendor = info.manufacturer;
        }
    }

    /// Re-reads the network settings, restarting what's tied to the old
    /// network when this computer has moved to another one.
    fn check_network(self: &Arc<Self>) -> Option<NetInfo> {
        let _one_at_a_time = self.net_check.lock().unwrap();
        let previous = self.net.read().unwrap().clone();
        let net = self.refresh_net()?;
        if previous.is_some_and(|p| net_changed(&p, &net)) {
            self.restart_on_network_change();
        }
        Some(net)
    }

    fn restart_on_network_change(self: &Arc<Self>) {
        self.reset_router();
        self.start_mdns();
        let wanted = wanted_on_new_network(&self.capture.lock().unwrap().0);
        if wanted {
            self.stop_capture();
            self.start_capture();
        }
    }

    /// Notices a network change within seconds rather than at the next scan,
    /// and restarts capture after an error, waiting longer each time.
    fn supervise_loop(self: &Arc<Self>) {
        let mut retry = CaptureRetry::default();
        loop {
            thread::sleep(SUPERVISE_INTERVAL);
            if let Ok(n) = net::default_net() {
                self.note_place(&n);
                let changed = self.net.read().unwrap().as_ref().is_some_and(|p| net_changed(p, &n) || addresses_changed(p, &n));
                if changed {
                    self.check_network();
                }
            }
            let status = self.capture.lock().unwrap().0.clone();
            if retry.due(&status, now_ms()) {
                self.start_capture();
            }
        }
    }

    /// A DHCP server that isn't on this network answered. That is either a
    /// rogue server or this computer joining another network, whose server it
    /// then uses. Waits to see which before alerting.
    fn settle_rogue_dhcp(self: &Arc<Self>, server: Ipv4Addr, draft: AlertDraft) {
        let core = self.clone();
        thread::spawn(move || {
            thread::sleep(DHCP_SETTLE);
            let moved = core.check_network().is_some_and(|n| core.in_subnet(server) || n.gateway_ip == Some(server));
            if !moved {
                core.alert(draft);
            }
        });
    }

    fn is_own_ip(&self, ip: Ipv4Addr) -> bool {
        self.net.read().unwrap().as_ref().is_some_and(|n| n.ip == ip)
    }

    /// Something claimed this computer's address. macOS changes its private
    /// Wi-Fi address now and then, so first check it wasn't this computer
    /// announcing itself with a new one.
    fn settle_own_ip_claim(self: &Arc<Self>, draft: AlertDraft) {
        let core = self.clone();
        thread::spawn(move || {
            let mac = core.check_network().and_then(|n| n.mac);
            if !mac.is_some_and(|m| claimed_by(&draft, &m)) {
                core.alert(draft);
            }
        });
    }

    fn start_mdns(self: &Arc<Self>) {
        let Some(net) = self.net.read().unwrap().clone() else { return };
        let sock = match discovery::mdns_socket(net.ip) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("mDNS listener unavailable: {e}");
                return;
            }
        };
        let Ok(recv) = sock.try_clone() else { return };
        let _ = recv.set_read_timeout(Some(Duration::from_secs(2)));
        *self.mdns_sock.lock().unwrap() = Some(sock);
        let generation = self.mdns_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let core = self.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 9000];
            // A network change starts a new listener; this one then retires.
            while core.mdns_generation.load(Ordering::SeqCst) == generation {
                match recv.recv_from(&mut buf) {
                    Ok((n, SocketAddr::V4(from))) => {
                        if let Some(info) = discovery::parse_mdns(*from.ip(), &buf[..n]) {
                            core.on_mdns(info);
                        }
                    }
                    Ok(_) => {}
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                    Err(_) => break,
                }
            }
        });
    }

    // ------------------------------------------------------------ capture

    pub fn start_capture(self: &Arc<Self>) -> CaptureStatus {
        let mut cap = self.capture.lock().unwrap();
        if matches!(cap.0, CaptureStatus::Running { .. }) {
            return cap.0.clone();
        }
        let status = match self.net.read().unwrap().clone() {
            None => CaptureStatus::Error {
                message: "Not connected to a network".into(),
            },
            Some(net) => {
                let analyzer = Analyzer::new(
                    detect::Config {
                        local_mac: net.mac.clone(),
                        local_ips: net.local_ips.iter().copied().collect(),
                        gateway_ip: net.gateway_ip,
                        gateway_mac: net.gateway_mac.clone(),
                        dhcp_server: net.lease.as_ref().and_then(|l| l.server.as_ref()).and_then(|s| s.parse().ok()),
                    },
                    self.blocklist.clone(),
                    self.dns_names.clone(),
                    now_ms(),
                );
                let stop = Arc::new(AtomicBool::new(false));
                let (own_ips, on_events, on_tick, on_exit) = (self.clone(), self.clone(), self.clone(), self.clone());
                let exit_stop = stop.clone();
                match capture::start(
                    net.ip,
                    analyzer,
                    stop.clone(),
                    move || own_ips.net.read().unwrap().as_ref().and_then(|n| current_ips(n, net.ip)),
                    move |events| on_events.on_capture_events(events),
                    move |snap| on_tick.on_traffic(snap),
                    move |err| on_exit.on_capture_exit(&exit_stop, err),
                ) {
                    Ok(interface) => {
                        cap.1 = Some(stop);
                        CaptureStatus::Running { interface }
                    }
                    Err(s) => s,
                }
            }
        };
        cap.0 = status.clone();
        drop(cap);
        self.emit("capture", status.clone());
        match &status {
            CaptureStatus::NeedsPermission { .. } if self.quiet_start.swap(false, Ordering::SeqCst) => {
                self.notify_capture_blocked()
            }
            CaptureStatus::Running { .. } => self.quiet_start.store(false, Ordering::SeqCst),
            _ => {}
        }
        status
    }

    pub fn stop_capture(&self) -> CaptureStatus {
        let mut cap = self.capture.lock().unwrap();
        if let Some(stop) = cap.1.take() {
            stop.store(true, Ordering::SeqCst);
        }
        cap.0 = CaptureStatus::Stopped;
        drop(cap);
        self.emit("capture", CaptureStatus::Stopped);
        CaptureStatus::Stopped
    }

    pub fn grant_capture_access(self: &Arc<Self>) -> Result<CaptureStatus, String> {
        if capture::grant_access()? {
            Ok(self.start_capture())
        } else {
            Err("Access wasn't granted.".into())
        }
    }

    fn on_capture_exit(&self, stop: &Arc<AtomicBool>, error: Option<String>) {
        let Some(message) = error else { return };
        let mut cap = self.capture.lock().unwrap();
        // Only report if this is still the active capture session.
        if cap.1.as_ref().is_some_and(|s| Arc::ptr_eq(s, stop)) {
            cap.1 = None;
            cap.0 = CaptureStatus::Error { message };
            let status = cap.0.clone();
            drop(cap);
            self.emit("capture", status);
        }
    }

    fn on_capture_events(self: &Arc<Self>, events: Vec<Event>) {
        for e in events {
            match e {
                Event::Alert(d) => match d.key.parse::<Ipv4Addr>() {
                    Ok(server) if d.kind == "rogue_dhcp" && !self.in_subnet(server) => self.settle_rogue_dhcp(server, d),
                    Ok(ip) if d.kind == "arp_spoof" && self.is_own_ip(ip) => self.settle_own_ip_claim(d),
                    _ => self.alert(d),
                },
                Event::Device {
                    mac,
                    ip,
                    hostname,
                    source,
                    fingerprint,
                } => {
                    if self.in_subnet(ip) {
                        let mut identity = None;
                        self.observe_with(&mac, ip, source, hostname, |d| match fingerprint {
                            Some((vendor, params)) => {
                                let before = (d.dhcp_vendor.clone(), d.dhcp_params.clone());
                                identity = identity_change(d, vendor.as_deref(), params.as_deref());
                                d.dhcp_vendor = vendor.or(d.dhcp_vendor.take());
                                d.dhcp_params = params.or(d.dhcp_params.take());
                                before != (d.dhcp_vendor.clone(), d.dhcp_params.clone())
                            }
                            None => false,
                        });
                        if let Some(a) = identity {
                            self.alert(a);
                        }
                    }
                }
                Event::Dns(entry) => {
                    let mut log = self.dns_log.lock().unwrap();
                    log.push_back(entry.clone());
                    if log.len() > DNS_LOG_LEN {
                        log.pop_front();
                    }
                    self.dns_pending.lock().unwrap().push(entry);
                }
            }
        }
    }

    fn on_traffic(&self, snap: TrafficSnapshot) {
        *self.traffic.lock().unwrap() = snap.clone();
        self.emit("traffic", snap);
        let dns: Vec<DnsEntry> = std::mem::take(&mut *self.dns_pending.lock().unwrap());
        if !dns.is_empty() {
            self.emit("dns", dns);
        }
    }

    // ------------------------------------------------------------ connections

    /// Lists sockets and alerts on any connection to a known botnet server.
    /// Works without packet capture.
    pub fn connections(&self) -> Result<Vec<Conn>, String> {
        let list = {
            let names = self.dns_names.read().unwrap();
            let bl = self.blocklist.read().unwrap();
            conns::list(&mut self.sys.lock().unwrap(), &names, &bl)?
        };
        let own = |ip: &str| {
            let bl = self.blocklist.read().unwrap();
            ip.parse().ok().and_then(|ip| bl.match_ip(&ip)) == Some(blocklist::CUSTOM_SOURCE)
        };
        for c in list.iter().filter(|c| c.flagged) {
            let who = c.process.clone().unwrap_or_else(|| "A process".into());
            let remote = c.remote_ip.clone().unwrap_or_default();
            let own = own(&remote);
            self.alert(AlertDraft {
                severity: Severity::High,
                kind: "c2_connection",
                key: format!("{who}->{remote}"),
                title: format!("{who} is connected to a {}", if own { "server on your alert list" } else { "blocklisted server" }),
                detail: format!(
                    "{who} (pid {}) has a {} connection to {remote}:{}, which is on {}.",
                    c.pid.map_or("?".into(), |p| p.to_string()),
                    c.proto,
                    c.remote_port.unwrap_or(0),
                    if own {
                        "your alert list. NetWatch raises this alert because you asked for it; nothing is blocked"
                    } else {
                        "a botnet or malware blocklist (see Settings). Consider quitting it and running a malware scan"
                    }
                ),
            });
        }
        Ok(list)
    }

    // ------------------------------------------------------------ feeds

    pub fn feed_info(&self) -> FeedInfo {
        let (errors, vendor_error) = self.feed_errors.lock().unwrap().clone();
        FeedInfo {
            blocklist: self.blocklist.read().unwrap().info(),
            custom: self.blocklist.read().unwrap().custom_entries(),
            lists: blocklist::status(&self.dir, &errors),
            has_key: blocklist::auth_key(&self.dir).is_some(),
            vendors: self.oui.read().unwrap().entries,
            updating: self.feeds_updating.load(Ordering::SeqCst),
            error: vendor_error,
        }
    }

    /// Refreshes threat feeds and the vendor database when stale (or always, if forced).
    pub fn update_feeds(self: &Arc<Self>, force: bool) {
        let blocklist_stale = blocklist::any_due(&self.dir);
        let manuf = self.dir.join("manuf.txt");
        let vendors_stale = std::fs::metadata(&manuf)
            .and_then(|m| m.modified())
            .map(|t| t.elapsed().map_or(true, |age| age.as_millis() as u64 > VENDOR_DB_MAX_AGE_MS))
            .unwrap_or(true);
        if !(force || blocklist_stale || vendors_stale) {
            return;
        }
        if self.feeds_updating.swap(true, Ordering::SeqCst) {
            return;
        }
        self.emit("feeds", self.feed_info());
        let core = self.clone();
        thread::spawn(move || {
            if force || blocklist_stale {
                for (id, result) in blocklist::download(&core.dir, force) {
                    let mut errors = core.feed_errors.lock().unwrap();
                    match result {
                        Ok(()) => errors.0.remove(id),
                        Err(e) => errors.0.insert(id, e),
                    };
                }
                *core.blocklist.write().unwrap() = Blocklist::load(&core.dir);
            }
            if force || vendors_stale {
                let error = match oui::download(&manuf) {
                    Ok(_) => {
                        *core.oui.write().unwrap() = Oui::load(&manuf);
                        core.fill_vendors();
                        None
                    }
                    Err(e) => Some(e),
                };
                core.feed_errors.lock().unwrap().1 = error;
            }
            core.feeds_updating.store(false, Ordering::SeqCst);
            core.emit("feeds", core.feed_info());
        });
    }

    /// Saves (or, when empty, removes) the abuse.ch key and fetches ThreatFox with it.
    pub fn set_feed_key(self: &Arc<Self>, key: &str) -> Result<(), String> {
        blocklist::set_auth_key(&self.dir, key)?;
        self.feed_errors.lock().unwrap().0.remove("threatfox");
        self.emit("feeds", self.feed_info());
        self.update_feeds(false);
        Ok(())
    }

    fn fill_vendors(&self) {
        let mut store = self.store.lock().unwrap();
        for d in store.devices.values_mut().filter(|d| d.vendor.is_none()) {
            d.vendor = self.vendor_for(&d.mac);
        }
        store.save();
        drop(store);
        self.emit_devices();
    }

    pub fn settings(&self) -> Settings {
        self.settings.read().unwrap().clone()
    }

    pub fn set_settings(&self, s: Settings) -> Result<Settings, String> {
        let s = s.sanitized();
        s.save(&self.dir.join("settings.json"))?;
        let (lookup_turned_on, login_changed, schedule_changed, location_changed) = {
            let mut cur = self.settings.write().unwrap();
            let on = s.public_ip_lookup && !cur.public_ip_lookup;
            let login = s.launch_at_login != cur.launch_at_login;
            let schedule = s.speedtest_schedule != cur.speedtest_schedule;
            let location = s.location != cur.location;
            *cur = s.clone();
            (on, login, schedule, location)
        };
        if lookup_turned_on {
            self.public_refresh.store(true, Ordering::SeqCst);
        }
        if login_changed {
            crate::login::apply(&self.app, s.launch_at_login);
        }
        self.export.configure(ExportConfig::from_settings(&s));
        if schedule_changed {
            self.speedtest_schedule_changed(&s.speedtest_schedule);
        }
        self.check_data_cap();
        self.check_forecast();
        if location_changed {
            // The location worker notices by itself (it asks macOS for
            // permission on turning on); this just updates the window and
            // the Wi-Fi names now.
            self.wifi_refresh.store(true, Ordering::SeqCst);
            self.emit("location", self.location_info());
        }
        self.emit("settings", s.clone());
        Ok(s)
    }

    /// Sends one test event to the SIEM target in the saved settings. Looks the
    /// name up, so call it off the main thread. Returns the target.
    pub fn send_test_event(&self) -> Result<String, String> {
        export::send_test(&ExportConfig::from_settings(&self.settings()), now_ms())
    }

    pub fn refresh_public(&self) {
        self.public_refresh.store(true, Ordering::SeqCst);
    }

    /// Sends a Wake-on-LAN packet to a known device.
    pub fn wake_device(&self, mac: &str) -> Result<(), String> {
        let Some(key) = self.store.lock().unwrap().resolve(mac) else {
            return Err("unknown device".into());
        };
        let mac = key.as_str();
        let net = self.net.read().unwrap().clone().ok_or("Not connected to a network")?;
        crate::tools::wake(mac, net.ip, net.prefix)
    }

    /// Checks this computer's DNS servers against well-known public ones.
    pub fn dns_check(&self) -> Vec<crate::tools::DnsResult> {
        use crate::tools;
        let net = self.net.read().unwrap().clone();
        let mut servers: Vec<(IpAddr, String)> = Vec::new();
        for ip in net.as_ref().map(|n| n.dns_servers.clone()).unwrap_or_default() {
            let label = if net.as_ref().and_then(|n| n.gateway_ip).map(IpAddr::V4) == Some(ip) {
                "Your DNS (router)".to_string()
            } else {
                tools::resolver_name(&ip).map_or("Your DNS".to_string(), |n| format!("Your DNS ({n})"))
            };
            servers.push((ip, label));
        }
        for (ip, name) in [("1.1.1.1", "Cloudflare"), ("8.8.8.8", "Google"), ("9.9.9.9", "Quad9")] {
            let ip: IpAddr = ip.parse().expect("valid");
            if !servers.iter().any(|(s, _)| *s == ip) {
                servers.push((ip, name.to_string()));
            }
        }
        let results = tools::dns_check(&servers, now_ms());
        for r in results.iter().filter(|r| r.label.starts_with("Your DNS") && r.nxdomain_hijack) {
            if !self.alerts.lock().unwrap().has("dns_hijack", &r.server) {
                self.alert(AlertDraft {
                    severity: Severity::Low,
                    kind: "dns_hijack",
                    key: r.server.clone(),
                    title: "Your DNS server redirects addresses that don't exist".into(),
                    detail: format!(
                        "{} returned an address for a made-up domain instead of saying it doesn't exist. Providers do this to show ads or search pages for typos, and it can break some apps. Switching your router's DNS to a public resolver such as Cloudflare (1.1.1.1) or Quad9 (9.9.9.9) avoids it.",
                        r.server
                    ),
                });
            }
        }
        results
    }

    /// Writes an export (built by the UI) to the Downloads folder.
    pub fn save_export(&self, name: &str, content: &str) -> Result<String, String> {
        let ok = EXPORT_EXTS.iter().any(|x| name.ends_with(x))
            && name.starts_with("NetWatch-")
            && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        if !ok {
            return Err("invalid file name".into());
        }
        // Images come from the window as base64.
        let bytes = if name.ends_with(".png") {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(content.trim())
                .map_err(|_| "invalid image data")?
        } else {
            content.as_bytes().to_vec()
        };
        let dir = self.app.path().download_dir().map_err(|e| e.to_string())?;
        let path = dir.join(name);
        std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
        Ok(path.display().to_string())
    }

    /// Opens an export NetWatch wrote to Downloads in its default app.
    pub fn open_export(&self, path: &str) -> Result<(), String> {
        let dir = self.app.path().download_dir().map_err(|e| e.to_string())?;
        let p = std::path::Path::new(path);
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.parent() != Some(dir.as_path()) || !name.starts_with("NetWatch-") || !EXPORT_EXTS.iter().any(|x| name.ends_with(x)) {
            return Err("not a NetWatch export".into());
        }
        #[cfg(target_os = "macos")]
        let r = std::process::Command::new("open").arg(p).spawn();
        #[cfg(windows)]
        let r = crate::util::quiet_command("explorer").arg(p).spawn();
        #[cfg(target_os = "linux")]
        let r = std::process::Command::new("xdg-open").arg(p).spawn();
        r.map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn custom_blocklist(&self) -> String {
        std::fs::read_to_string(self.dir.join(blocklist::CUSTOM_FILE)).unwrap_or_default()
    }

    pub fn set_custom_blocklist(&self, text: &str) -> Result<(), String> {
        let path = self.dir.join(blocklist::CUSTOM_FILE);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
        *self.blocklist.write().unwrap() = Blocklist::load(&self.dir);
        self.emit("feeds", self.feed_info());
        Ok(())
    }

    pub fn add_custom_blocklist_entry(&self, entry: &str) -> Result<bool, String> {
        let added = blocklist::append_custom_entry(&self.dir.join(blocklist::CUSTOM_FILE), entry)?;
        if added {
            *self.blocklist.write().unwrap() = Blocklist::load(&self.dir);
            self.emit("feeds", self.feed_info());
        }
        Ok(added)
    }

    pub fn incident_report(&self) -> crate::risk::IncidentReport {
        let net = self.net.read().unwrap().clone();
        let devices = self.store.lock().unwrap().list();
        let alerts = self.alerts.lock().unwrap().alerts.clone();
        let forwards = self
            .mon
            .lock()
            .unwrap()
            .router
            .mappings
            .clone()
            .unwrap_or_default();
        crate::risk::build_incident_report(
            now_ms(),
            &devices,
            &alerts,
            &forwards,
            net.as_ref().and_then(|n| n.gateway_mac.as_deref()),
            describe,
        )
    }
}

/// Decides when to restart capture after an error: after 10 seconds, then
/// twice as long each time, up to 5 minutes. Missing permission and capture
/// the user stopped are left alone.
#[derive(Default)]
struct CaptureRetry {
    tries: u32,
    next: Option<u64>,
    running_since: Option<u64>,
}

impl CaptureRetry {
    const FIRST_MS: u64 = 10_000;
    const MAX_MS: u64 = 5 * 60_000;
    /// Running this long counts as recovered.
    const SETTLED_MS: u64 = 60_000;

    fn due(&mut self, status: &CaptureStatus, now: u64) -> bool {
        if !matches!(status, CaptureStatus::Error { .. }) {
            self.next = None;
            if !matches!(status, CaptureStatus::Running { .. }) {
                *self = Self::default();
            } else if now.saturating_sub(*self.running_since.get_or_insert(now)) >= Self::SETTLED_MS {
                self.tries = 0;
            }
            return false;
        }
        self.running_since = None;
        let wait = (Self::FIRST_MS << self.tries.min(5)).min(Self::MAX_MS);
        if now < *self.next.get_or_insert(now + wait) {
            return false;
        }
        self.tries += 1;
        self.next = None;
        true
    }
}

/// An address that can't be read for a moment isn't a change.
fn net_changed(was: &NetInfo, now: &NetInfo) -> bool {
    let new_mac = matches!((&was.mac, &now.mac), (Some(a), Some(b)) if a != b);
    was.ip != now.ip || was.interface != now.interface || new_mac
}

/// Whether `now` is still the network `known` describes. A router whose MAC
/// address can't be read for a moment isn't a different one.
fn same_network(known: &NetInfo, now: &NetInfo) -> bool {
    !net_changed(known, now)
        && known.gateway_ip == now.gateway_ip
        && (now.gateway_mac.is_none() || known.gateway_mac == now.gateway_mac)
}

/// IPv6 addresses come and go on the same network. Capture only needs to know
/// the new ones; restarting it would lose the totals.
fn addresses_changed(was: &NetInfo, now: &NetInfo) -> bool {
    let set = |n: &NetInfo| n.local_ips.iter().copied().collect::<HashSet<_>>();
    set(was) != set(now)
}

/// This computer's addresses, if it's still on the network where capture
/// started with `captured`. If not, capture is about to be restarted.
fn current_ips(net: &NetInfo, captured: Ipv4Addr) -> Option<HashSet<IpAddr>> {
    (net.ip == captured).then(|| net.local_ips.iter().copied().collect())
}

/// Whether capture should start again on another network. Capture that failed
/// (often because the old network went away) or couldn't read a VPN tunnel
/// gets another go. Capture the user stopped, or that needs them to act, doesn't.
fn wanted_on_new_network(status: &CaptureStatus) -> bool {
    matches!(
        status,
        CaptureStatus::Running { .. } | CaptureStatus::Error { .. } | CaptureStatus::Unavailable { this_network: true, .. }
    )
}

/// Whether the sender of an address claim was `mac`. The alert text also names
/// this computer's own address, so only the sender's position counts.
fn claimed_by(draft: &AlertDraft, mac: &str) -> bool {
    draft.detail.contains(&format!("from {mac} claims"))
}

/// A known device's DHCP fingerprint changed: its MAC address may now be
/// used by a different device (MAC cloning gets past MAC filtering and
/// inherits the original's trust). OS updates also change fingerprints, so
/// only a changed OS family (option 60) is worth more than a low alert.
fn identity_change(d: &Device, vendor: Option<&str>, params: Option<&str>) -> Option<AlertDraft> {
    if d.is_self || d.is_gateway || !d.trusted {
        return None;
    }
    let family = |v: &str| v.split([' ', '-', ':']).next().unwrap_or("").to_lowercase();
    let vendor_changed = matches!((d.dhcp_vendor.as_deref(), vendor), (Some(a), Some(b)) if family(a) != family(b));
    let params_changed = matches!((d.dhcp_params.as_deref(), params), (Some(a), Some(b)) if a != b);
    if !vendor_changed && !params_changed {
        return None;
    }
    let name = describe(d);
    let (severity, what) = if vendor_changed {
        (
            Severity::Medium,
            format!(
                "now identifies as \"{}\" instead of \"{}\"",
                vendor.unwrap_or(""),
                d.dhcp_vendor.as_deref().unwrap_or("")
            ),
        )
    } else {
        (Severity::Low, "asked for a different set of DHCP options than before".to_string())
    };
    Some(AlertDraft {
        severity,
        kind: "identity_change",
        key: d.mac.clone(),
        title: format!("{name} looks like a different device"),
        detail: format!(
            "The device using {name}'s MAC address ({}) {what}. A system update can do this. If {name} wasn't updated or reset, another device may be copying its MAC address to get the trust you gave it.",
            d.mac
        ),
    })
}

/// File types NetWatch writes to Downloads: device lists, reports, incident JSON, map images.
const EXPORT_EXTS: &[&str] = &[".csv", ".html", ".json", ".svg", ".png"];

/// One-off repairs to records saved by earlier versions, run at startup.
fn tidy_store(store: &mut DeviceStore) {
    store.assign_networks();
    // Earlier versions filed each private address this computer used as a
    // separate device. The newest one is the address in use.
    let newest_self = store
        .devices
        .values()
        .filter(|d| d.is_self)
        .max_by_key(|d| d.last_seen)
        .map(|d| d.mac.clone());
    let mut changed = newest_self.is_some_and(|m| store.claim_self(&m));
    changed |= store.clear_borrowed_names(&own_names());
    changed |= store.clear_borrowed_services();
    changed |= !store.merge_rotated().is_empty();
    if changed {
        store.save();
    }
}

/// The names this computer advertises on the network.
fn own_names() -> Vec<String> {
    #[allow(unused_mut)] // only macOS adds to it
    let mut names: Vec<String> = sysinfo::System::host_name()
        .map(|h| h.trim_end_matches(".local").to_string())
        .into_iter()
        .collect();
    #[cfg(target_os = "macos")]
    for key in ["ComputerName", "LocalHostName"] {
        if let Ok(o) = std::process::Command::new("/usr/sbin/scutil").args(["--get", key]).output() {
            let n = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if o.status.success() && !n.is_empty() {
                names.push(n);
            }
        }
    }
    names
}

/// mDNS details from addresses with no known device yet. They're only good
/// for a short while: the next device seen there may be a different one.
#[derive(Default)]
struct PendingMdns(HashMap<Ipv4Addr, (u64, MdnsInfo)>);

impl PendingMdns {
    fn park(&mut self, ip: Ipv4Addr, info: MdnsInfo, now: u64) {
        self.0.retain(|_, (ts, _)| now.saturating_sub(*ts) < HOLDER_FRESH_MS);
        // Keeps the first time, so repeated announcements can't mix the
        // details of two devices indefinitely.
        merge_mdns(&mut self.0.entry(ip).or_insert_with(|| (now, MdnsInfo::default())).1, info);
    }

    fn take(&mut self, ip: Ipv4Addr, now: u64) -> Option<MdnsInfo> {
        let (ts, info) = self.0.remove(&ip)?;
        (now.saturating_sub(ts) < HOLDER_FRESH_MS).then_some(info)
    }
}

fn merge_mdns(into: &mut MdnsInfo, from: MdnsInfo) {
    into.ip = into.ip.or(from.ip);
    into.hostname = into.hostname.take().or(from.hostname);
    into.friendly_name = into.friendly_name.take().or(from.friendly_name);
    into.model = into.model.take().or(from.model);
    into.services.extend(from.services);
}

/// Folds mDNS details into a device. Returns whether anything changed.
fn apply_mdns(d: &mut Device, info: &MdnsInfo) -> bool {
    let before = (
        d.hostname.clone(),
        d.friendly_name.clone(),
        d.model.clone(),
        d.services.len(),
    );
    if d.hostname.is_none() {
        d.hostname = info.hostname.clone();
    }
    if d.friendly_name.is_none() {
        d.friendly_name = info.friendly_name.clone();
    }
    if d.model.is_none() {
        d.model = info.model.clone();
    }
    d.services.extend(info.services.iter().cloned());
    if !info.services.is_empty() {
        d.sources.insert("mdns".into());
    }
    before
        != (
            d.hostname.clone(),
            d.friendly_name.clone(),
            d.model.clone(),
            d.services.len(),
        )
}

/// Stores what a ping or TCP probe learned. Never "changes" the device in a
/// way that needs an immediate UI push; the periodic refresh shows it.
fn apply_reply(d: &mut Device, reply: Option<ping::Reply>) -> bool {
    if let Some(r) = reply {
        d.last_reply = now_ms();
        d.rtt_ms = Some((r.rtt_ms * 10.0).round() / 10.0);
        if r.ttl.is_some() {
            d.ttl = r.ttl;
        }
    }
    false
}

fn describe(d: &Device) -> String {
    d.label
        .clone()
        .or_else(|| d.friendly_name.clone())
        .or_else(|| d.hostname.clone())
        .or_else(|| d.vendor.as_ref().map(|v| format!("{v} device")))
        .unwrap_or_else(|| {
            if is_randomized_mac(&d.mac) {
                "A device with a private MAC address".into()
            } else {
                "An unknown device".into()
            }
        })
}

fn new_device_alert(d: &Device) -> AlertDraft {
    let name = describe(d);
    let privacy = if is_randomized_mac(&d.mac) {
        " It uses a randomized MAC address, which phones and laptops do for Wi-Fi privacy."
    } else {
        ""
    };
    AlertDraft {
        severity: Severity::Medium,
        kind: "new_device",
        key: d.mac.clone(),
        title: format!("New device joined: {name}"),
        detail: format!(
            "{name} ({}, MAC {}) appeared on your network for the first time.{privacy} If you don't recognize it, mark it trusted once identified or change your Wi-Fi password.",
            d.ip, d.mac
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_computers_own_claim_is_dropped() {
        let draft = AlertDraft {
            severity: Severity::High,
            kind: "arp_spoof",
            key: "192.168.0.5".into(),
            title: String::new(),
            detail: "An ARP request from ba:00:00:00:00:01 claims this computer's IP address 192.168.0.5 (normally 52:00:00:00:00:02).".into(),
        };
        assert!(claimed_by(&draft, "ba:00:00:00:00:01"), "our new private address");
        assert!(!claimed_by(&draft, "52:00:00:00:00:02"), "a real attacker must still alert");
    }

    #[test]
    fn a_similar_address_on_another_router_is_another_network() {
        let net = |gateway_mac: Option<&str>| NetInfo {
            interface: "en0".into(),
            ip: Ipv4Addr::new(192, 168, 1, 23),
            prefix: 24,
            mac: Some("02:00:00:00:00:01".into()),
            gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
            gateway_mac: gateway_mac.map(String::from),
            local_ips: vec![],
            dns_servers: vec![],
            lease: None,
        };
        let home = net(Some("02:00:00:00:00:aa"));
        assert!(same_network(&home, &home) && same_network(&home, &net(None)));
        assert!(!same_network(&home, &net(Some("02:00:00:00:00:bb"))));
        assert!(!same_network(&home, &NetInfo { interface: "utun3".into(), ..home.clone() }));
    }

    #[test]
    fn details_heard_before_a_device_is_known_expire() {
        let ip = Ipv4Addr::new(192, 168, 0, 50);
        let info = |h: &str| MdnsInfo { ip: Some(ip), hostname: Some(h.into()), ..Default::default() };
        let mut p = PendingMdns::default();
        p.park(ip, info("old-tv"), 0);
        assert_eq!(p.take(ip, 1_000).unwrap().hostname.as_deref(), Some("old-tv"));
        assert!(p.take(ip, 1_000).is_none(), "used once");
        // The old TV left; another device gets the address an hour later.
        p.park(ip, info("old-tv"), 0);
        assert!(p.take(ip, 3_600_000).is_none());
        // Announcements from the newcomer don't mix with the expired ones.
        p.park(ip, info("old-tv"), 0);
        p.park(ip, info("new-phone"), 3_600_000);
        assert_eq!(p.take(ip, 3_601_000).unwrap().hostname.as_deref(), Some("new-phone"));
    }

    #[test]
    fn capture_comes_back_after_a_vpn_but_not_when_it_needs_the_user() {
        let m = String::new;
        let tunnel = CaptureStatus::Unavailable { message: m(), this_network: true };
        let no_npcap = CaptureStatus::Unavailable { message: m(), this_network: false };
        for s in [&tunnel, &CaptureStatus::Error { message: m() }, &CaptureStatus::Running { interface: m() }] {
            assert!(wanted_on_new_network(s), "{s:?}");
        }
        for s in [&no_npcap, &CaptureStatus::Stopped, &CaptureStatus::NeedsPermission { message: m() }] {
            assert!(!wanted_on_new_network(s), "{s:?}");
        }
        // While the VPN stays on, nothing keeps trying.
        let mut r = CaptureRetry::default();
        assert!((0..100).all(|i| !r.due(&tunnel, i * 10_000)));
        // The window sees the same fields as before.
        assert_eq!(serde_json::to_value(&tunnel).unwrap(), serde_json::json!({"state": "unavailable", "message": ""}));
    }

    #[test]
    fn a_new_ipv6_address_is_followed_without_a_restart() {
        let net = |ip: &str, more: &[&str]| NetInfo {
            interface: "en0".into(),
            ip: ip.parse().unwrap(),
            prefix: 24,
            mac: None,
            gateway_ip: None,
            gateway_mac: None,
            local_ips: std::iter::once(ip).chain(more.iter().copied()).map(|a| a.parse().unwrap()).collect(),
            dns_servers: vec![],
            lease: None,
        };
        let was = net("192.168.0.5", &["2001:db8::a", "2001:db8::b"]);
        assert!(!addresses_changed(&was, &net("192.168.0.5", &["2001:db8::b", "2001:db8::a"])), "order doesn't matter");
        let now = net("192.168.0.5", &["2001:db8::b", "2001:db8::c"]);
        assert!(addresses_changed(&was, &now) && !net_changed(&was, &now));
        assert!(current_ips(&now, was.ip).unwrap().contains(&"2001:db8::c".parse::<IpAddr>().unwrap()));
        assert_eq!(current_ips(&net("10.0.0.5", &[]), was.ip), None, "another network");
    }

    #[test]
    fn capture_restarts_after_errors_with_longer_waits() {
        let err = CaptureStatus::Error { message: "down".into() };
        let run = CaptureStatus::Running { interface: "en0".into() };
        let mut r = CaptureRetry::default();
        let mut attempts = Vec::new();
        for t in (0..1_000_000).step_by(10_000) {
            if r.due(&err, t) {
                attempts.push(t / 1000);
            }
        }
        assert_eq!(attempts[..4], [10, 40, 90, 180]);
        assert!(attempts.windows(2).all(|w| w[1] - w[0] <= 310), "{attempts:?}");
        // A minute of healthy capture starts the waits over.
        assert!(!r.due(&run, 2_000_000) && !r.due(&run, 2_060_000));
        assert!(!r.due(&err, 2_070_000));
        assert!(r.due(&err, 2_080_000));
        // Never for missing permission, or when the user stopped it.
        for s in [CaptureStatus::Stopped, CaptureStatus::NeedsPermission { message: String::new() }] {
            assert!((0..100).all(|i| !r.due(&s, 3_000_000 + i * 10_000)));
        }
    }

    #[test]
    fn identity_change_flags_trusted_devices_whose_fingerprint_changes() {
        let mut d = Device {
            mac: "aa:bb:cc:00:00:01".into(),
            label: Some("Lounge PC".into()),
            trusted: true,
            dhcp_vendor: Some("MSFT 5.0".into()),
            dhcp_params: Some("1,3,6,15,31,33".into()),
            ..Default::default()
        };
        // First fingerprint or the same one again: nothing to say.
        assert!(identity_change(&d, Some("MSFT 5.0"), Some("1,3,6,15,31,33")).is_none());
        let a = identity_change(&d, Some("android-dhcp-14"), Some("1,3,6,15,26,28")).unwrap();
        assert_eq!(a.kind, "identity_change");
        assert!(matches!(a.severity, Severity::Medium));
        assert!(a.title.contains("Lounge PC"));
        let a = identity_change(&d, Some("MSFT 5.0"), Some("1,3,6,15,31,33,43")).unwrap();
        assert!(matches!(a.severity, Severity::Low));
        d.trusted = false;
        assert!(identity_change(&d, Some("android-dhcp-14"), None).is_none());
        let fresh = Device { trusted: true, ..Default::default() };
        assert!(identity_change(&fresh, Some("MSFT 5.0"), Some("1,3")).is_none());
    }
}
