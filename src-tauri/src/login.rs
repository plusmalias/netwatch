//! "Open at login": starts NetWatch quietly (with `--hidden`) in the menu bar
//! or tray. macOS gets a Launch Agent (written by the autostart plugin),
//! Windows a `Run` registry value and Linux an autostart `.desktop` file. The
//! last two are written here because the plugin doesn't quote paths with
//! spaces. Only an app that stays where it is does this: dev builds and
//! temporary copies never register or remove anything.

use serde::Serialize;
use std::path::{Path, PathBuf};
use tauri::AppHandle;

/// Why this copy of NetWatch can't open at login.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Blocked {
    /// A development build, or a program run from its build folder.
    Dev,
    /// Running from a place that is gone after a restart.
    Temporary,
}

/// What Settings shows about the login item.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct LoginStatus {
    /// This copy can't be registered at all, so the switch does nothing.
    pub blocked: bool,
    /// What the user should know, if the setting isn't in effect.
    pub note: Option<String>,
}

/// Whether `exe` is the executable of an app bundle that stays where it is.
/// Apps run from a quarantined download are copied to a random read-only
/// path first (App Translocation), which would make a dead login item.
#[cfg(any(target_os = "macos", test))]
fn mac_target(exe: &Path) -> Result<PathBuf, Blocked> {
    let path = exe.to_string_lossy();
    if path.contains("/AppTranslocation/") {
        Err(Blocked::Temporary)
    } else if path.contains(".app/Contents/MacOS/") {
        Ok(exe.to_path_buf())
    } else {
        Err(Blocked::Dev)
    }
}

/// Whether `exe` sits in a cargo build folder: `target/release`, or
/// `target/<system>/release` for a cross build.
#[cfg(any(not(target_os = "macos"), test))]
fn in_build_folder(exe: &Path) -> bool {
    let path = exe.to_string_lossy();
    let mut dirs = path.rsplit(['/', '\\']).skip(1);
    matches!(dirs.next(), Some("release" | "debug")) && dirs.take(2).any(|d| d == "target")
}

#[cfg(any(windows, test))]
fn windows_target(exe: &Path) -> Result<PathBuf, Blocked> {
    if in_build_folder(exe) { Err(Blocked::Dev) } else { Ok(exe.to_path_buf()) }
}

/// The program to start on Linux. An AppImage runs from a temporary mount, so
/// its own file (`$APPIMAGE`) has to be started instead. Those variables are
/// also inherited by programs started from another AppImage, so they count
/// only if this program is inside that AppImage's folder (`$APPDIR`).
#[cfg(any(target_os = "linux", test))]
fn linux_target(exe: &Path, appdir: Option<&Path>, appimage: Option<&Path>) -> Result<PathBuf, Blocked> {
    if appdir.is_some_and(|d| d.is_absolute() && exe.starts_with(d)) {
        if let Some(image) = appimage.filter(|p| p.is_absolute()) {
            return Ok(image.to_path_buf());
        }
    }
    let path = exe.to_string_lossy();
    if path.contains("/.mount_") || path.contains("/appimage_extracted_") {
        return Err(Blocked::Temporary);
    }
    if in_build_folder(exe) {
        return Err(Blocked::Dev);
    }
    // What Linux reports once an update has replaced the running program.
    Ok(path.strip_suffix(" (deleted)").map_or_else(|| exe.to_path_buf(), PathBuf::from))
}

/// The program the login item should start, if this process may manage one.
fn target() -> Result<PathBuf, Blocked> {
    if cfg!(debug_assertions) {
        return Err(Blocked::Dev);
    }
    let exe = std::env::current_exe().map_err(|_| Blocked::Temporary)?;
    #[cfg(target_os = "macos")]
    return mac_target(&exe);
    #[cfg(windows)]
    return windows_target(&exe);
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let var = |name| std::env::var_os(name).map(PathBuf::from);
        linux_target(&exe, var("APPDIR").as_deref(), var("APPIMAGE").as_deref())
    }
}

/// Makes the login item match the setting. Turning it on re-registers it when
/// needed, so it follows the app if it was moved; turning it off removes it.
pub fn apply(app: &AppHandle, on: bool) {
    let Ok(program) = target() else { return };
    let result = if on { system::enable(app, &program) } else { system::disable(app) };
    if let Err(e) = result {
        eprintln!("login item: {e}");
    }
}

/// How the login item is doing, given the setting.
pub fn status(app: &AppHandle, on: bool) -> LoginStatus {
    match target() {
        Err(why) => LoginStatus { blocked: true, note: Some(blocked_note(why).into()) },
        Ok(program) => LoginStatus { blocked: false, note: if on { system::problem(app, &program) } else { None } },
    }
}

fn blocked_note(why: Blocked) -> &'static str {
    match why {
        Blocked::Dev => "Not available in this copy: only the installed app can open at login.",
        Blocked::Temporary if cfg!(target_os = "macos") => {
            "Not available yet: macOS is running NetWatch from a temporary copy. Move it to the Applications folder and open it from there."
        }
        Blocked::Temporary => "Not available in this copy: NetWatch is running from a temporary folder, which is gone after a restart.",
    }
}

const NOT_ADDED: &str = "NetWatch couldn't add itself to your login items. Switch this off and on to try again.";

/// An existing login item.
#[cfg(any(not(target_os = "macos"), test))]
#[derive(Clone, Debug, PartialEq)]
enum Entry {
    Missing,
    /// The user switched it off in the system's own startup settings.
    Disabled,
    /// Starts this command.
    Runs(String),
}

/// Whether to write the entry. One the user switched off in the system's
/// settings stays off until they use NetWatch's switch, which removes it.
#[cfg(any(not(target_os = "macos"), test))]
fn needs_write(entry: &Entry, command: &str) -> bool {
    match entry {
        Entry::Missing => true,
        Entry::Disabled => false,
        Entry::Runs(c) => c != command,
    }
}

#[cfg(any(not(target_os = "macos"), test))]
fn entry_problem(entry: &Entry, command: &str) -> Option<String> {
    match entry {
        Entry::Disabled if cfg!(windows) => {
            Some("Switched off in Task Manager → Startup apps. Turn it on there, or switch this off and on.".into())
        }
        Entry::Disabled => Some("Switched off in your desktop's startup settings. Turn it on there, or switch this off and on.".into()),
        e if needs_write(e, command) => Some(NOT_ADDED.into()),
        _ => None,
    }
}

// ---------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
mod system {
    use super::*;
    use tauri::Manager;
    use tauri_plugin_autostart::AutoLaunchManager;

    pub fn enable(app: &AppHandle, program: &Path) -> Result<(), String> {
        let Some(manager) = app.try_state::<AutoLaunchManager>() else { return Ok(()) };
        // Rewriting an unchanged Launch Agent can make macOS announce a new
        // background item on every launch, so only write it when it's missing
        // or points at an old copy of the app.
        if manager.is_enabled().unwrap_or(false) && registered(program) {
            return Ok(());
        }
        manager.enable().map_err(|e| e.to_string())
    }

    pub fn disable(app: &AppHandle) -> Result<(), String> {
        let Some(manager) = app.try_state::<AutoLaunchManager>() else { return Ok(()) };
        manager.disable().map_err(|e| e.to_string())
    }

    pub fn problem(app: &AppHandle, _program: &Path) -> Option<String> {
        let added = app.try_state::<AutoLaunchManager>().is_some_and(|m| m.is_enabled().unwrap_or(false));
        (!added).then(|| NOT_ADDED.into())
    }

    /// Whether a Launch Agent already starts this very executable.
    fn registered(exe: &Path) -> bool {
        let Some(home) = std::env::var_os("HOME") else { return false };
        let exe = exe.to_string_lossy().into_owned();
        let dir = Path::new(&home).join("Library/LaunchAgents");
        std::fs::read_dir(dir).into_iter().flatten().flatten().any(|e| {
            e.path().extension().is_some_and(|x| x == "plist")
                && std::fs::read_to_string(e.path()).is_ok_and(|t| t.contains(&exe))
        })
    }
}

// ---------------------------------------------------------------- Windows

/// The `Run` value. Quoted, because Windows otherwise tries `C:\Program.exe`
/// for a path in `C:\Program Files`.
#[cfg(any(windows, test))]
fn run_command(program: &Path) -> String {
    format!("\"{}\" --hidden", program.display())
}

/// `run` is the `Run` value; `approved` is what Task Manager keeps about it:
/// an odd first byte means the user switched it off.
#[cfg(any(windows, test))]
fn run_entry(run: Option<String>, approved: Option<&[u8]>) -> Entry {
    match run {
        None => Entry::Missing,
        Some(_) if approved.and_then(|b| b.first()).is_some_and(|b| b & 1 == 1) => Entry::Disabled,
        Some(command) => Entry::Runs(command),
    }
}

#[cfg(windows)]
mod system {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_BINARY, RRF_RT_REG_SZ,
    };

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    /// The uninstaller removes the value with the product's name, and the
    /// startup-items check skips it.
    const NAME: &str = "NetWatch";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// The start of a value of the current user's registry, as raw bytes.
    fn read(key: &str, kind: u32) -> Option<Vec<u8>> {
        // Long enough for any path Windows accepts; u16 keeps text aligned.
        let mut buf = vec![0u16; 33_000];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: the names are NUL-terminated and `len` is the buffer's size in bytes.
        let r = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                wide(key).as_ptr(),
                wide(NAME).as_ptr(),
                kind,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        (r == ERROR_SUCCESS).then(|| buf.iter().flat_map(|u| u.to_le_bytes()).take(len as usize).collect())
    }

    fn remove(key: &str) -> Result<(), String> {
        // SAFETY: both names are NUL-terminated and outlive the call.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(NAME).as_ptr()) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
            e => Err(std::io::Error::from_raw_os_error(e as i32).to_string()),
        }
    }

    fn entry() -> Entry {
        let run = read(RUN, RRF_RT_REG_SZ).map(|b| {
            let text: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
            String::from_utf16_lossy(&text)
        });
        run_entry(run, read(APPROVED, RRF_RT_REG_BINARY).as_deref())
    }

    pub fn enable(_app: &AppHandle, program: &Path) -> Result<(), String> {
        let command = run_command(program);
        let entry = entry();
        if !needs_write(&entry, &command) {
            return Ok(());
        }
        // Task Manager's "off" can outlive the entry it was about.
        if entry == Entry::Missing {
            remove(APPROVED)?;
        }
        let data = wide(&command);
        // SAFETY: the names and the data are NUL-terminated, and the size is the data's in bytes.
        let r = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                wide(RUN).as_ptr(),
                wide(NAME).as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
        if r == ERROR_SUCCESS { Ok(()) } else { Err(std::io::Error::from_raw_os_error(r as i32).to_string()) }
    }

    pub fn disable(_app: &AppHandle) -> Result<(), String> {
        remove(RUN)?;
        remove(APPROVED)
    }

    pub fn problem(_app: &AppHandle, program: &Path) -> Option<String> {
        entry_problem(&entry(), &run_command(program))
    }
}

// ---------------------------------------------------------------- Linux

/// The `Exec` value: the path in quotes, escaped first for the quotes and then
/// as desktop-file text, with `%` doubled because it starts a field code.
#[cfg(any(target_os = "linux", test))]
fn exec_command(program: &Path) -> String {
    let mut quoted = String::new();
    for c in program.to_string_lossy().chars() {
        match c {
            '\\' => quoted.push_str(r"\\\\"),
            '"' | '`' | '$' => {
                quoted.push_str(r"\\");
                quoted.push(c);
            }
            '%' => quoted.push_str("%%"),
            '\n' => quoted.push_str(r"\n"),
            c => quoted.push(c),
        }
    }
    format!("\"{quoted}\" --hidden")
}

#[cfg(any(target_os = "linux", test))]
fn desktop_file(command: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=NetWatch\nComment=Home network monitor\nExec={command}\nTerminal=false\nStartupNotify=false\n"
    )
}

/// Desktops switch an entry off by adding one of two keys to it.
#[cfg(any(target_os = "linux", test))]
fn desktop_entry(text: Option<&str>) -> Entry {
    let mut exec = None;
    for (key, value) in text.unwrap_or("").lines().filter_map(|l| l.split_once('=')) {
        match (key.trim(), value.trim()) {
            ("Hidden", "true") | ("X-GNOME-Autostart-enabled", "false") => return Entry::Disabled,
            ("Exec", v) if exec.is_none() => exec = Some(v.to_string()),
            _ => {}
        }
    }
    exec.map_or(Entry::Missing, Entry::Runs)
}

/// Writes, reads and removes the entry in one autostart folder.
#[cfg(any(target_os = "linux", test))]
mod autostart {
    use super::*;

    /// The startup-items check skips this name.
    const FILE: &str = "NetWatch.desktop";

    pub fn entry(dir: &Path) -> Entry {
        desktop_entry(std::fs::read_to_string(dir.join(FILE)).ok().as_deref())
    }

    pub fn enable(dir: &Path, program: &Path) -> Result<(), String> {
        let command = exec_command(program);
        if !needs_write(&entry(dir), &command) {
            return Ok(());
        }
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(FILE), desktop_file(&command)).map_err(|e| e.to_string())
    }

    pub fn disable(dir: &Path) -> Result<(), String> {
        match std::fs::remove_file(dir.join(FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod system {
    use super::*;

    fn dir() -> Result<PathBuf, String> {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|c| c.join("autostart"))
            .ok_or_else(|| "no home folder".into())
    }

    pub fn enable(_app: &AppHandle, program: &Path) -> Result<(), String> {
        autostart::enable(&dir()?, program)
    }

    pub fn disable(_app: &AppHandle) -> Result<(), String> {
        autostart::disable(&dir()?)
    }

    pub fn problem(_app: &AppHandle, program: &Path) -> Option<String> {
        let entry = dir().map_or(Entry::Missing, |d| autostart::entry(&d));
        entry_problem(&entry, &exec_command(program))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_stable_app_bundle_counts() {
        let ok = |p: &str| mac_target(Path::new(p)).is_ok();
        assert!(ok("/Users/me/Desktop/NetWatch.app/Contents/MacOS/netwatch"));
        assert!(ok("/Applications/NetWatch.app/Contents/MacOS/netwatch"));
        assert!(!ok("/Users/me/Projects/netwatch/src-tauri/target/debug/netwatch"));
        assert!(!ok("/Users/me/Projects/netwatch/src-tauri/target/release/netwatch"));
        assert_eq!(
            mac_target(Path::new("/private/var/folders/x/AppTranslocation/ABC/d/NetWatch.app/Contents/MacOS/netwatch")),
            Err(Blocked::Temporary)
        );
    }

    #[test]
    fn debug_builds_never_manage_the_login_item() {
        if cfg!(debug_assertions) {
            assert_eq!(target(), Err(Blocked::Dev));
        }
    }

    #[test]
    fn an_installed_windows_app_counts_but_a_build_folder_does_not() {
        for p in [r"C:\Program Files\NetWatch\netwatch.exe", r"C:\Users\Ann Lee\AppData\Local\NetWatch\netwatch.exe", r"D:\target\NetWatch\netwatch.exe"] {
            assert_eq!(windows_target(Path::new(p)), Ok(PathBuf::from(p)));
        }
        for p in [r"C:\src\netwatch\src-tauri\target\release\netwatch.exe", r"C:\src\target\x86_64-pc-windows-msvc\release\netwatch.exe"] {
            assert_eq!(windows_target(Path::new(p)), Err(Blocked::Dev));
        }
    }

    // Windows doesn't call a path like /usr/bin complete.
    #[cfg(unix)]
    #[test]
    fn linux_starts_the_installed_program_or_the_appimage_file() {
        let t = |exe: &str, dir: Option<&str>, image: Option<&str>| linux_target(Path::new(exe), dir.map(Path::new), image.map(Path::new));
        assert_eq!(t("/usr/bin/netwatch", None, None), Ok("/usr/bin/netwatch".into()));
        assert_eq!(t("/usr/bin/netwatch (deleted)", None, None), Ok("/usr/bin/netwatch".into()));
        let mount = "/tmp/.mount_NetWaAbC123";
        let image = "/home/me/My Apps/NetWatch.AppImage";
        assert_eq!(t(&format!("{mount}/usr/bin/netwatch"), Some(mount), Some(image)), Ok(image.into()));
        // Started from a terminal that is itself an AppImage.
        assert_eq!(t("/usr/bin/netwatch", Some("/tmp/.mount_TermXyZ"), Some("/home/me/Term.AppImage")), Ok("/usr/bin/netwatch".into()));
        // Inside a mount, but nothing says which file it came from.
        assert_eq!(t(&format!("{mount}/usr/bin/netwatch"), None, None), Err(Blocked::Temporary));
        assert_eq!(t("/home/me/netwatch/src-tauri/target/release/netwatch", None, None), Err(Blocked::Dev));
    }

    #[test]
    fn quotes_paths_with_spaces_and_symbols() {
        assert_eq!(run_command(Path::new(r"C:\Program Files\NetWatch\netwatch.exe")), r#""C:\Program Files\NetWatch\netwatch.exe" --hidden"#);
        assert_eq!(exec_command(Path::new("/home/me/My Apps/NetWatch.AppImage")), r#""/home/me/My Apps/NetWatch.AppImage" --hidden"#);
        assert_eq!(exec_command(Path::new(r#"/a/50%/$x`"\y"#)), r#""/a/50%%/\\$x\\`\\"\\\\y" --hidden"#);
    }

    #[test]
    fn reads_the_windows_entry_and_task_managers_switch() {
        let cmd = || Some("x".to_string());
        assert_eq!(run_entry(None, Some(&[3])), Entry::Missing);
        assert_eq!(run_entry(cmd(), None), Entry::Runs("x".into()));
        assert_eq!(run_entry(cmd(), Some(&[2, 0, 0, 0])), Entry::Runs("x".into()));
        assert_eq!(run_entry(cmd(), Some(&[3, 0, 0, 0, 9, 9])), Entry::Disabled);
    }

    #[test]
    fn writes_only_what_is_missing_or_old() {
        assert!(needs_write(&Entry::Missing, "a"));
        assert!(needs_write(&Entry::Runs("old".into()), "a"));
        assert!(!needs_write(&Entry::Runs("a".into()), "a"));
        assert!(!needs_write(&Entry::Disabled, "a"));
        assert_eq!(entry_problem(&Entry::Runs("a".into()), "a"), None);
        assert_eq!(entry_problem(&Entry::Missing, "a").as_deref(), Some(NOT_ADDED));
        assert!(entry_problem(&Entry::Disabled, "a").unwrap().starts_with("Switched off in"));
    }

    #[test]
    fn keeps_a_linux_autostart_entry_up_to_date() {
        let dir = std::env::temp_dir().join(format!("netwatch-login-{}", std::process::id())).join("autostart");
        let (old, new) = (Path::new("/home/me/My Apps/NetWatch 1.AppImage"), Path::new("/home/me/My Apps/NetWatch 2.AppImage"));
        autostart::disable(&dir).unwrap();
        assert_eq!(autostart::entry(&dir), Entry::Missing);
        autostart::enable(&dir, old).unwrap();
        autostart::enable(&dir, new).unwrap();
        assert_eq!(autostart::entry(&dir), Entry::Runs(exec_command(new)));

        // Switched off by the desktop: left alone until NetWatch's own switch is used.
        let file = dir.join("NetWatch.desktop");
        let off = std::fs::read_to_string(&file).unwrap() + "Hidden=true\n";
        std::fs::write(&file, &off).unwrap();
        autostart::enable(&dir, old).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), off);
        autostart::disable(&dir).unwrap();
        autostart::enable(&dir, old).unwrap();
        assert_eq!(autostart::entry(&dir), Entry::Runs(exec_command(old)));
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }
}
