// pytb proxy cli and detached mitm daemon controller

mod assets;
mod ca;
mod history;
mod http;
mod mitm;
mod sanitizer;
mod setup;

use assets::{export_browser_kit, PytbConfig};
use ca::CaAuthority;
use history::HostWatchTarget;
use mitm::{run_proxy_server, ProxyState};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(not(windows))]
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const DETACHED_FLAGS: u32 = 0x08000000 | 0x00000008; // CREATE_NO_WINDOW | DETACHED_PROCESS

fn resolve_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("PYTB_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if cfg!(windows) {
        let mut sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        if sys_drive.ends_with(':') {
            sys_drive.push('\\');
        }
        PathBuf::from(sys_drive)
            .join(".plugxel")
            .join("data")
            .join("pYTB")
            .join("pYTB-adblock")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home)
            .join(".plugxel")
            .join("data")
            .join("pYTB")
            .join("pYTB-adblock")
    }
}

fn load_config(data_dir: &Path) -> PytbConfig {
    let cfg_path = data_dir.join("config.json");
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(parsed) = serde_json::from_str::<PytbConfig>(&raw) {
            return parsed;
        }
    }
    let def = PytbConfig::default();
    let _ = save_config(data_dir, &def);
    def
}

fn save_config(data_dir: &Path, cfg: &PytbConfig) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create data dir failed: {}", e))?;
    let cfg_path = data_dir.join("config.json");
    let raw = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(&cfg_path, raw.as_bytes()).map_err(|e| format!("write config.json failed: {}", e))
}

fn cmd_serve(data_dir: &Path, watch: Option<HostWatchTarget>) -> Result<(), String> {
    ca::ensure_crypto_provider();
    let cfg = load_config(data_dir);
    let port = cfg.proxy_port;
    let ca_dir = data_dir.join("ca");
    let ca = Arc::new(CaAuthority::load_or_create(&ca_dir)?);
    let _ = export_browser_kit(&data_dir.join("kit"), &cfg);

    let pid_path = data_dir.join("proxy.pid");
    let _ = fs::write(&pid_path, std::process::id().to_string());
    history::write_watch_meta(data_dir, watch);
    history::record_session_started(data_dir);
    history::append_event(
        data_dir,
        "INFO",
        "DAEMON_START",
        &format!("pYTB proxy listening on 127.0.0.1:{} (PID {})", port, std::process::id()),
        &watch
            .map(|w| format!("mode={} watch_pid={}", cfg.mode, w.pid))
            .unwrap_or_else(|| format!("mode={} watch=none", cfg.mode)),
    );

    let state = ProxyState::new(ca, cfg, Some(data_dir.to_path_buf()));
    history::spawn_host_exit_watchdog(data_dir.to_path_buf(), watch, Arc::clone(&state));
    run_proxy_server(state, port)
}

#[cfg(windows)]
fn spawn_detached_serve(
    exe: &Path,
    data_dir: &Path,
    watch: Option<HostWatchTarget>,
) -> Result<u32, String> {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    #[allow(non_snake_case)]
    struct StartupInfoW {
        cb: u32,
        lpReserved: *mut u16,
        lpDesktop: *mut u16,
        lpTitle: *mut u16,
        dwX: u32,
        dwY: u32,
        dwXSize: u32,
        dwYSize: u32,
        dwXCountChars: u32,
        dwYCountChars: u32,
        dwFillAttribute: u32,
        dwFlags: u32,
        wShowWindow: u16,
        cbReserved2: u16,
        lpReserved2: *mut u8,
        hStdInput: isize,
        hStdOutput: isize,
        hStdError: isize,
    }
    #[repr(C)]
    #[allow(non_snake_case)]
    struct ProcessInformation {
        hProcess: *mut std::ffi::c_void,
        hThread: *mut std::ffi::c_void,
        dwProcessId: u32,
        dwThreadId: u32,
    }
    extern "system" {
        fn CreateProcessW(
            lpApplicationName: *const u16,
            lpCommandLine: *mut u16,
            lpProcessAttributes: *const std::ffi::c_void,
            lpThreadAttributes: *const std::ffi::c_void,
            bInheritHandles: i32,
            dwCreationFlags: u32,
            lpEnvironment: *const std::ffi::c_void,
            lpCurrentDirectory: *const u16,
            lpStartupInfo: *const StartupInfoW,
            lpProcessInformation: *mut ProcessInformation,
        ) -> i32;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
    }

    let app_w: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let watch_args = match watch {
        Some(w) => format!(" --watch-pid {} --watch-ctime {}", w.pid, w.ctime),
        None => String::new(),
    };
    let cmd_str = format!(
        "\"{}\" serve --data-dir \"{}\"{}",
        exe.display(),
        data_dir.display(),
        watch_args
    );
    let mut cmd_w: Vec<u16> = std::ffi::OsStr::new(&cmd_str)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut si: StartupInfoW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<StartupInfoW>() as u32;
    si.dwFlags = 1; // STARTF_USESHOWWINDOW
    si.wShowWindow = 0; // SW_HIDE
    let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };

    // bInheritHandles=0 prevents daemon from keeping parent host_exec pipes open
    let ok = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            DETACHED_FLAGS,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CreateProcessW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    Ok(pi.dwProcessId)
}

const PROXY_BUILD_TAG: &str = "2026-12-09-watchdog-logs";

fn fetch_live_build_tag(port: u16) -> Option<String> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(250)));
    let req = format!(
        "GET /live.json HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    s.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    let (head, body) = resp.split_once("\r\n\r\n")?;
    if !head.lines().next().unwrap_or("").contains(" 200 ") {
        return None;
    }
    let v = serde_json::from_str::<serde_json::Value>(body.trim()).ok()?;
    v.get("build_tag").and_then(|x| x.as_str()).map(|x| x.to_string())
}

#[cfg(windows)]
fn find_listener_pid_on_port(port: u16) -> Option<u32> {
    let mut cmd = Command::new("netstat");
    cmd.args(["-ano", "-p", "tcp"]).creation_flags(0x08000000);
    let out = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let target_lo = format!("127.0.0.1:{}", port);
    let target_any = format!("0.0.0.0:{}", port);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5
            && parts[0].eq_ignore_ascii_case("TCP")
            && (parts[1] == target_lo || parts[1] == target_any)
            && parts[3].eq_ignore_ascii_case("LISTENING")
        {
            if let Ok(pid) = parts[4].parse::<u32>() {
                if pid > 0 && pid != std::process::id() {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn find_listener_pid_on_port(port: u16) -> Option<u32> {
    if let Ok(out) = Command::new("lsof")
        .args(["-t", "-i", &format!("TCP:127.0.0.1:{}", port), "-sTCP:LISTEN"])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                if pid > 0 && pid != std::process::id() {
                    return Some(pid);
                }
            }
        }
    }
    None
}

fn terminate_pid(pid: u32) -> bool {
    #[cfg(windows)]
    {
        Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .creation_flags(0x08000000)
            .status()
            .map_or(false, |s| s.success())
    }
    #[cfg(not(windows))]
    {
        Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .map_or(false, |s| s.success())
    }
}

fn cmd_start(data_dir: &Path, explicit_watch: Option<HostWatchTarget>) -> Result<(), String> {
    let watch = explicit_watch.or_else(history::detect_host_plugxel_target);
    let cfg = load_config(data_dir);
    if setup::check_daemon_alive(cfg.proxy_port).is_some() {
        let same_tag = fetch_live_build_tag(cfg.proxy_port).as_deref() == Some(PROXY_BUILD_TAG);
        let same_watch = watch.map(|w| w.pid) == history::read_watch_meta(data_dir).map(|w| w.pid);
        if same_tag && same_watch {
            println!(
                "[OK] pYTB proxy daemon already running on 127.0.0.1:{}",
                cfg.proxy_port
            );
            return Ok(());
        }
        println!(
            "[INFO] Replacing outdated/unwatched proxy daemon on 127.0.0.1:{}...",
            cfg.proxy_port
        );
        cmd_stop(data_dir)?;
        std::thread::sleep(Duration::from_millis(150));
    }

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let pid: u32 = {
        #[cfg(windows)]
        {
            spawn_detached_serve(&exe, data_dir, watch)?
        }
        #[cfg(not(windows))]
        {
            let mut cmd = Command::new(&exe);
            cmd.arg("serve")
                .arg("--data-dir")
                .arg(data_dir);
            if let Some(w) = watch {
                cmd.arg("--watch-pid")
                    .arg(w.pid.to_string())
                    .arg("--watch-ctime")
                    .arg(w.ctime.to_string());
            }
            cmd.env("PYTB_DATA_DIR", data_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = cmd
                .spawn()
                .map_err(|e| format!("spawn pYTB proxy daemon failed: {}", e))?;
            child.id()
        }
    };
    let _ = fs::write(data_dir.join("proxy.pid"), pid.to_string());

    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(100));
        if setup::check_daemon_alive(cfg.proxy_port).is_some() {
            println!(
                "[OK] pYTB proxy daemon started (PID {}, port {}).",
                pid, cfg.proxy_port
            );
            return Ok(());
        }
    }
    Err(format!(
        "pYTB proxy spawned (PID {}) but port {} did not become ready within 3s",
        pid, cfg.proxy_port
    ))
}

fn cmd_stop(data_dir: &Path) -> Result<(), String> {
    let cfg = load_config(data_dir);
    let pid_path = data_dir.join("proxy.pid");
    let mut stopped_any = false;
    if pid_path.exists() {
        let pid_str = fs::read_to_string(&pid_path).unwrap_or_default().trim().to_string();
        if let Ok(pid) = pid_str.parse::<u32>() {
            if terminate_pid(pid) {
                stopped_any = true;
                history::append_event(
                    data_dir,
                    "INFO",
                    "DAEMON_STOP",
                    &format!("Stopped pYTB proxy daemon (PID {})", pid),
                    "",
                );
                println!("[OK] Stopped pYTB proxy daemon (PID {}).", pid);
            }
        }
        let _ = fs::remove_file(&pid_path);
    }
    if setup::check_daemon_alive(cfg.proxy_port).is_some() {
        if let Some(pid) = find_listener_pid_on_port(cfg.proxy_port) {
            if terminate_pid(pid) {
                stopped_any = true;
                history::append_event(
                    data_dir,
                    "INFO",
                    "ORPHAN_STOP",
                    &format!("Stopped orphaned proxy daemon (PID {})", pid),
                    &format!("port={}", cfg.proxy_port),
                );
                println!("[OK] Stopped orphaned pYTB proxy daemon (PID {}).", pid);
            } else {
                return Err(format!(
                    "Failed to terminate orphaned proxy PID {} on port {} (elevation required).",
                    pid, cfg.proxy_port
                ));
            }
        }
    }
    history::write_watch_meta(data_dir, None);
    if !stopped_any {
        println!("[INFO] No running pYTB proxy daemon.");
    }
    Ok(())
}

fn cmd_status(data_dir: &Path) -> Result<(), String> {
    ca::ensure_crypto_provider();
    let cfg = load_config(data_dir);
    let ca = CaAuthority::load_or_create(&data_dir.join("ca"))?;
    let (ca_trusted, ca_msg) = setup::ca_status(&ca);
    let pac_status = setup::proxy_status(cfg.proxy_port);
    let stats_opt = setup::check_daemon_alive(cfg.proxy_port);

    let daemon_txt = if stats_opt.is_some() {
        format!("RUNNING  (127.0.0.1:{})", cfg.proxy_port)
    } else {
        "STOPPED".to_string()
    };
    let on_off = |b: bool| if b { "ON" } else { "OFF" };

    println!("pYTB-adblock v1.0.0 -- Engine Status");
    println!("------------------------------------------------------------");
    println!("  Engine       {} (mode: {})", if cfg.enabled { "ENABLED" } else { "PAUSED" }, cfg.mode);
    println!("  Daemon       {}", daemon_txt);
    println!("  Root CA      {} [{}]", if ca_trusted { "TRUSTED" } else { "UNTRUSTED" }, ca_msg);
    println!("  System PAC   {}", pac_status);
    println!("  SponsorBlock {} ({} categories)", on_off(cfg.sponsorblock_enabled), cfg.sponsorblock_categories.len());
    println!("  Protection   SSAI Scrub: {} | Decoy Spoof: {} | Embed: {}", on_off(cfg.sabr_ssai_scrub), on_off(cfg.decoy_telemetry_spoof), on_off(cfg.embed_fallback_on_lock));
    if !cfg.whitelist_channels.is_empty() {
        println!("  Whitelist    {}", cfg.whitelist_channels.join(", "));
    }
    if let Some(stats_raw) = stats_opt {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&stats_raw) {
            let g = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
            println!(
                "  Telemetry    Req: {} | Ads: {} | JSON: {} | HTML: {} | Decoy: {} | SB: {}",
                g("requests_total"),
                g("ads_stripped"),
                g("json_rewritten"),
                g("html_injected"),
                g("decoy_spoofed"),
                g("sponsor_skipped")
            );
        }
    }
    println!("  Kit Path     {}", data_dir.join("kit").display());
    println!("------------------------------------------------------------");
    Ok(())
}

fn cmd_doctor(data_dir: &Path) -> Result<(), String> {
    cmd_status(data_dir)?;
    let cfg = load_config(data_dir);
    let browsers = setup::detect_installed_browsers();
    println!("Detected Browsers");
    if browsers.is_empty() {
        println!("  (none detected on standard paths)");
    } else {
        for b in browsers {
            println!("  - {}", b);
        }
    }
    println!("Local Endpoints");
    println!("  PAC Script   http://127.0.0.1:{}/proxy.pac", cfg.proxy_port);
    println!("  Root CA      http://127.0.0.1:{}/ca.crt", cfg.proxy_port);
    println!("  Userscript   http://127.0.0.1:{}/pYTB-adblock.user.js", cfg.proxy_port);
    println!("  MV3 Folder   {}", data_dir.join("kit").join("ext").display());
    Ok(())
}

fn cmd_config(data_dir: &Path, args: &[String]) -> Result<(), String> {
    let mut cfg = load_config(data_dir);
    let sub = args.first().map(|s| s.as_str()).unwrap_or("show");
    match sub {
        "show" => {
            println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
            return Ok(());
        }
        "enable" => cfg.enabled = true,
        "disable" => cfg.enabled = false,
        "mode" => {
            let m = args.get(1).ok_or("usage: config mode <wire+js|hybrid|userscript|embed>")?;
            if !matches!(m.as_str(), "wire+js" | "hybrid" | "userscript" | "embed") {
                return Err("valid modes: wire+js, hybrid, userscript, embed".to_string());
            }
            cfg.mode = m.clone();
        }
        "sb" => {
            let flag = args.get(1).ok_or("usage: config sb <on|off|cats c1,c2>")?;
            match flag.as_str() {
                "on" => cfg.sponsorblock_enabled = true,
                "off" => cfg.sponsorblock_enabled = false,
                "cats" => {
                    let raw = args.get(2).ok_or("missing comma-separated categories")?;
                    cfg.sponsorblock_categories = raw
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                _ => return Err("usage: config sb <on|off|cats c1,c2>".to_string()),
            }
        }
        "sabr" => {
            let v = args.get(1).ok_or("usage: config sabr <on|off>")?;
            cfg.sabr_ssai_scrub = v == "on";
        }
        "spoof" => {
            let v = args.get(1).ok_or("usage: config spoof <on|off>")?;
            cfg.decoy_telemetry_spoof = v == "on";
        }
        "embed" => {
            let v = args.get(1).ok_or("usage: config embed <on|off>")?;
            cfg.embed_fallback_on_lock = v == "on";
        }
        "badge" => {
            let v = args.get(1).ok_or("usage: config badge <on|off>")?;
            cfg.show_badge = v == "on";
        }
        "whitelist-add" => {
            let ch = args.get(1).ok_or("usage: config whitelist-add <channel>")?;
            if !cfg.whitelist_channels.iter().any(|c| c.eq_ignore_ascii_case(ch)) {
                cfg.whitelist_channels.push(ch.clone());
            }
        }
        "whitelist-del" => {
            let ch = args.get(1).ok_or("usage: config whitelist-del <channel>")?;
            cfg.whitelist_channels.retain(|c| !c.eq_ignore_ascii_case(ch));
        }
        _ => return Err(format!("unknown config subcommand: {}", sub)),
    }
    save_config(data_dir, &cfg)?;
    let _ = export_browser_kit(&data_dir.join("kit"), &cfg);
    history::append_event(
        data_dir,
        "INFO",
        "CONFIG",
        &format!("Updated config ({})", args.join(" ")),
        &format!("mode={} sb={} sabr={} spoof={}", cfg.mode, cfg.sponsorblock_enabled, cfg.sabr_ssai_scrub, cfg.decoy_telemetry_spoof),
    );
    println!("[OK] Updated config.json & regenerated browser kit.");
    if setup::check_daemon_alive(cfg.proxy_port).is_some() {
        let _ = cmd_stop(data_dir);
        let _ = cmd_start(data_dir, None);
    }
    Ok(())
}

fn main() {
    let mut raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut override_dir: Option<PathBuf> = None;
    let mut watch_pid: Option<u32> = None;
    let mut watch_ctime: Option<u64> = None;
    let mut args = Vec::with_capacity(raw_args.len());
    let mut i = 0;
    while i < raw_args.len() {
        if raw_args[i] == "--data-dir" && i + 1 < raw_args.len() {
            override_dir = Some(PathBuf::from(&raw_args[i + 1]));
            i += 2;
        } else if raw_args[i] == "--watch-pid" && i + 1 < raw_args.len() {
            watch_pid = raw_args[i + 1].parse::<u32>().ok();
            i += 2;
        } else if raw_args[i] == "--watch-ctime" && i + 1 < raw_args.len() {
            watch_ctime = raw_args[i + 1].parse::<u64>().ok();
            i += 2;
        } else {
            args.push(std::mem::take(&mut raw_args[i]));
            i += 1;
        }
    }
    let explicit_watch = watch_pid.map(|pid| HostWatchTarget {
        pid,
        ctime: watch_ctime.unwrap_or_else(|| history::query_pid_ctime(pid)),
    });
    let data_dir = override_dir.unwrap_or_else(resolve_data_dir);
    let _ = fs::create_dir_all(&data_dir);
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");

    let res: Result<(), String> = match sub {
        "serve" => cmd_serve(&data_dir, explicit_watch),
        "start" => cmd_start(&data_dir, explicit_watch),
        "stop" => cmd_stop(&data_dir),
        "restart" => cmd_stop(&data_dir).and_then(|_| cmd_start(&data_dir, explicit_watch)),
        "status" => cmd_status(&data_dir),
        "doctor" => cmd_doctor(&data_dir),
        "logs" | "log" | "history" => history::cmd_logs(&data_dir, &args[1..]),
        "setup" => {
            ca::ensure_crypto_provider();
            let cfg = load_config(&data_dir);
            let ca = CaAuthority::load_or_create(&data_dir.join("ca"));
            match ca {
                Ok(auth) => {
                    match setup::ca_install(&data_dir.join("ca"), &auth) {
                        Ok(msg) => {
                            history::append_event(&data_dir, "INFO", "CA_INSTALL", "Root CA installed/verified", "");
                            println!("[CA] {}", msg);
                        }
                        Err(e) => {
                            history::append_event(&data_dir, "WARN", "CA_WARN", "Root CA install warning", &e);
                            eprintln!("[CA-WARN] {}", e);
                        }
                    }
                    if let Err(e) = export_browser_kit(&data_dir.join("kit"), &cfg) {
                        eprintln!("[KIT-WARN] {}", e);
                    } else {
                        println!("[KIT] Exported MV3 & Userscript to {}", data_dir.join("kit").display());
                    }
                    cmd_start(&data_dir, explicit_watch).and_then(|_| {
                        let msg = setup::proxy_on(cfg.proxy_port)?;
                        history::append_event(&data_dir, "INFO", "SETUP", "pYTB setup complete & PAC enabled", &format!("port={}", cfg.proxy_port));
                        println!("[PAC] {}", msg);
                        Ok(())
                    })
                }
                Err(e) => Err(e),
            }
        }
        "off" => {
            let pac_res = setup::proxy_off();
            if let Ok(m) = pac_res {
                history::append_event(&data_dir, "INFO", "PAC_OFF", "System PAC disabled", "");
                println!("[PAC] {}", m);
            }
            cmd_stop(&data_dir)
        }
        "ca-install" => {
            ca::ensure_crypto_provider();
            CaAuthority::load_or_create(&data_dir.join("ca"))
                .and_then(|ca| setup::ca_install(&data_dir.join("ca"), &ca))
                .map(|m| {
                    history::append_event(&data_dir, "INFO", "CA_INSTALL", "Manual CA install succeeded", "");
                    println!("[CA] {}", m);
                })
        }
        "ca-uninstall" => setup::ca_uninstall().map(|m| {
            history::append_event(&data_dir, "INFO", "CA_UNINSTALL", "Root CA removed", "");
            println!("[CA] {}", m);
        }),
        "ca-status" => {
            ca::ensure_crypto_provider();
            CaAuthority::load_or_create(&data_dir.join("ca")).map(|ca| {
                let (ok, msg) = setup::ca_status(&ca);
                println!("Root CA: {} ({})", if ok { "TRUSTED" } else { "UNTRUSTED" }, msg);
            })
        }
        "proxy-on" => {
            let cfg = load_config(&data_dir);
            setup::proxy_on(cfg.proxy_port).map(|m| {
                history::append_event(&data_dir, "INFO", "PAC_ON", "System PAC enabled", &format!("port={}", cfg.proxy_port));
                println!("[PAC] {}", m);
            })
        }
        "proxy-off" => setup::proxy_off().map(|m| {
            history::append_event(&data_dir, "INFO", "PAC_OFF", "System PAC disabled", "");
            println!("[PAC] {}", m);
        }),
        "export-kit" => {
            let cfg = load_config(&data_dir);
            let out_dir = args
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join("kit"));
            export_browser_kit(&out_dir, &cfg).map(|_| {
                history::append_event(&data_dir, "INFO", "KIT_EXPORT", "Exported browser kit", &out_dir.display().to_string());
                println!("[KIT] Exported MV3 ext & Userscript to {}", out_dir.display());
            })
        }
        "config" => cmd_config(&data_dir, &args[1..]),
        _ => {
            println!("Usage: proxy <setup|off|start|stop|restart|serve|status|doctor|logs|ca-install|ca-uninstall|ca-status|proxy-on|proxy-off|export-kit|config>");
            Ok(())
        }
    };

    if let Err(e) = res {
        history::append_event(&data_dir, "ERROR", &format!("CMD_{}", sub.to_ascii_uppercase()), "Command failed", &e);
        eprintln!("[ERROR] {}", e);
        std::process::exit(1);
    }
}
