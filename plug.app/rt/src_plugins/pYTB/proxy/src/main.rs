// pytb proxy cli and detached mitm daemon controller

mod assets;
mod ca;
mod http;
mod mitm;
mod sanitizer;
mod setup;

use assets::{export_browser_kit, PytbConfig};
use ca::CaAuthority;
use mitm::{run_proxy_server, ProxyState};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

fn cmd_serve(data_dir: &Path) -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = load_config(data_dir);
    let port = cfg.proxy_port;
    let ca_dir = data_dir.join("ca");
    let ca = Arc::new(CaAuthority::load_or_create(&ca_dir)?);
    let _ = export_browser_kit(&data_dir.join("kit"), &cfg);

    let pid_path = data_dir.join("proxy.pid");
    let _ = fs::write(&pid_path, std::process::id().to_string());

    let state = ProxyState::new(ca, cfg);
    run_proxy_server(state, port)
}

fn cmd_start(data_dir: &Path) -> Result<(), String> {
    let cfg = load_config(data_dir);
    if setup::check_daemon_alive(cfg.proxy_port).is_some() {
        println!(
            "[OK] pYTB proxy daemon already running on 127.0.0.1:{}",
            cfg.proxy_port
        );
        return Ok(());
    }

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.arg("serve")
        .env("PYTB_DATA_DIR", data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    cmd.creation_flags(DETACHED_FLAGS);

    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn pYTB proxy daemon failed: {}", e))?;
    let _ = fs::write(data_dir.join("proxy.pid"), child.id().to_string());

    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(100));
        if setup::check_daemon_alive(cfg.proxy_port).is_some() {
            println!(
                "[OK] pYTB proxy daemon started (PID {}, port {}).",
                child.id(),
                cfg.proxy_port
            );
            return Ok(());
        }
    }
    Err(format!(
        "pYTB proxy spawned (PID {}) but port {} did not become ready within 3s",
        child.id(),
        cfg.proxy_port
    ))
}

fn cmd_stop(data_dir: &Path) -> Result<(), String> {
    let pid_path = data_dir.join("proxy.pid");
    if !pid_path.exists() {
        println!("[INFO] No proxy.pid found.");
        return Ok(());
    }
    let pid_str = fs::read_to_string(&pid_path).unwrap_or_default().trim().to_string();
    if !pid_str.is_empty() {
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid_str, "/T", "/F"])
                .creation_flags(0x08000000)
                .status();
        }
        #[cfg(not(windows))]
        {
            let _ = Command::new("kill").args(["-TERM", &pid_str]).status();
        }
    }
    let _ = fs::remove_file(&pid_path);
    println!("[OK] Stopped pYTB proxy daemon (PID {}).", pid_str);
    Ok(())
}

fn cmd_status(data_dir: &Path) -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = load_config(data_dir);
    let ca = CaAuthority::load_or_create(&data_dir.join("ca"))?;
    let (ca_trusted, ca_msg) = setup::ca_status(&ca);
    let pac_status = setup::proxy_status(cfg.proxy_port);
    let stats_opt = setup::check_daemon_alive(cfg.proxy_port);

    println!("=== pYTB-adblock ENGINE STATUS ===");
    println!("Enabled      : {}", cfg.enabled);
    println!("Mode         : {}", cfg.mode);
    println!("Daemon       : {}", if stats_opt.is_some() { format!("RUNNING (127.0.0.1:{})", cfg.proxy_port) } else { "STOPPED".to_string() });
    println!("Root CA      : {} [{}]", if ca_trusted { "TRUSTED" } else { "UNTRUSTED" }, ca_msg);
    println!("CA SHA-256   : {}", &ca.fingerprint_sha256_hex()[..32]);
    println!("System PAC   : {}", pac_status);
    println!("SponsorBlock : {} ({} categories)", cfg.sponsorblock_enabled, cfg.sponsorblock_categories.len());
    println!("SSAI Scrub   : {} | Decoy Spoof: {} | Embed Fallback: {}", cfg.sabr_ssai_scrub, cfg.decoy_telemetry_spoof, cfg.embed_fallback_on_lock);
    println!("Whitelist    : {:?}", cfg.whitelist_channels);
    println!("Kit Dir      : {}", data_dir.join("kit").display());
    if let Some(stats_json) = stats_opt {
        println!("Live Stats   : {}", stats_json.replace('\n', " "));
    }
    Ok(())
}

fn cmd_doctor(data_dir: &Path) -> Result<(), String> {
    cmd_status(data_dir)?;
    let cfg = load_config(data_dir);
    let browsers = setup::detect_installed_browsers();
    println!("=== DETECTED BROWSERS ===");
    if browsers.is_empty() {
        println!("(none detected on standard system paths)");
    } else {
        for b in browsers {
            println!("  - {}", b);
        }
    }
    println!("=== QUICK BROWSER ENDPOINTS ===");
    println!("  PAC URL    : http://127.0.0.1:{}/proxy.pac", cfg.proxy_port);
    println!("  Root CA    : http://127.0.0.1:{}/ca.crt", cfg.proxy_port);
    println!("  Userscript : http://127.0.0.1:{}/pYTB-adblock.user.js", cfg.proxy_port);
    println!("  MV3 Folder : {}", data_dir.join("kit").join("ext").display());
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
    println!("[OK] Updated config.json & regenerated browser kit.");
    if setup::check_daemon_alive(cfg.proxy_port).is_some() {
        let _ = cmd_stop(data_dir);
        let _ = cmd_start(data_dir);
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let data_dir = resolve_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");

    let res: Result<(), String> = match sub {
        "serve" => cmd_serve(&data_dir),
        "start" => cmd_start(&data_dir),
        "stop" => cmd_stop(&data_dir),
        "restart" => cmd_stop(&data_dir).and_then(|_| cmd_start(&data_dir)),
        "status" => cmd_status(&data_dir),
        "doctor" => cmd_doctor(&data_dir),
        "setup" => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let cfg = load_config(&data_dir);
            let ca = CaAuthority::load_or_create(&data_dir.join("ca"));
            match ca {
                Ok(auth) => {
                    match setup::ca_install(&data_dir.join("ca"), &auth) {
                        Ok(msg) => println!("[CA] {}", msg),
                        Err(e) => eprintln!("[CA-WARN] {}", e),
                    }
                    if let Err(e) = export_browser_kit(&data_dir.join("kit"), &cfg) {
                        eprintln!("[KIT-WARN] {}", e);
                    } else {
                        println!("[KIT] Exported MV3 & Userscript to {}", data_dir.join("kit").display());
                    }
                    cmd_start(&data_dir).and_then(|_| {
                        let msg = setup::proxy_on(cfg.proxy_port)?;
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
                println!("[PAC] {}", m);
            }
            cmd_stop(&data_dir)
        }
        "ca-install" => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            CaAuthority::load_or_create(&data_dir.join("ca"))
                .and_then(|ca| setup::ca_install(&data_dir.join("ca"), &ca))
                .map(|m| println!("[CA] {}", m))
        }
        "ca-uninstall" => setup::ca_uninstall().map(|m| println!("[CA] {}", m)),
        "ca-status" => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            CaAuthority::load_or_create(&data_dir.join("ca")).map(|ca| {
                let (ok, msg) = setup::ca_status(&ca);
                println!("Root CA: {} ({})", if ok { "TRUSTED" } else { "UNTRUSTED" }, msg);
            })
        }
        "proxy-on" => {
            let cfg = load_config(&data_dir);
            setup::proxy_on(cfg.proxy_port).map(|m| println!("[PAC] {}", m))
        }
        "proxy-off" => setup::proxy_off().map(|m| println!("[PAC] {}", m)),
        "export-kit" => {
            let cfg = load_config(&data_dir);
            let out_dir = args
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join("kit"));
            export_browser_kit(&out_dir, &cfg).map(|_| {
                println!("[KIT] Exported MV3 ext & Userscript to {}", out_dir.display());
            })
        }
        "config" => cmd_config(&data_dir, &args[1..]),
        _ => {
            println!("Usage: proxy <setup|off|start|stop|restart|serve|status|doctor|ca-install|ca-uninstall|ca-status|proxy-on|proxy-off|export-kit|config>");
            Ok(())
        }
    };

    if let Err(e) = res {
        eprintln!("[ERROR] {}", e);
        std::process::exit(1);
    }
}
