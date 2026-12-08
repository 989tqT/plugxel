use std::fs;
use std::path::PathBuf;
use crate::ops::host::{
    get_minimize_to_tray, hide_to_tray, print_error, print_info,
    set_minimize_to_tray, show_from_tray,
};
use crate::ops::utils::{get_plugins_dir, safe_cstr_to_string, write_atomic};

fn tray_config_path() -> Option<PathBuf> {
    let plugs_dir = get_plugins_dir()?;
    let root = plugs_dir.parent()?;
    Some(root.join("tray.cfg"))
}

pub fn load_persisted_tray_setting() -> bool {
    if let Some(p) = tray_config_path() {
        if let Ok(raw) = fs::read_to_string(&p) {
            let trimmed = raw.trim().to_ascii_lowercase();
            return !matches!(trimmed.as_str(), "0" | "off" | "false" | "disabled");
        }
    }
    true
}

fn save_tray_setting(enabled: bool) -> Result<(), String> {
    let Some(p) = tray_config_path() else {
        return Err("failed to resolve .plugxel directory".to_string());
    };
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {}", e))?;
    }
    let val = if enabled { b"on\n".as_slice() } else { b"off\n".as_slice() };
    write_atomic(&p, val).map_err(|e| format!("write tray.cfg failed: {}", e))
}

#[no_mangle]
pub extern "C" fn c_tray(args: *const i8) -> i32 {
    let raw = safe_cstr_to_string(args).unwrap_or_default();
    let sub = raw.split_whitespace().next().unwrap_or("status").to_ascii_lowercase();

    let backend = if cfg!(windows) {
        "Windows Shell_NotifyIconW"
    } else {
        "Linux StatusNotifierItem (GDBus + IconPixmap)"
    };

    match sub.as_str() {
        "on" | "enable" => {
            set_minimize_to_tray(true);
            match save_tray_setting(true) {
                Ok(_) => print_info(&format!("[TRAY] Minimize-to-tray enabled ({}).", backend)),
                Err(e) => print_error(&format!("[TRAY] Active in session, save failed: {}", e)),
            }
            0
        }
        "off" | "disable" => {
            set_minimize_to_tray(false);
            show_from_tray();
            match save_tray_setting(false) {
                Ok(_) => print_info("[TRAY] Minimize-to-tray disabled (normal minimize restored)."),
                Err(e) => print_error(&format!("[TRAY] Disabled in session, save failed: {}", e)),
            }
            0
        }
        "hide" | "min" | "minimize" => {
            hide_to_tray();
            print_info("[TRAY] Minimized window to system tray.");
            0
        }
        "show" | "restore" => {
            show_from_tray();
            print_info("[TRAY] Restored window from system tray.");
            0
        }
        "status" | "" => {
            let enabled = get_minimize_to_tray();
            print_info(&format!(
                "[TRAY] Minimize-to-tray: {} | Backend: {}",
                if enabled { "ON" } else { "OFF" },
                backend
            ));
            print_info("       Usage: /tray <on|off|hide|show|status>");
            0
        }
        _ => {
            print_error("Usage: /tray <on|off|hide|show|status>");
            -1
        }
    }
}
