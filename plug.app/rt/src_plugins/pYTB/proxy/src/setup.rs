// root ca store management system pac proxy setup and browser diagnostics

use crate::ca::CaAuthority;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

pub fn check_daemon_alive(port: u16) -> Option<String> {
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    stream
        .write_all(b"GET /stats.json HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    if let Some((_, body)) = buf.split_once("\r\n\r\n") {
        return Some(body.trim().to_string());
    }
    None
}

pub fn ca_status(ca: &CaAuthority) -> (bool, String) {
    #[cfg(windows)]
    {
        let fp = ca.fingerprint_sha256_hex();
        for (label, args) in [
            ("LocalMachine\\Root", vec!["-store", "Root", "Plugxel pYTB Local Root CA"]),
            ("CurrentUser\\Root", vec!["-user", "-store", "Root", "Plugxel pYTB Local Root CA"]),
        ] {
            let mut cmd = Command::new("certutil");
            cmd.args(&args).creation_flags(CREATE_NO_WINDOW);
            if let Ok(out) = cmd.output() {
                let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                if out.status.success() && text.contains(&fp[..16]) {
                    return (true, format!("TRUSTED in Windows {}", label));
                }
            }
        }
        (false, "NOT INSTALLED in Windows Root store".to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = ca;
        let sys_crt = Path::new("/usr/local/share/ca-certificates/plugxel-pYTB-ca.crt");
        if sys_crt.exists() {
            (true, format!("PRESENT at {}", sys_crt.display()))
        } else {
            (false, "NOT INSTALLED in system ca-certificates".to_string())
        }
    }
}

pub fn ca_install(ca_dir: &Path, ca: &CaAuthority) -> Result<String, String> {
    let crt_path = ca_dir.join("root.crt");
    if !crt_path.exists() {
        fs::write(&crt_path, ca.root_pem().as_bytes())
            .map_err(|e| format!("write root.crt failed: {}", e))?;
    }

    #[cfg(windows)]
    {
        let crt_str = crt_path.to_string_lossy().to_string();
        // prefer LocalMachine\Root when running elevated (no interactive cryptui prompt)
        let lm_out = Command::new("certutil")
            .args(["-addstore", "-f", "Root", &crt_str])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let (store_name, ok_out) = match lm_out {
            Ok(out) if out.status.success() => ("LocalMachine\\Root", out),
            _ => {
                let usr_out = Command::new("certutil")
                    .args(["-user", "-addstore", "-f", "Root", &crt_str])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| format!("failed to run certutil: {}", e))?;
                if !usr_out.status.success() {
                    let err = String::from_utf8_lossy(&usr_out.stderr);
                    let stdout = String::from_utf8_lossy(&usr_out.stdout);
                    return Err(format!("certutil failed: {} {}", stdout.trim(), err.trim()));
                }
                ("CurrentUser\\Root", usr_out)
            }
        };
        let _ = ok_out;
        let ff_note = configure_firefox_enterprise_roots_windows();
        return Ok(format!(
            "Root CA installed in Windows {} (Chrome/Edge/Brave/Opera ready).\n{}",
            store_name, ff_note
        ));
    }

    #[cfg(not(windows))]
    {
        let dst = Path::new("/usr/local/share/ca-certificates/plugxel-pYTB-ca.crt");
        if fs::copy(&crt_path, dst).is_ok() {
            let status = Command::new("update-ca-certificates").status();
            if status.map_or(false, |s| s.success()) {
                return Ok("Root CA installed via update-ca-certificates.".to_string());
            }
        }
        Ok(format!(
            "CA generated at: {}\nRun with sudo for system-wide trust:\n  sudo cp \"{}\" /usr/local/share/ca-certificates/plugxel-pYTB-ca.crt && sudo update-ca-certificates\nFor Chrome/Chromium user NSS DB:\n  certutil -d sql:$HOME/.pki/nssdb -A -t \"C,,\" -n \"Plugxel pYTB CA\" -i \"{}\"",
            crt_path.display(),
            crt_path.display(),
            crt_path.display()
        ))
    }
}

#[cfg(windows)]
fn configure_firefox_enterprise_roots_windows() -> String {
    let mut cmd = Command::new("reg");
    cmd.args([
        "add",
        r"HKCU\Software\Policies\Mozilla\Firefox\Certificates",
        "/v",
        "ImportEnterpriseRoots",
        "/t",
        "REG_DWORD",
        "/d",
        "1",
        "/f",
    ])
    .creation_flags(CREATE_NO_WINDOW);
    let reg_ok = cmd.status().map_or(false, |s| s.success());
    if reg_ok {
        "Firefox policy HKCU ImportEnterpriseRoots=1 configured (restart Firefox if open; or set security.enterprise_roots.enabled=true in about:config).".to_string()
    } else {
        "Firefox tip: set security.enterprise_roots.enabled = true in about:config OR import ca\\root.crt in Settings -> Privacy & Security -> View Certificates.".to_string()
    }
}

pub fn ca_uninstall() -> Result<String, String> {
    #[cfg(windows)]
    {
        let mut removed = Vec::new();
        for (label, args) in [
            ("LocalMachine\\Root", vec!["-delstore", "Root", "Plugxel pYTB Local Root CA"]),
            ("CurrentUser\\Root", vec!["-user", "-delstore", "Root", "Plugxel pYTB Local Root CA"]),
        ] {
            if let Ok(out) = Command::new("certutil")
                .args(&args)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                if out.status.success() {
                    removed.push(label);
                }
            }
        }
        if removed.is_empty() {
            return Err("No Plugxel pYTB Local Root CA found in Windows Root stores.".to_string());
        }
        Ok(format!(
            "Removed Plugxel pYTB Local Root CA from {}.",
            removed.join(" & ")
        ))
    }
    #[cfg(not(windows))]
    {
        let dst = Path::new("/usr/local/share/ca-certificates/plugxel-pYTB-ca.crt");
        if dst.exists() && fs::remove_file(dst).is_ok() {
            let _ = Command::new("update-ca-certificates").status();
            return Ok("Removed Linux Root CA certificate.".to_string());
        }
        Ok(format!(
            "If installed manually, run:\n  sudo rm -f {} && sudo update-ca-certificates",
            dst.display()
        ))
    }
}

pub fn proxy_status(port: u16) -> String {
    let expected = format!("http://127.0.0.1:{}/proxy.pac", port);
    #[cfg(windows)]
    {
        let mut cmd = Command::new("reg");
        cmd.args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "AutoConfigURL",
        ])
        .creation_flags(CREATE_NO_WINDOW);
        if let Ok(out) = cmd.output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && text.contains(&expected) {
                return format!("ACTIVE (AutoConfigURL = {})", expected);
            }
            if out.status.success() {
                return "CONFIGURED_OTHER (another PAC URL is active)".to_string();
            }
        }
        "OFF (direct system internet settings)".to_string()
    }
    #[cfg(not(windows))]
    {
        if let Ok(out) = Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", "mode"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("auto") {
                return format!("GNOME AUTO (expected PAC {})", expected);
            }
        }
        "OFF".to_string()
    }
}

pub fn proxy_on(port: u16) -> Result<String, String> {
    let pac_url = format!("http://127.0.0.1:{}/proxy.pac", port);
    #[cfg(windows)]
    {
        let mut cmd = Command::new("reg");
        cmd.args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "AutoConfigURL",
            "/t",
            "REG_SZ",
            "/d",
            &pac_url,
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW);
        let out = cmd.output().map_err(|e| format!("reg add failed: {}", e))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(format!(
            "System PAC proxy enabled: {} (scoped to YouTube/ad domains only).",
            pac_url
        ));
    }
    #[cfg(not(windows))]
    {
        let m_ok = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "auto"])
            .status()
            .map_or(false, |s| s.success());
        let u_ok = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "autoconfig-url", &pac_url])
            .status()
            .map_or(false, |s| s.success());
        if m_ok && u_ok {
            Ok(format!("GNOME PAC proxy enabled: {}", pac_url))
        } else {
            Ok(format!("Set browser/OS PAC URL manually to: {}", pac_url))
        }
    }
}

pub fn proxy_off() -> Result<String, String> {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("reg");
        cmd.args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "AutoConfigURL",
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.output();
        return Ok("System PAC AutoConfigURL cleared (browsers restored to direct mode).".to_string());
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
        Ok("System proxy mode reset to none.".to_string())
    }
}

pub fn detect_installed_browsers() -> Vec<String> {
    let mut found = Vec::new();
    #[cfg(windows)]
    {
        let candidates = [
            ("Chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            ("Chrome (x86)", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            ("Edge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            ("Brave", r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
            ("Firefox", r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            ("Vivaldi", r"C:\Program Files\Vivaldi\Application\vivaldi.exe"),
        ];
        for (name, p) in candidates {
            if Path::new(p).exists() {
                found.push(format!("{} ({})", name, p));
            }
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let local_candidates = [
                ("Chrome (User)", PathBuf::from(&local_app).join(r"Google\Chrome\Application\chrome.exe")),
                ("Opera (User)", PathBuf::from(&local_app).join(r"Programs\Opera\opera.exe")),
            ];
            for (name, p) in local_candidates {
                if p.exists() {
                    found.push(format!("{} ({})", name, p.display()));
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        for bin in ["google-chrome", "chromium", "microsoft-edge", "brave-browser", "firefox"] {
            if let Ok(out) = Command::new("which").arg(bin).output() {
                if out.status.success() {
                    found.push(format!("{} ({})", bin, String::from_utf8_lossy(&out.stdout).trim()));
                }
            }
        }
    }
    found
}
