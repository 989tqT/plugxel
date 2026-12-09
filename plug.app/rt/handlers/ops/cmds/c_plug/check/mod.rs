use std::fs;
use std::env;
use crate::ops::cmds::SESSION_PLUGINS;
use crate::ops::host::{print_info, print_error};
use minisign_verify::PublicKey;
use url::Url;

// minisign public key for registry signature verification (baked in at build time)
// generated with: minisign -G -p pubkey_new.txt -s passkey_new.txt
pub(crate) const REGISTRY_PUBKEY: &str = "RWQzbnp3KYITRCio9k7tNQfsA5CHhXYIZ6UePoKSszgT19k58I1WE9H6";

pub(crate) fn resolve_registry_url() -> String {
    std::env::var("PLUGXEL_REGISTRY_URL")
        .or_else(|_| std::env::var("PLUG_REGISTRY_URL"))
        .unwrap_or_else(|_| "https://raw.githubusercontent.com/989tqT/plugxel/trunk/pluglists.json".to_string())
}

pub(crate) fn is_loopback_registry(registry_url: &str) -> bool {
    if let Ok(parsed) = Url::parse(registry_url) {
        let host = parsed.host_str().unwrap_or("");
        return host == "127.0.0.1" || host == "::1" || host == "localhost";
    }
    false
}

/// enforce HTTPS scheme for registry/WASM downloads (defense in depth)
/// allows HTTP only for loopback addresses (127.0.0.1/localhost) for test infra
pub(crate) fn enforce_https(url: &str) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|e| format!("Invalid URL: {}", e))?;
    if parsed.scheme() != "https" {
        // allow http on loopback for local test servers
        let host = parsed.host_str().unwrap_or("");
        if host == "127.0.0.1" || host == "::1" || host == "localhost" {
            return Ok(());
        }
        return Err("Registry/WASM downloads require HTTPS".into());
    }
    Ok(())
}

pub(crate) fn verify_registry_bytes(
    registry_url: &str,
    registry_content: &[u8],
    sig_content_opt: Option<&[u8]>,
) -> Result<(), String> {
    if is_loopback_registry(registry_url) {
        if sig_content_opt.is_none() {
            return Ok(());
        }
    }
    let sig_content = sig_content_opt
        .ok_or_else(|| "Missing registry signature bytes".to_string())?;
    let pubkey = PublicKey::from_base64(REGISTRY_PUBKEY)
        .map_err(|e| format!("Invalid public key: {}", e))?;
    let signature = minisign_verify::Signature::decode(&String::from_utf8_lossy(sig_content))
        .map_err(|e| format!("Invalid signature format: {}", e))?;
    pubkey
        .verify(registry_content, &signature, true)
        .map_err(|e| format!("Registry signature verification failed: {}", e))?;
    Ok(())
}

fn verify_registry_signature(registry_path: &std::path::Path) -> Result<(), String> {
    use std::fs;

    let registry_url = resolve_registry_url();
    if is_loopback_registry(&registry_url) {
        return Ok(());
    }

    let sig_path = registry_path.with_extension("json.minisig");

    // download signature file if not present
    if !sig_path.exists() {
        let sig_url = format!("{}.minisig", registry_url);

        // enforce HTTPS for signature download too (same transport channel as registry)
        if let Err(e) = enforce_https(&sig_url) {
            return Err(e);
        }

        let sig_path_str = sig_path.to_str().unwrap();
        let hr = download_file_hr(&sig_url, sig_path_str);
        if hr != 0 {
            return Err("Failed to download registry signature file".into());
        }
    }

    let registry_content = fs::read(registry_path)
        .map_err(|e| format!("Failed to read registry: {}", e))?;
    let sig_content = fs::read(&sig_path)
        .map_err(|e| format!("Failed to read signature: {}", e))?;

    verify_registry_bytes(&registry_url, &registry_content, Some(&sig_content))
}

#[derive(serde::Deserialize)]
pub struct CloudSuite {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub plugins: Vec<String>,
}

#[derive(serde::Deserialize)]
pub struct CloudPlugin {
    #[serde(default)]
    pub suite: Option<String>,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub official: bool,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub permissions_hash: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct CloudRepo {
    pub repo_version: String,
    #[serde(default)]
    pub repo_seq: Option<u64>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub suites: std::collections::BTreeMap<String, CloudSuite>,
    pub plugins: Vec<CloudPlugin>,
}



pub(crate) fn compare_versions(registry: &str, local: &str) -> bool {
    let parse_ver = |s: &str| -> Vec<u32> {
        let clean_s: String = s.chars().filter(|c| c.is_digit(10) || *c == '.').collect();
        clean_s.split('.')
            .filter_map(|x| x.parse::<u32>().ok())
            .collect()
    };
    parse_ver(registry) > parse_ver(local)
}

pub fn download_file_hr(url: &str, dest: &str) -> i32 {
    // enforce HTTPS for all external downloads
    if let Err(e) = enforce_https(url) {
        print_error(&format!("[SECURITY] {}", e));
        return -1;
    }
    let req = ureq::get(url)
        .set("Cache-Control", "no-cache")
        .set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
    match req.call() {
        Ok(res) => {
            if let Ok(mut file) = fs::File::create(dest) {
                if let Ok(_) = std::io::copy(&mut res.into_reader(), &mut file) {
                    return 0; // Success
                }
            }
        }
        Err(_) => {}
    }
    -1 // Generic error
}

pub fn c_check(_args: *const i8) -> i32 {
    let _ = crate::ops::utils::safe_cstr_to_string(_args).unwrap_or_default();
    print_info("\n--- SYSTEM STATUS ---");
    let loaded = crate::ops::plugin_mgr::get_loaded_plugins();
    if loaded.is_empty() {
        print_info("No plugins running.");
    } else {
        print_info("Running plugins:");
        for (p, h) in loaded {
            print_info(&format!("  [{}] {}", h, p));
        }
    }

    print_info("\n--- PLUGIN REGISTRY ---");
    print_info("Connecting to official repository...");

    let registry_url = std::env::var("PLUGXEL_REGISTRY_URL").or_else(|_| std::env::var("PLUG_REGISTRY_URL")).unwrap_or_else(|_| {
        "https://raw.githubusercontent.com/989tqT/plugxel/trunk/pluglists.json".to_string()
    });
    let temp_dir = env::temp_dir();
    let temp_file = temp_dir.join("pluglists.json");
    let sig_file = temp_file.with_extension("json.minisig");
    let temp_path = temp_file.to_str().unwrap();
    // clear stale cached registry and signature before fresh check
    let _ = fs::remove_file(&temp_file);
    let _ = fs::remove_file(&sig_file);
    let last_hr = download_file_hr(&registry_url, temp_path);
    let mut ok = last_hr == 0;
    if !ok {
        // local fallback copy registry and sibling signature if offline
        if let Some(local_registry) = find_local_file("pluglists.json") {
            if fs::copy(&local_registry, temp_path).is_ok() {
                let local_sig = local_registry.with_extension("json.minisig");
                if local_sig.exists() {
                    let _ = fs::copy(&local_sig, &sig_file);
                }
                ok = true;
            }
        }
    }
    if !ok {
        print_info(&format!(
            "  [WARN] Download failed (HRESULT=0x{:08X})", last_hr as u32
        ));
    }

    if ok {
        // verify registry signature before trusting any content
        let registry_path = std::path::Path::new(temp_path);
        if let Err(e) = verify_registry_signature(registry_path) {
            print_error(&format!("[SECURITY] Registry verification failed: {}", e));
            let _ = fs::remove_file(temp_path);
            let _ = fs::remove_file(&sig_file);
            return -1;
        }
        
        if let Ok(content) = fs::read_to_string(temp_path) {
            let mut session = SESSION_PLUGINS.lock().unwrap();
            session.clear();

            match serde_json::from_str::<CloudRepo>(&content) {
                Ok(repo) => {
                    print_info(&format!("Plug Registry v{} [VERIFIED]", repo.repo_version));
                    let deadlines = crate::ops::cmds::c_plug::updater::process_verified_registry_snapshot(&content, None, false);
                    let loaded_info = crate::ops::plugin_mgr::get_loaded_plugins_full();
                    for p in repo.plugins {
                        let hash = crate::ops::utils::rand_hash(&p.name);
                        session.insert(hash.clone(), (p.name.clone(), p.sha256.clone().unwrap_or_default(), p.permissions_hash.clone()));
                        let off_tag = if p.official { "[Official]" } else { "" };
                        let mut status_tag = String::new();
                        if let Some((_, _, local_ver, local_sha)) = loaded_info.iter().find(|(n, _, _, _)| *n == p.name) {
                            let is_newer = compare_versions(&p.version, local_ver);
                            let same_ver_patch = p.version == *local_ver
                                && p.sha256.as_deref().map_or(false, |rs| !rs.is_empty() && rs != local_sha);
                            if is_newer || same_ver_patch {
                                let rem = deadlines.get(&p.name).cloned().unwrap_or_default();
                                if rem.is_empty() {
                                    status_tag = format!(" [OUTDATED: Local v{} -> Registry v{}]", local_ver, p.version);
                                } else {
                                    status_tag = format!(" [OUTDATED: Local v{} -> Registry v{} | {}]", local_ver, p.version, rem);
                                }
                            } else {
                                status_tag = " [Installed]".to_string();
                            }
                        }
                        let suite_tag = p.suite.as_deref().map(|s| format!("[{}] ", s)).unwrap_or_default();
                        print_info(&format!("  [{}] {}{} v{} (author: {}) {}{}", hash, suite_tag, p.name, p.version, p.author, off_tag, status_tag));
                        print_info(&format!("         -> {}", p.description));
                    }
                }
                Err(e) => {
                    print_error(&format!("Failed to parse JSON registry: {}", e));
                }
            }
            if session.is_empty() {
                print_info("Plugin list is empty.");
            } else {
                print_info("\nUse /plug [hash] to download and install a plugin.");
            }
        } else {
            print_info("Failed to read plugin list from temp storage.");
        }
        let _ = fs::remove_file(temp_path);
        let _ = fs::remove_file(&sig_file);
    } else {
        print_info(&format!("Network Error: Could not fetch plugin list from Github. Last HRESULT=0x{:08X}", last_hr as u32));
    }
    0
}

pub(crate) fn find_local_file(filename: &str) -> Option<std::path::PathBuf> {
    // scan upwards from executable path to find target file
    if let Ok(exe) = std::env::current_exe() {
        let mut parent = exe.parent();
        while let Some(p) = parent {
            let path = p.join(filename);
            if path.exists() && path.is_file() {
                return Some(path);
            }
            parent = p.parent();
        }
    }
    // scan upwards from current directory
    if let Ok(cur) = std::env::current_dir() {
        let mut parent = Some(cur.as_path());
        while let Some(p) = parent {
            let path = p.join(filename);
            if path.exists() && path.is_file() {
                return Some(path);
            }
            parent = p.parent();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_registry_with_sha256() {
        let json_data = r#"{
            "repo_version": "1.0.0",
            "plugins": [
                {
                    "name": "pTerm",
                    "author": "plugxel",
                    "version": "1.0.1",
                    "description": "Terminal environment",
                    "official": true,
                    "sha256": "0c36f35332eada4fd8dd6e5d3e6678bf637d3be6176d6ef638bffbe4a643e044"
                }
            ]
        }"#;

        let parsed: Result<CloudRepo, _> = serde_json::from_str(json_data);
        assert!(parsed.is_ok(), "Registry with sha256 should parse successfully");
        let repo = parsed.unwrap();
        assert_eq!(repo.plugins[0].name, "pTerm");
        assert_eq!(repo.plugins[0].sha256, Some("0c36f35332eada4fd8dd6e5d3e6678bf637d3be6176d6ef638bffbe4a643e044".to_string()));
    }

    #[test]
    fn test_deserialize_registry_missing_sha256() {
        let json_data = r#"{
            "repo_version": "1.0.0",
            "plugins": [
                {
                    "name": "pTerm",
                    "author": "plugxel",
                    "version": "1.0.1",
                    "description": "Terminal environment",
                    "official": true
                }
            ]
        }"#;

        let parsed: Result<CloudRepo, _> = serde_json::from_str(json_data);
        assert!(parsed.is_ok(), "Registry without sha256 should parse successfully (backwards compatible)");
        let repo = parsed.unwrap();
        assert_eq!(repo.plugins[0].name, "pTerm");
        assert_eq!(repo.plugins[0].sha256, None, "Missing sha256 field should deserialize to None");
    }

    #[test]
    fn test_deserialize_registry_with_suite_group() {
        let json_data = r#"{
            "repo_version": "1.0.0",
            "suites": {
                "pYTB": {
                    "name": "pYTB",
                    "description": "YouTube plugin suite",
                    "plugins": ["pYTB-adblock"]
                }
            },
            "plugins": [
                {
                    "suite": "pYTB",
                    "name": "pYTB-adblock",
                    "author": "plugxel",
                    "version": "1.0.0",
                    "description": "YouTube adblocker",
                    "official": true,
                    "sha256": "abc123",
                    "permissions_hash": "def456"
                }
            ]
        }"#;

        let repo: CloudRepo = serde_json::from_str(json_data).expect("suite registry must parse");
        assert_eq!(repo.suites.get("pYTB").unwrap().plugins, vec!["pYTB-adblock"]);
        assert_eq!(repo.plugins[0].suite.as_deref(), Some("pYTB"));
        assert_eq!(repo.plugins[0].name, "pYTB-adblock");
        assert_eq!(repo.plugins[0].version, "1.0.0");
    }
}
