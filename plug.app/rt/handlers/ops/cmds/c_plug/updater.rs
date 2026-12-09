// plugin auto-update tracker (v1.0.0), tuf freshness guards, quarantine default, and explicit authenticated purge

use crate::ops::cmds::c_plug::check::{
    compare_versions, enforce_https, is_loopback_registry, resolve_registry_url,
    verify_registry_bytes, CloudPlugin, CloudRepo,
};
use crate::ops::cmds::SESSION_PLUGINS;
use crate::ops::host::{print_error, print_info};
use crate::ops::utils::{get_plugins_dir, get_plugxel_root_dir, rand_hash, write_atomic};
use once_cell::sync::Lazy;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const UPDATE_ENGINE_VERSION: &str = "1.0.0";
pub const SUNSET_WINDOW_SECS: u64 = 7 * 24 * 3600;
const DEFAULT_CHECK_INTERVAL_SECS: u64 = 6 * 3600;
const SEAL_DOMAIN: &str = "plugxel.plugin_updates.hmac.v1";
const DESTROY_MAGIC: &[u8; 14] = b"PXL_DESTROY_V1";

static TRACKER_IO_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static WATCHER_STARTED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    Quarantine,
    Purge,
}

impl Default for EnforcementMode {
    fn default() -> Self {
        Self::Quarantine
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackedPluginStatus {
    Current,
    UpdatePending,
    Quarantined,
    SelfDestructed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedPluginRecord {
    pub name: String,
    pub installed_version: String,
    pub installed_sha256: String,
    pub latest_version: String,
    pub latest_sha256: String,
    #[serde(default)]
    pub latest_permissions_hash: Option<String>,
    #[serde(default)]
    pub first_seen_outdated_at: Option<u64>,
    #[serde(default)]
    pub deadline_at: Option<u64>,
    pub status: TrackedPluginStatus,
    #[serde(default)]
    pub quarantined_at: Option<u64>,
    #[serde(default)]
    pub self_destructed_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTrackerFile {
    pub version: String,
    #[serde(default)]
    pub enforcement_mode: EnforcementMode,
    #[serde(default)]
    pub etag: Option<String>,
    pub last_check_epoch: u64,
    pub last_online_sync_epoch: u64,
    pub last_status: String,
    pub highest_seen_clock: u64,
    #[serde(default)]
    pub highest_seen_repo_version: Option<String>,
    #[serde(default)]
    pub highest_seen_repo_seq: u64,
    #[serde(default)]
    pub integrity_anomaly: bool,
    #[serde(default)]
    pub cached_registry_json: Option<String>,
    #[serde(default)]
    pub plugins: BTreeMap<String, TrackedPluginRecord>,
    #[serde(default)]
    pub state_seal: String,
}

impl Default for UpdateTrackerFile {
    fn default() -> Self {
        let now = system_epoch_secs();
        Self {
            version: UPDATE_ENGINE_VERSION.to_string(),
            enforcement_mode: resolve_enforcement_mode(),
            etag: None,
            last_check_epoch: 0,
            last_online_sync_epoch: 0,
            last_status: "initialized".to_string(),
            highest_seen_clock: now,
            highest_seen_repo_version: None,
            highest_seen_repo_seq: 0,
            integrity_anomaly: false,
            cached_registry_json: None,
            plugins: BTreeMap::new(),
            state_seal: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuarantineMeta {
    name: String,
    installed_version: String,
    latest_version: String,
    quarantined_at: u64,
    reason: String,
    manifest_block: Option<String>,
}

pub fn resolve_enforcement_mode() -> EnforcementMode {
    match std::env::var("PLUGXEL_UPDATE_ENFORCEMENT") {
        Ok(v) if v.trim().eq_ignore_ascii_case("purge") => EnforcementMode::Purge,
        _ => EnforcementMode::Quarantine,
    }
}

fn system_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn tracker_file_path() -> Option<PathBuf> {
    get_plugxel_root_dir().map(|r| r.join("plugin_updates.json"))
}

fn tracker_key_path_for(tracker_path: &Path) -> PathBuf {
    tracker_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".tracker.key")
}

fn quarantine_root_for(plugins_dir: &Path) -> PathBuf {
    plugins_dir
        .parent()
        .unwrap_or(plugins_dir)
        .join("quarantine")
}

fn load_or_create_hmac_key(key_path: &Path) -> [u8; 32] {
    if let Ok(bytes) = fs::read(key_path) {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return key;
        }
    }
    let mut key = [0u8; 32];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut key);
    if let Some(parent) = key_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = write_atomic(key_path, &key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    }
    key
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k_pad[..32].copy_from_slice(&h.finalize());
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let digest = outer.finalize();

    zeroize_bytes(&mut k_pad);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);

    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn compute_state_seal(key: &[u8; 32], t: &UpdateTrackerFile) -> String {
    // keyed hmac detects accidental disk corruption and unkeyed edits
    // not a defense against privileged local root or vm snapshot rollback
    let mut payload = Vec::with_capacity(512);
    payload.extend_from_slice(SEAL_DOMAIN.as_bytes());
    payload.push(b'|');
    payload.extend_from_slice(t.version.as_bytes());
    payload.push(b'|');
    payload.extend_from_slice(match t.enforcement_mode {
        EnforcementMode::Quarantine => b"quarantine",
        EnforcementMode::Purge => b"purge",
    });
    payload.push(b'|');
    payload.extend_from_slice(&t.highest_seen_clock.to_le_bytes());
    payload.push(b'|');
    if let Some(ref rv) = t.highest_seen_repo_version {
        payload.extend_from_slice(rv.as_bytes());
    }
    payload.push(b'|');
    payload.extend_from_slice(&t.highest_seen_repo_seq.to_le_bytes());
    payload.push(b'|');
    payload.push(if t.integrity_anomaly { 1 } else { 0 });
    payload.push(b'|');
    if let Some(ref cached) = t.cached_registry_json {
        payload.extend_from_slice(cached.as_bytes());
    }
    payload.push(b'|');
    if let Ok(p_json) = serde_json::to_vec(&t.plugins) {
        payload.extend_from_slice(&p_json);
    }
    hex::encode(hmac_sha256(key, &payload))
}

fn format_remaining(remaining_secs: u64) -> String {
    if remaining_secs == 0 {
        return "EXPIRED".to_string();
    }
    let days = remaining_secs / 86400;
    let hours = (remaining_secs % 86400) / 3600;
    let mins = (remaining_secs % 3600) / 60;
    if days > 0 {
        format!("{}d {}h left", days, hours)
    } else if hours > 0 {
        format!("{}h {}m left", hours, mins)
    } else {
        format!("{}m left", mins.max(1))
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn encrypt_bytes_authenticated_ephemeral(plaintext: &[u8]) -> Vec<u8> {
    // authenticates rewritten container and discards ephemeral key material
    // does not sanitize prior ssd blocks, os journals, or backup snapshots
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut nonce = [0u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut enc_key);
    rng.fill_bytes(&mut mac_key);
    rng.fill_bytes(&mut nonce);

    let mut out = Vec::with_capacity(DESTROY_MAGIC.len() + plaintext.len() + 32);
    out.extend_from_slice(DESTROY_MAGIC);

    let mut block_idx: u64 = 0;
    let mut offset = 0usize;
    while offset < plaintext.len() {
        let mut h = Sha256::new();
        h.update(&enc_key);
        h.update(&nonce);
        h.update(&block_idx.to_le_bytes());
        let mask = h.finalize();
        let take = (plaintext.len() - offset).min(mask.len());
        for i in 0..take {
            out.push(plaintext[offset + i] ^ mask[i]);
        }
        offset += take;
        block_idx = block_idx.saturating_add(1);
    }

    let tag = hmac_sha256(&mac_key, &out);
    out.extend_from_slice(&tag);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut nonce);
    out
}

fn load_or_create_tracker_at(
    tracker_path: &Path,
    now_secs: u64,
) -> (UpdateTrackerFile, bool) {
    let key_path = tracker_key_path_for(tracker_path);
    let key = load_or_create_hmac_key(&key_path);

    if !tracker_path.exists() {
        let mut fresh = UpdateTrackerFile::default();
        fresh.highest_seen_clock = now_secs;
        fresh.state_seal = compute_state_seal(&key, &fresh);
        if let Some(parent) = tracker_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(raw) = serde_json::to_vec_pretty(&fresh) {
            let _ = write_atomic(tracker_path, &raw);
        }
        return (fresh, false);
    }

    let raw = match fs::read_to_string(tracker_path) {
        Ok(r) => r,
        Err(_) => {
            // recover safely without expiring or wiping user plugins
            let mut reset = UpdateTrackerFile::default();
            reset.highest_seen_clock = now_secs;
            reset.integrity_anomaly = true;
            reset.last_status = "recovered_unreadable".to_string();
            reset.state_seal = compute_state_seal(&key, &reset);
            return (reset, true);
        }
    };

    let mut parsed: UpdateTrackerFile = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(_) => {
            let mut reset = UpdateTrackerFile::default();
            reset.highest_seen_clock = now_secs;
            reset.integrity_anomaly = true;
            reset.last_status = "recovered_corrupt".to_string();
            reset.state_seal = compute_state_seal(&key, &reset);
            return (reset, true);
        }
    };

    let expected_seal = compute_state_seal(&key, &parsed);
    let seal_mismatch = !parsed.state_seal.is_empty() && parsed.state_seal != expected_seal;
    parsed.version = UPDATE_ENGINE_VERSION.to_string();
    parsed.enforcement_mode = resolve_enforcement_mode();
    if parsed.highest_seen_clock < now_secs {
        parsed.highest_seen_clock = now_secs;
    }
    if seal_mismatch {
        // clamp extended deadlines back to safe grace window instead of immediate purge dos
        parsed.integrity_anomaly = true;
        parsed.last_status = "seal_mismatch".to_string();
        let max_safe_deadline = parsed.highest_seen_clock.saturating_add(SUNSET_WINDOW_SECS);
        for rec in parsed.plugins.values_mut() {
            if rec.status == TrackedPluginStatus::UpdatePending {
                rec.deadline_at = Some(
                    rec.deadline_at
                        .map(|d| d.min(max_safe_deadline))
                        .unwrap_or(max_safe_deadline),
                );
            }
        }
    }
    (parsed, seal_mismatch)
}

fn save_tracker_at(tracker_path: &Path, tracker: &mut UpdateTrackerFile) {
    let key = load_or_create_hmac_key(&tracker_key_path_for(tracker_path));
    tracker.version = UPDATE_ENGINE_VERSION.to_string();
    tracker.state_seal = compute_state_seal(&key, tracker);
    if let Some(parent) = tracker_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(raw) = serde_json::to_vec_pretty(tracker) {
        let _ = write_atomic(tracker_path, &raw);
    }
}

fn verify_repo_freshness(
    tracker: &mut UpdateTrackerFile,
    repo: &CloudRepo,
    now_secs: u64,
) -> Result<(), String> {
    let effective_now = now_secs.max(tracker.highest_seen_clock);
    if let Some(exp) = repo.expires_at {
        if effective_now >= exp {
            return Err(format!(
                "Signed registry metadata expired (expires_at={}, now={})",
                exp, effective_now
            ));
        }
    }
    if let Some(ref prev_ver) = tracker.highest_seen_repo_version {
        if compare_versions(prev_ver, &repo.repo_version) {
            return Err(format!(
                "Registry repo_version rollback rejected ({} < {})",
                repo.repo_version, prev_ver
            ));
        }
    }
    if let Some(seq) = repo.repo_seq {
        if seq < tracker.highest_seen_repo_seq {
            return Err(format!(
                "Registry sequence rollback/freeze rejected (repo_seq={} < highest={})",
                seq, tracker.highest_seen_repo_seq
            ));
        }
        tracker.highest_seen_repo_seq = seq;
    }
    tracker.highest_seen_repo_version = Some(repo.repo_version.clone());
    Ok(())
}

fn extract_and_strip_plugin_from_manifest(plugins_dir: &Path, plugin_name: &str) -> Option<String> {
    let manifest_path = plugins_dir.join("plugin.toml");
    let content = fs::read_to_string(&manifest_path).ok()?;
    let mut root = content.parse::<toml::Value>().ok()?;
    let mut removed_block: Option<String> = None;

    if let Some(arr) = root.get_mut("plugin").and_then(|v| v.as_array_mut()) {
        if let Some(idx) = arr.iter().position(|item| {
            item.get("name")
                .and_then(|n| n.as_str())
                .map_or(false, |n| n == plugin_name)
        }) {
            let removed = arr.remove(idx);
            let wrap = toml::map::Map::from_iter([(
                "plugin".to_string(),
                toml::Value::Array(vec![removed]),
            )]);
            removed_block = toml::to_string_pretty(&toml::Value::Table(wrap)).ok();
        }
    }

    if removed_block.is_some() {
        if let Ok(updated) = toml::to_string_pretty(&root) {
            let _ = write_atomic(&manifest_path, updated.as_bytes());
        }
    }
    removed_block
}

fn reinsert_plugin_into_manifest(plugins_dir: &Path, plugin_name: &str, block_toml: &str) -> bool {
    let manifest_path = plugins_dir.join("plugin.toml");
    let block_val: toml::Value = match block_toml.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let Some(entry) = block_val
        .get("plugin")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .cloned()
    else {
        return false;
    };

    let existing = fs::read_to_string(&manifest_path).unwrap_or_default();
    let mut root = existing
        .parse::<toml::Value>()
        .unwrap_or_else(|_| toml::Value::Table(toml::map::Map::new()));
    let Some(tbl) = root.as_table_mut() else {
        return false;
    };
    let arr = tbl
        .entry("plugin".to_string())
        .or_insert_with(|| toml::Value::Array(Vec::new()));
    let Some(vec_arr) = arr.as_array_mut() else {
        return false;
    };
    let already = vec_arr.iter().any(|item| {
        item.get("name")
            .and_then(|n| n.as_str())
            .map_or(false, |n| n == plugin_name)
    });
    if !already {
        vec_arr.push(entry);
    }
    match toml::to_string_pretty(&root) {
        Ok(updated) => write_atomic(&manifest_path, updated.as_bytes()).is_ok(),
        Err(_) => false,
    }
}

pub fn quarantine_expired_plugin_in(
    plugins_dir: &Path,
    plugin_name: &str,
    installed_ver: &str,
    latest_ver: &str,
    now_secs: u64,
    reason: &str,
) -> bool {
    let _ = crate::ops::plugin_mgr::unload_plugin_by_name(plugin_name);

    let q_dir = quarantine_root_for(plugins_dir).join(plugin_name);
    if fs::create_dir_all(&q_dir).is_err() {
        return false;
    }

    let mut moved_any = false;
    let sub_dir = plugins_dir.join(plugin_name);
    if sub_dir.exists() && sub_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&sub_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if fname.ends_with(".destroyed.enc") {
                    continue;
                }
                let dst = q_dir.join(fname);
                let _ = fs::remove_file(&dst);
                if fs::rename(&p, &dst).is_ok() {
                    moved_any = true;
                } else if let Ok(data) = fs::read(&p) {
                    if write_atomic(&dst, &data).is_ok() {
                        let _ = fs::remove_file(&p);
                        moved_any = true;
                    }
                }
            }
        }
    }

    for ext in ["plug", "hash", "integrity", "toml"] {
        let p = plugins_dir.join(format!("{}.{}", plugin_name, ext));
        if p.exists() && p.is_file() {
            let dst = q_dir.join(format!("{}.{}", plugin_name, ext));
            let _ = fs::remove_file(&dst);
            if fs::rename(&p, &dst).is_ok() {
                moved_any = true;
            }
        }
    }

    let manifest_block = extract_and_strip_plugin_from_manifest(plugins_dir, plugin_name);
    let meta = QuarantineMeta {
        name: plugin_name.to_string(),
        installed_version: installed_ver.to_string(),
        latest_version: latest_ver.to_string(),
        quarantined_at: now_secs,
        reason: reason.to_string(),
        manifest_block,
    };
    if let Ok(meta_bytes) = serde_json::to_vec_pretty(&meta) {
        let _ = write_atomic(&q_dir.join("quarantine_meta.json"), &meta_bytes);
    }
    moved_any || sub_dir.exists()
}

pub fn restore_quarantined_plugin_in(plugins_dir: &Path, plugin_name: &str) -> Result<String, String> {
    let q_dir = quarantine_root_for(plugins_dir).join(plugin_name);
    if !q_dir.exists() || !q_dir.is_dir() {
        return Err(format!("No quarantined artifacts found for '{}'.", plugin_name));
    }

    let meta_path = q_dir.join("quarantine_meta.json");
    let meta = fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str::<QuarantineMeta>(&s).ok());

    let dest_dir = plugins_dir.join(plugin_name);
    fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("Failed to create restore directory: {}", e))?;

    let mut restored_files = 0usize;
    if let Ok(entries) = fs::read_dir(&q_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname == "quarantine_meta.json" {
                continue;
            }
            let dst = dest_dir.join(fname);
            if fs::rename(&p, &dst).is_err() {
                let data = fs::read(&p).map_err(|e| format!("Restore read error: {}", e))?;
                write_atomic(&dst, &data).map_err(|e| format!("Restore write error: {}", e))?;
                let _ = fs::remove_file(&p);
            }
            restored_files += 1;
        }
    }

    if let Some(ref m) = meta {
        if let Some(ref block) = m.manifest_block {
            let _ = reinsert_plugin_into_manifest(plugins_dir, plugin_name, block);
        }
    }
    let _ = fs::remove_dir_all(&q_dir);

    if restored_files == 0 {
        return Err(format!("Quarantine folder for '{}' was empty.", plugin_name));
    }
    Ok(meta
        .map(|m| m.installed_version)
        .unwrap_or_else(|| "1.0.0".to_string()))
}

pub fn purge_expired_plugin_in(plugins_dir: &Path, plugin_name: &str) -> bool {
    let _ = crate::ops::plugin_mgr::unload_plugin_by_name(plugin_name);

    let mut destroyed_any = false;
    let sub_dir = plugins_dir.join(plugin_name);
    if sub_dir.exists() && sub_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&sub_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if ext == "hash" || ext == "integrity" || ext == "toml" {
                    let _ = fs::remove_file(&p);
                    continue;
                }
                if fname.ends_with(".destroyed.enc") {
                    continue;
                }
                if let Ok(plain) = fs::read(&p) {
                    let encrypted = encrypt_bytes_authenticated_ephemeral(&plain);
                    if let Ok(mut f) = OpenOptions::new().write(true).truncate(true).open(&p) {
                        let _ = f.write_all(&encrypted);
                        let _ = f.sync_all();
                    }
                    let tombstone = sub_dir.join(format!("{}.destroyed.enc", plugin_name));
                    let _ = fs::remove_file(&tombstone);
                    let _ = fs::rename(&p, &tombstone);
                    destroyed_any = true;
                }
            }
        }
    }

    // encrypt or purge quarantined copy too if present
    let q_dir = quarantine_root_for(plugins_dir).join(plugin_name);
    if q_dir.exists() && q_dir.is_dir() {
        let _ = fs::create_dir_all(&sub_dir);
        if let Ok(entries) = fs::read_dir(&q_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if ext == "hash" || ext == "integrity" || ext == "toml" || fname == "quarantine_meta.json" {
                    let _ = fs::remove_file(&p);
                    continue;
                }
                if let Ok(plain) = fs::read(&p) {
                    let encrypted = encrypt_bytes_authenticated_ephemeral(&plain);
                    let tombstone = sub_dir.join(format!("{}.destroyed.enc", plugin_name));
                    if write_atomic(&tombstone, &encrypted).is_ok() {
                        destroyed_any = true;
                    }
                    let _ = fs::remove_file(&p);
                }
            }
        }
        let _ = fs::remove_dir_all(&q_dir);
    }

    for ext in ["plug", "hash", "integrity", "toml"] {
        let p = plugins_dir.join(format!("{}.{}", plugin_name, ext));
        if p.exists() && p.is_file() {
            if ext == "plug" {
                if let Ok(plain) = fs::read(&p) {
                    let encrypted = encrypt_bytes_authenticated_ephemeral(&plain);
                    if let Ok(mut f) = OpenOptions::new().write(true).truncate(true).open(&p) {
                        let _ = f.write_all(&encrypted);
                        let _ = f.sync_all();
                    }
                    let tombstone = plugins_dir.join(format!("{}.destroyed.enc", plugin_name));
                    let _ = fs::remove_file(&tombstone);
                    let _ = fs::rename(&p, &tombstone);
                    destroyed_any = true;
                }
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }

    let _ = extract_and_strip_plugin_from_manifest(plugins_dir, plugin_name);
    destroyed_any
}

#[derive(Debug, Clone)]
pub struct InstalledSnapshot {
    pub name: String,
    pub version: String,
    pub wasm_sha256: String,
}

fn can_auto_purge(tracker: &UpdateTrackerFile) -> bool {
    tracker.enforcement_mode == EnforcementMode::Purge && !tracker.integrity_anomaly
}

fn apply_expiry_action(
    tracker: &UpdateTrackerFile,
    plugins_dir: &Path,
    name: &str,
    installed_ver: &str,
    latest_ver: &str,
    effective_now: u64,
    emit_notices: bool,
) -> TrackedPluginStatus {
    if can_auto_purge(tracker) {
        purge_expired_plugin_in(plugins_dir, name);
        if emit_notices {
            print_error(&format!(
                "[PURGE v{}] Plugin '{}' exceeded 7-day update deadline; authenticated encrypted tombstone written & unloaded. Run /plug update {} for v{}.",
                UPDATE_ENGINE_VERSION, name, name, latest_ver
            ));
        }
        TrackedPluginStatus::SelfDestructed
    } else {
        quarantine_expired_plugin_in(
            plugins_dir,
            name,
            installed_ver,
            latest_ver,
            effective_now,
            "exceeded_7d_update_window",
        );
        if emit_notices {
            print_error(&format!(
                "[QUARANTINE v{}] Plugin '{}' exceeded 7-day update deadline; disconnected & moved to quarantine. Run /plug update {} for v{} (or /plug update restore {}).",
                UPDATE_ENGINE_VERSION, name, name, latest_ver, name
            ));
        }
        TrackedPluginStatus::Quarantined
    }
}

fn evaluate_tracker_against_plugins(
    tracker: &mut UpdateTrackerFile,
    plugins_dir: &Path,
    installed: &[InstalledSnapshot],
    repo: Option<&CloudRepo>,
    now_secs: u64,
    emit_notices: bool,
) -> (BTreeMap<String, String>, bool) {
    let mut countdowns = BTreeMap::new();
    let mut any_outdated = false;
    let effective_now = now_secs.max(tracker.highest_seen_clock);
    tracker.highest_seen_clock = effective_now;

    if let Some(cloud) = repo {
        for cloud_p in &cloud.plugins {
            let Some(local) = installed.iter().find(|l| l.name == cloud_p.name) else {
                if let Some(rec) = tracker.plugins.get(&cloud_p.name) {
                    if matches!(
                        rec.status,
                        TrackedPluginStatus::Quarantined | TrackedPluginStatus::SelfDestructed
                    ) {
                        countdowns.insert(cloud_p.name.clone(), "QUARANTINED".to_string());
                    }
                }
                continue;
            };

            let remote_sha = cloud_p.sha256.clone().unwrap_or_default();
            if compare_versions(&local.version, &cloud_p.version) {
                tracker.plugins.insert(
                    local.name.clone(),
                    TrackedPluginRecord {
                        name: local.name.clone(),
                        installed_version: local.version.clone(),
                        installed_sha256: local.wasm_sha256.clone(),
                        latest_version: cloud_p.version.clone(),
                        latest_sha256: remote_sha,
                        latest_permissions_hash: cloud_p.permissions_hash.clone(),
                        first_seen_outdated_at: None,
                        deadline_at: None,
                        status: TrackedPluginStatus::Current,
                        quarantined_at: None,
                        self_destructed_at: None,
                    },
                );
                continue;
            }

            let is_newer_ver = compare_versions(&cloud_p.version, &local.version);
            let is_patch_sha = cloud_p.version == local.version
                && !remote_sha.is_empty()
                && remote_sha != local.wasm_sha256;

            if is_newer_ver || is_patch_sha {
                any_outdated = true;
                let (first_seen, deadline) = match tracker.plugins.get(&local.name) {
                    Some(prev)
                        if prev.status != TrackedPluginStatus::Current
                            && prev.first_seen_outdated_at.is_some() =>
                    {
                        let fs_at = prev.first_seen_outdated_at.unwrap();
                        let dl = prev
                            .deadline_at
                            .map(|d| d.min(fs_at.saturating_add(SUNSET_WINDOW_SECS)))
                            .unwrap_or_else(|| fs_at.saturating_add(SUNSET_WINDOW_SECS));
                        (fs_at, dl)
                    }
                    _ => (effective_now, effective_now.saturating_add(SUNSET_WINDOW_SECS)),
                };

                if effective_now >= deadline {
                    let final_status = apply_expiry_action(
                        tracker,
                        plugins_dir,
                        &local.name,
                        &local.version,
                        &cloud_p.version,
                        effective_now,
                        emit_notices,
                    );
                    let q_ts = if final_status == TrackedPluginStatus::Quarantined {
                        Some(effective_now)
                    } else {
                        None
                    };
                    let d_ts = if final_status == TrackedPluginStatus::SelfDestructed {
                        Some(effective_now)
                    } else {
                        None
                    };
                    tracker.plugins.insert(
                        local.name.clone(),
                        TrackedPluginRecord {
                            name: local.name.clone(),
                            installed_version: local.version.clone(),
                            installed_sha256: local.wasm_sha256.clone(),
                            latest_version: cloud_p.version.clone(),
                            latest_sha256: remote_sha,
                            latest_permissions_hash: cloud_p.permissions_hash.clone(),
                            first_seen_outdated_at: Some(first_seen),
                            deadline_at: Some(deadline),
                            status: final_status,
                            quarantined_at: q_ts,
                            self_destructed_at: d_ts,
                        },
                    );
                    countdowns.insert(local.name.clone(), "EXPIRED".to_string());
                } else {
                    let remaining = deadline.saturating_sub(effective_now);
                    let rem_str = format_remaining(remaining);
                    let action_word = if can_auto_purge(tracker) {
                        "before purge"
                    } else {
                        "before quarantine"
                    };
                    tracker.plugins.insert(
                        local.name.clone(),
                        TrackedPluginRecord {
                            name: local.name.clone(),
                            installed_version: local.version.clone(),
                            installed_sha256: local.wasm_sha256.clone(),
                            latest_version: cloud_p.version.clone(),
                            latest_sha256: remote_sha,
                            latest_permissions_hash: cloud_p.permissions_hash.clone(),
                            first_seen_outdated_at: Some(first_seen),
                            deadline_at: Some(deadline),
                            status: TrackedPluginStatus::UpdatePending,
                            quarantined_at: None,
                            self_destructed_at: None,
                        },
                    );
                    countdowns.insert(local.name.clone(), rem_str.clone());
                    if emit_notices {
                        print_info(&format!(
                            "[UPDATE v{}] Plugin '{}' update available: v{} -> v{} ({} {}). Run: /plug update {}",
                            UPDATE_ENGINE_VERSION,
                            local.name,
                            local.version,
                            cloud_p.version,
                            rem_str,
                            action_word,
                            local.name
                        ));
                    }
                }
            } else {
                tracker.plugins.insert(
                    local.name.clone(),
                    TrackedPluginRecord {
                        name: local.name.clone(),
                        installed_version: local.version.clone(),
                        installed_sha256: local.wasm_sha256.clone(),
                        latest_version: cloud_p.version.clone(),
                        latest_sha256: remote_sha,
                        latest_permissions_hash: cloud_p.permissions_hash.clone(),
                        first_seen_outdated_at: None,
                        deadline_at: None,
                        status: TrackedPluginStatus::Current,
                        quarantined_at: None,
                        self_destructed_at: None,
                    },
                );
            }
        }
    } else {
        // evaluate cached deadlines offline without waiting for live network
        let tracker_ro = tracker.clone();
        let mut to_expire = Vec::new();
        for (name, rec) in tracker.plugins.iter_mut() {
            if rec.status == TrackedPluginStatus::UpdatePending {
                if let Some(deadline) = rec.deadline_at {
                    any_outdated = true;
                    if effective_now >= deadline {
                        let iv = rec.installed_version.clone();
                        let lv = rec.latest_version.clone();
                        to_expire.push((name.clone(), iv, lv));
                        countdowns.insert(name.clone(), "EXPIRED".to_string());
                    } else {
                        let rem = format_remaining(deadline.saturating_sub(effective_now));
                        countdowns.insert(name.clone(), rem.clone());
                        if emit_notices {
                            print_info(&format!(
                                "[UPDATE v{}] Cached update for '{}': v{} -> v{} ({} remaining).",
                                UPDATE_ENGINE_VERSION, name, rec.installed_version, rec.latest_version, rem
                            ));
                        }
                    }
                }
            }
        }
        for (name, iv, lv) in to_expire {
            let final_status = apply_expiry_action(
                &tracker_ro,
                plugins_dir,
                &name,
                &iv,
                &lv,
                effective_now,
                emit_notices,
            );
            if let Some(rec) = tracker.plugins.get_mut(&name) {
                rec.status = final_status.clone();
                if final_status == TrackedPluginStatus::Quarantined {
                    rec.quarantined_at = Some(effective_now);
                } else {
                    rec.self_destructed_at = Some(effective_now);
                }
            }
        }
    }

    (countdowns, any_outdated)
}

fn current_installed_snapshots() -> Vec<InstalledSnapshot> {
    crate::ops::plugin_mgr::get_loaded_plugins_full()
        .into_iter()
        .map(|(name, _, version, wasm_sha256)| InstalledSnapshot {
            name,
            version,
            wasm_sha256,
        })
        .collect()
}

pub fn process_verified_registry_snapshot(
    registry_json: &str,
    etag: Option<String>,
    emit_notices: bool,
) -> BTreeMap<String, String> {
    let _guard = TRACKER_IO_LOCK.lock().unwrap();
    let Some(tracker_path) = tracker_file_path() else {
        return BTreeMap::new();
    };
    let Some(plugins_dir) = get_plugins_dir() else {
        return BTreeMap::new();
    };
    let now = system_epoch_secs();
    let (mut tracker, tampered) = load_or_create_tracker_at(&tracker_path, now);
    if tampered && emit_notices {
        print_error(&format!(
            "[SECURITY-WARNING] Update tracker v{} seal mismatch detected; enforcing quarantine-only safety mode.",
            UPDATE_ENGINE_VERSION
        ));
    }

    let parsed_repo = serde_json::from_str::<CloudRepo>(registry_json).ok();
    let repo_for_eval = if let Some(ref repo) = parsed_repo {
        match verify_repo_freshness(&mut tracker, repo, now) {
            Ok(()) => {
                tracker.cached_registry_json = Some(registry_json.to_string());
                if etag.is_some() {
                    tracker.etag = etag;
                }
                tracker.last_online_sync_epoch = now;
                Some(repo)
            }
            Err(freeze_err) => {
                tracker.integrity_anomaly = true;
                tracker.last_status = "freshness_rejected".to_string();
                if emit_notices {
                    print_error(&format!("[SECURITY-WARNING] {}", freeze_err));
                }
                None
            }
        }
    } else {
        None
    };
    tracker.last_check_epoch = now;

    let installed = current_installed_snapshots();
    let (countdowns, any_outdated) = evaluate_tracker_against_plugins(
        &mut tracker,
        &plugins_dir,
        &installed,
        repo_for_eval,
        now,
        emit_notices,
    );
    if !matches!(tracker.last_status.as_str(), "freshness_rejected" | "seal_mismatch") {
        tracker.last_status = if any_outdated {
            "updates_available".to_string()
        } else {
            "up_to_date".to_string()
        };
    }
    save_tracker_at(&tracker_path, &mut tracker);
    countdowns
}

pub fn mark_plugin_updated(name: &str, version: &str, wasm_sha256: &str) {
    let _guard = TRACKER_IO_LOCK.lock().unwrap();
    let Some(tracker_path) = tracker_file_path() else {
        return;
    };
    if let Some(plugins_dir) = get_plugins_dir() {
        let q_dir = quarantine_root_for(&plugins_dir).join(name);
        if q_dir.exists() {
            let _ = fs::remove_dir_all(&q_dir);
        }
    }
    let now = system_epoch_secs();
    let (mut tracker, _) = load_or_create_tracker_at(&tracker_path, now);
    tracker.plugins.insert(
        name.to_string(),
        TrackedPluginRecord {
            name: name.to_string(),
            installed_version: version.to_string(),
            installed_sha256: wasm_sha256.to_string(),
            latest_version: version.to_string(),
            latest_sha256: wasm_sha256.to_string(),
            latest_permissions_hash: None,
            first_seen_outdated_at: None,
            deadline_at: None,
            status: TrackedPluginStatus::Current,
            quarantined_at: None,
            self_destructed_at: None,
        },
    );
    let any_pending = tracker
        .plugins
        .values()
        .any(|p| p.status != TrackedPluginStatus::Current);
    tracker.last_status = if any_pending {
        "updates_available".to_string()
    } else {
        "up_to_date".to_string()
    };
    save_tracker_at(&tracker_path, &mut tracker);
}

fn parse_http_date_epoch(header: &str) -> Option<u64> {
    // parse rfc7231 imf-fixdate "Day, DD Mon YYYY HH:MM:SS GMT" as sanity clock floor
    let parts: Vec<&str> = header.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let mon: i64 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hh: i64 = hms[0].parse().ok()?;
    let mm: i64 = hms[1].parse().ok()?;
    let ss: i64 = hms[2].parse().ok()?;

    // civil days since 1970-01-01
    let y = year - if mon <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (mon + if mon > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    u64::try_from(secs).ok()
}

fn fetch_bytes_with_timeout(
    url: &str,
    if_none_match: Option<&str>,
) -> Result<(u16, Option<String>, Option<u64>, Vec<u8>), String> {
    enforce_https(url)?;
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(2))
        .timeout_read(Duration::from_secs(3))
        .timeout_write(Duration::from_secs(2))
        .build();

    let mut req = agent
        .get(url)
        .set("Cache-Control", "no-cache")
        .set("User-Agent", "plugxel-updater/1.0.0");
    if let Some(etag) = if_none_match {
        req = req.set("If-None-Match", etag);
    }

    match req.call() {
        Ok(resp) => {
            let status = resp.status();
            let next_etag = resp.header("ETag").map(|s| s.to_string());
            let server_date = resp.header("Date").and_then(parse_http_date_epoch);
            let mut bytes = Vec::new();
            let _ = resp.into_reader().take(2 * 1024 * 1024).read_to_end(&mut bytes);
            Ok((status, next_etag, server_date, bytes))
        }
        Err(ureq::Error::Status(304, resp)) => {
            let next_etag = resp.header("ETag").map(|s| s.to_string());
            let server_date = resp.header("Date").and_then(parse_http_date_epoch);
            Ok((304, next_etag, server_date, Vec::new()))
        }
        Err(e) => Err(format!("network unavailable: {}", e)),
    }
}

pub fn sync_registry_once(emit_notices: bool) -> Result<Option<CloudRepo>, String> {
    let registry_url = resolve_registry_url();
    let cached_etag = {
        let _guard = TRACKER_IO_LOCK.lock().unwrap();
        tracker_file_path().and_then(|p| {
            if !p.exists() {
                return None;
            }
            let now = system_epoch_secs();
            let (t, _) = load_or_create_tracker_at(&p, now);
            t.etag
        })
    };

    match fetch_bytes_with_timeout(&registry_url, cached_etag.as_deref()) {
        Ok((304, next_etag, server_date, _)) => {
            let _guard = TRACKER_IO_LOCK.lock().unwrap();
            let Some(tracker_path) = tracker_file_path() else {
                return Ok(None);
            };
            let Some(plugins_dir) = get_plugins_dir() else {
                return Ok(None);
            };
            let now = system_epoch_secs().max(server_date.unwrap_or(0));
            let (mut tracker, _) = load_or_create_tracker_at(&tracker_path, now);
            if next_etag.is_some() {
                tracker.etag = next_etag;
            }
            tracker.last_check_epoch = now;
            tracker.last_online_sync_epoch = now;
            let cached_repo = tracker
                .cached_registry_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<CloudRepo>(s).ok());
            let repo_ref = cached_repo
                .as_ref()
                .filter(|r| verify_repo_freshness(&mut tracker, r, now).is_ok());
            let installed = current_installed_snapshots();
            let (_, any_outdated) = evaluate_tracker_against_plugins(
                &mut tracker,
                &plugins_dir,
                &installed,
                repo_ref,
                now,
                emit_notices,
            );
            tracker.last_status = if any_outdated {
                "updates_available".to_string()
            } else {
                "up_to_date".to_string()
            };
            save_tracker_at(&tracker_path, &mut tracker);
            Ok(cached_repo)
        }
        Ok((200, next_etag, server_date, body)) => {
            let sig_url = format!("{}.minisig", registry_url);
            let sig_bytes_opt = match fetch_bytes_with_timeout(&sig_url, None) {
                Ok((200, _, _, sb)) => Some(sb),
                _ => None,
            };
            if let Err(e) = verify_registry_bytes(&registry_url, &body, sig_bytes_opt.as_deref()) {
                let _guard = TRACKER_IO_LOCK.lock().unwrap();
                if let Some(tp) = tracker_file_path() {
                    let now = system_epoch_secs().max(server_date.unwrap_or(0));
                    let (mut t, _) = load_or_create_tracker_at(&tp, now);
                    t.last_check_epoch = now;
                    t.integrity_anomaly = true;
                    t.last_status = "verify_failed".to_string();
                    save_tracker_at(&tp, &mut t);
                }
                return Err(e);
            }
            let text = String::from_utf8(body).map_err(|e| format!("Invalid UTF-8 registry: {}", e))?;
            let repo = serde_json::from_str::<CloudRepo>(&text)
                .map_err(|e| format!("Invalid registry JSON: {}", e))?;
            if let Some(sd) = server_date {
                let _guard = TRACKER_IO_LOCK.lock().unwrap();
                if let Some(tp) = tracker_file_path() {
                    let (mut t, _) = load_or_create_tracker_at(&tp, sd);
                    if t.highest_seen_clock < sd {
                        t.highest_seen_clock = sd;
                        save_tracker_at(&tp, &mut t);
                    }
                }
            }
            process_verified_registry_snapshot(&text, next_etag, emit_notices);
            Ok(Some(repo))
        }
        Ok((code, _, _, _)) => Err(format!("Unexpected HTTP status {} from registry", code)),
        Err(net_err) => {
            // offline or unreachable: inspect verified local bundle if present beside binary
            if let Some(local_reg) = crate::ops::cmds::c_plug::check::find_local_file("pluglists.json") {
                if is_loopback_registry(&registry_url) {
                    if let Ok(text) = fs::read_to_string(&local_reg) {
                        if let Ok(repo) = serde_json::from_str::<CloudRepo>(&text) {
                            process_verified_registry_snapshot(&text, None, emit_notices);
                            return Ok(Some(repo));
                        }
                    }
                } else {
                    let local_sig = local_reg.with_extension("json.minisig");
                    if local_sig.exists() {
                        if let (Ok(body), Ok(sig)) = (fs::read(&local_reg), fs::read(&local_sig)) {
                            if verify_registry_bytes(&registry_url, &body, Some(&sig)).is_ok() {
                                if let Ok(text) = String::from_utf8(body) {
                                    if let Ok(repo) = serde_json::from_str::<CloudRepo>(&text) {
                                        process_verified_registry_snapshot(&text, None, emit_notices);
                                        return Ok(Some(repo));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // defer online sync while keeping cached offline countdowns active
            let _guard = TRACKER_IO_LOCK.lock().unwrap();
            if let (Some(tp), Some(plugins_dir)) = (tracker_file_path(), get_plugins_dir()) {
                let now = system_epoch_secs();
                let (mut tracker, _) = load_or_create_tracker_at(&tp, now);
                tracker.last_check_epoch = now;
                tracker.last_status = "deferred_offline".to_string();
                let cached_repo = tracker
                    .cached_registry_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<CloudRepo>(s).ok());
                let installed = current_installed_snapshots();
                evaluate_tracker_against_plugins(
                    &mut tracker,
                    &plugins_dir,
                    &installed,
                    cached_repo.as_ref(),
                    now,
                    emit_notices,
                );
                save_tracker_at(&tp, &mut tracker);
            }
            Err(net_err)
        }
    }
}

pub fn init_and_spawn_watcher() {
    {
        let _guard = TRACKER_IO_LOCK.lock().unwrap();
        if let (Some(tp), Some(plugins_dir)) = (tracker_file_path(), get_plugins_dir()) {
            let now = system_epoch_secs();
            let (mut tracker, tampered) = load_or_create_tracker_at(&tp, now);
            if tampered {
                print_error(&format!(
                    "[SECURITY-WARNING] Update tracker v{} seal mismatch detected; forcing quarantine-safe recovery.",
                    UPDATE_ENGINE_VERSION
                ));
            }
            let cached_repo = tracker
                .cached_registry_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<CloudRepo>(s).ok());
            let installed = current_installed_snapshots();
            evaluate_tracker_against_plugins(
                &mut tracker,
                &plugins_dir,
                &installed,
                cached_repo.as_ref(),
                now,
                true,
            );
            save_tracker_at(&tp, &mut tracker);
        }
    }

    if std::env::var("PLUGXEL_NO_AUTO_UPDATE").ok().as_deref() == Some("1") {
        return;
    }
    if WATCHER_STARTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(250));
        let interval_secs = std::env::var("PLUGXEL_UPDATE_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map(|s| s.max(2))
            .unwrap_or(DEFAULT_CHECK_INTERVAL_SECS);

        loop {
            if crate::ops::proc::c_is_running() == 0 {
                break;
            }
            let _ = sync_registry_once(true);

            let slices = interval_secs * 4;
            for _ in 0..slices {
                if crate::ops::proc::c_is_running() == 0 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    });
}

fn resolve_plugin_identifier(input: &str) -> String {
    let trimmed = input.trim();
    if let Ok(sess) = SESSION_PLUGINS.lock() {
        if let Some((name, _, _)) = sess.get(trimmed) {
            return name.clone();
        }
    }
    for (name, sess_hash, _, _) in crate::ops::plugin_mgr::get_loaded_plugins_full() {
        if sess_hash == trimmed || name.eq_ignore_ascii_case(trimmed) {
            return name;
        }
    }
    trimmed.to_string()
}

fn find_cloud_plugin<'a>(repo: &'a CloudRepo, name_or_hash: &str) -> Option<&'a CloudPlugin> {
    let resolved = resolve_plugin_identifier(name_or_hash);
    repo.plugins
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(&resolved))
}

pub fn cleanup_superseded_plugin_files(plugin_name: &str, keep_session_hash: &str) {
    let Some(plugins_dir) = get_plugins_dir() else {
        return;
    };
    let q_dir = quarantine_root_for(&plugins_dir).join(plugin_name);
    if q_dir.exists() {
        let _ = fs::remove_dir_all(&q_dir);
    }
    let dir = plugins_dir.join(plugin_name);
    if !dir.exists() {
        return;
    }
    let keep_bin = format!("{}.{}", plugin_name, keep_session_hash);
    let keep_hash = format!("{}.hash", plugin_name);
    let keep_int = format!("{}.integrity", plugin_name);
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname != keep_bin && fname != keep_hash && fname != keep_int {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

pub fn cmd_plug_update(sub_args: &str) -> i32 {
    let arg = sub_args.trim();

    if arg.eq_ignore_ascii_case("status") || arg.eq_ignore_ascii_case("quarantine") {
        let _guard = TRACKER_IO_LOCK.lock().unwrap();
        let Some(tp) = tracker_file_path() else {
            print_error("Failed to resolve plugxel root directory.");
            return -1;
        };
        let now = system_epoch_secs();
        let (tracker, _) = load_or_create_tracker_at(&tp, now);
        let mode_str = match tracker.enforcement_mode {
            EnforcementMode::Quarantine => "quarantine (default safe mode)",
            EnforcementMode::Purge => {
                if tracker.integrity_anomaly {
                    "quarantine (downgraded from purge due to anomaly)"
                } else {
                    "purge (opt-in cryptographic tombstone)"
                }
            }
        };
        print_info(&format!(
            "Plugxel Plugin Updater v{} ({})",
            tracker.version,
            tp.display()
        ));
        print_info(&format!(
            "  State: {} | Policy: {} | Last Check: {} | Last Sync: {}",
            tracker.last_status, mode_str, tracker.last_check_epoch, tracker.last_online_sync_epoch
        ));
        if let Some(ref rv) = tracker.highest_seen_repo_version {
            print_info(&format!(
                "  Signed Repo Floor: v{} (seq {})",
                rv, tracker.highest_seen_repo_seq
            ));
        }
        if tracker.plugins.is_empty() {
            print_info("  No tracked plugins recorded yet (run /plug* to scan registry).");
        } else {
            for rec in tracker.plugins.values() {
                let detail = match rec.status {
                    TrackedPluginStatus::Current => format!("Current (v{})", rec.installed_version),
                    TrackedPluginStatus::UpdatePending => {
                        let rem = rec
                            .deadline_at
                            .map(|d| format_remaining(d.saturating_sub(now.max(tracker.highest_seen_clock))))
                            .unwrap_or_else(|| "pending".to_string());
                        format!("Outdated: v{} -> v{} ({})", rec.installed_version, rec.latest_version, rem)
                    }
                    TrackedPluginStatus::Quarantined => format!(
                        "QUARANTINED & DISCONNECTED (was v{}, latest v{})",
                        rec.installed_version, rec.latest_version
                    ),
                    TrackedPluginStatus::SelfDestructed => format!(
                        "PURGED & ENCRYPTED (was v{}, latest v{})",
                        rec.installed_version, rec.latest_version
                    ),
                };
                print_info(&format!("  - {}: {}", rec.name, detail));
            }
        }
        return 0;
    }

    if let Some(target) = arg
        .strip_prefix("restore ")
        .or_else(|| arg.strip_prefix("RESTORE "))
    {
        let raw_name = target.trim();
        if raw_name.is_empty() {
            print_error("Usage: /plug update restore <plugin|hash>");
            return -1;
        }
        let resolved_name = resolve_plugin_identifier(raw_name);
        let name = resolved_name.as_str();
        let Some(plugins_dir) = get_plugins_dir() else {
            print_error("Failed to resolve plugins directory.");
            return -1;
        };
        match restore_quarantined_plugin_in(&plugins_dir, name) {
            Ok(ver) => {
                if let Some(p_str) = plugins_dir.to_str() {
                    crate::ops::plugin_mgr::init_plugins(p_str);
                }
                let _guard = TRACKER_IO_LOCK.lock().unwrap();
                if let Some(tp) = tracker_file_path() {
                    let now = system_epoch_secs();
                    let (mut tracker, _) = load_or_create_tracker_at(&tp, now);
                    if let Some(rec) = tracker.plugins.get_mut(name) {
                        rec.status = TrackedPluginStatus::UpdatePending;
                        rec.quarantined_at = None;
                        rec.first_seen_outdated_at = Some(now);
                        rec.deadline_at = Some(now.saturating_add(SUNSET_WINDOW_SECS));
                    }
                    save_tracker_at(&tp, &mut tracker);
                }
                print_info(&format!(
                    "[UPDATE v{}] Restored '{}' (v{}) from quarantine; 7-day update window refreshed.",
                    UPDATE_ENGINE_VERSION, name, ver
                ));
                return 0;
            }
            Err(e) => {
                print_error(&format!("[UPDATE v{}] {}", UPDATE_ENGINE_VERSION, e));
                return -1;
            }
        }
    }

    if let Some(target) = arg
        .strip_prefix("purge ")
        .or_else(|| arg.strip_prefix("PURGE "))
    {
        let raw_name = target.trim();
        if raw_name.is_empty() {
            print_error("Usage: /plug update purge <plugin|hash>");
            return -1;
        }
        let resolved_name = resolve_plugin_identifier(raw_name);
        let name = resolved_name.as_str();
        let Some(plugins_dir) = get_plugins_dir() else {
            print_error("Failed to resolve plugins directory.");
            return -1;
        };
        let purged = purge_expired_plugin_in(&plugins_dir, name);
        let _guard = TRACKER_IO_LOCK.lock().unwrap();
        if let Some(tp) = tracker_file_path() {
            let now = system_epoch_secs();
            let (mut tracker, _) = load_or_create_tracker_at(&tp, now);
            if let Some(rec) = tracker.plugins.get_mut(name) {
                rec.status = TrackedPluginStatus::SelfDestructed;
                rec.self_destructed_at = Some(now);
            }
            save_tracker_at(&tp, &mut tracker);
        }
        if purged {
            print_info(&format!(
                "[PURGE v{}] Encrypted & purged '{}' (.destroyed.enc written; key material zeroized).",
                UPDATE_ENGINE_VERSION, name
            ));
            return 0;
        }
        print_error(&format!("[PURGE v{}] No files found for '{}'.", UPDATE_ENGINE_VERSION, name));
        return -1;
    }

    print_info(&format!("[UPDATE v{}] Checking repository for plugin updates...", UPDATE_ENGINE_VERSION));
    let repo_opt = match sync_registry_once(false) {
        Ok(r) => r,
        Err(e) => {
            print_info(&format!("[UPDATE v{}] Remote sync deferred ({}). Using cached state if available.", UPDATE_ENGINE_VERSION, e));
            let _guard = TRACKER_IO_LOCK.lock().unwrap();
            tracker_file_path()
                .and_then(|p| {
                    let now = system_epoch_secs();
                    let (t, _) = load_or_create_tracker_at(&p, now);
                    t.cached_registry_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<CloudRepo>(s).ok())
                })
        }
    };

    let Some(repo) = repo_opt else {
        print_error("[UPDATE v1.0.0] No verified registry manifest available offline.");
        return -1;
    };

    let tracker_snapshot = {
        let _guard = TRACKER_IO_LOCK.lock().unwrap();
        tracker_file_path().map(|tp| load_or_create_tracker_at(&tp, system_epoch_secs()).0)
    };
    let installed = current_installed_snapshots();

    let mut targets: Vec<CloudPlugin> = Vec::new();
    if !arg.is_empty() {
        if let Some(cp) = find_cloud_plugin(&repo, arg) {
            let quarantined_or_purged = tracker_snapshot
                .as_ref()
                .and_then(|t| t.plugins.get(&cp.name))
                .map_or(false, |r| {
                    matches!(
                        r.status,
                        TrackedPluginStatus::Quarantined | TrackedPluginStatus::SelfDestructed
                    )
                });
            let needs_update = quarantined_or_purged
                || installed
                    .iter()
                    .find(|l| l.name.eq_ignore_ascii_case(&cp.name))
                    .map_or(true, |l| {
                        compare_versions(&cp.version, &l.version)
                            || (cp.version == l.version
                                && cp.sha256.as_deref().map_or(false, |s| !s.is_empty() && s != l.wasm_sha256))
                    });
            if !needs_update {
                print_info(&format!("[UPDATE v{}] Plugin '{}' is already up to date (v{}).", UPDATE_ENGINE_VERSION, cp.name, cp.version));
                return 0;
            }
            targets.push(CloudPlugin {
                suite: cp.suite.clone(),
                name: cp.name.clone(),
                version: cp.version.clone(),
                author: cp.author.clone(),
                description: cp.description.clone(),
                official: cp.official,
                sha256: cp.sha256.clone(),
                permissions_hash: cp.permissions_hash.clone(),
            });
        } else {
            print_error(&format!("[UPDATE v{}] Plugin '{}' not found in verified registry.", UPDATE_ENGINE_VERSION, arg));
            return -1;
        }
    } else {
        for cp in &repo.plugins {
            let quarantined_or_purged = tracker_snapshot
                .as_ref()
                .and_then(|t| t.plugins.get(&cp.name))
                .map_or(false, |r| {
                    matches!(
                        r.status,
                        TrackedPluginStatus::Quarantined | TrackedPluginStatus::SelfDestructed
                    )
                });
            let outdated_installed = installed
                .iter()
                .find(|l| l.name == cp.name)
                .map_or(false, |l| {
                    compare_versions(&cp.version, &l.version)
                        || (cp.version == l.version
                            && cp.sha256.as_deref().map_or(false, |s| !s.is_empty() && s != l.wasm_sha256))
                });
            if quarantined_or_purged || outdated_installed {
                targets.push(CloudPlugin {
                    suite: cp.suite.clone(),
                    name: cp.name.clone(),
                    version: cp.version.clone(),
                    author: cp.author.clone(),
                    description: cp.description.clone(),
                    official: cp.official,
                    sha256: cp.sha256.clone(),
                    permissions_hash: cp.permissions_hash.clone(),
                });
            }
        }
    }

    if targets.is_empty() {
        print_info(&format!("[UPDATE v{}] All installed plugins are up to date.", UPDATE_ENGINE_VERSION));
        return 0;
    }

    let mut rc_all = 0;
    for tp in targets {
        let sha = tp.sha256.clone().unwrap_or_default();
        let sess_hash = rand_hash(&tp.name);
        print_info(&format!("[UPDATE v{}] Updating '{}' to v{}...", UPDATE_ENGINE_VERSION, tp.name, tp.version));
        let rc = super::install_plugin_manually(
            &tp.name,
            &sess_hash,
            &sha,
            tp.permissions_hash.as_deref(),
            false,
        );
        if rc == 0 {
            cleanup_superseded_plugin_files(&tp.name, &sess_hash);
            mark_plugin_updated(&tp.name, &tp.version, &sha);
        } else {
            rc_all = -1;
        }
    }
    rc_all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_repo(ver: &str, sha: &str) -> CloudRepo {
        CloudRepo {
            repo_version: "1.0.0".to_string(),
            repo_seq: Some(10),
            expires_at: None,
            suites: BTreeMap::new(),
            plugins: vec![CloudPlugin {
                suite: None,
                name: "demoPlug".to_string(),
                version: ver.to_string(),
                author: "plugxel".to_string(),
                description: "demo".to_string(),
                official: true,
                sha256: Some(sha.to_string()),
                permissions_hash: None,
            }],
        }
    }

    #[test]
    fn test_tracker_hmac_seal_anomaly_prevents_immediate_dos_and_blocks_clock_rewind() {
        let tmp = std::env::temp_dir().join(format!("plugxel_upd_test1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let tp = tmp.join("plugin_updates.json");

        let (mut tr, tampered) = load_or_create_tracker_at(&tp, 1_000_000);
        assert!(!tampered);
        assert_eq!(tr.version, "1.0.0");
        assert_eq!(tr.enforcement_mode, EnforcementMode::Quarantine);
        assert!(tp.exists());
        assert!(tracker_key_path_for(&tp).exists());

        tr.plugins.insert(
            "demoPlug".to_string(),
            TrackedPluginRecord {
                name: "demoPlug".to_string(),
                installed_version: "1.0.0".to_string(),
                installed_sha256: "oldsha".to_string(),
                latest_version: "1.1.0".to_string(),
                latest_sha256: "newsha".to_string(),
                latest_permissions_hash: None,
                first_seen_outdated_at: Some(1_000_000),
                deadline_at: Some(1_000_000 + SUNSET_WINDOW_SECS),
                status: TrackedPluginStatus::UpdatePending,
                quarantined_at: None,
                self_destructed_at: None,
            },
        );
        save_tracker_at(&tp, &mut tr);

        // backward system clock (500_000 < 1_000_000) must not unwind floor
        let (tr2, tampered2) = load_or_create_tracker_at(&tp, 500_000);
        assert!(!tampered2);
        assert_eq!(tr2.highest_seen_clock, 1_000_000);

        // manual tamper extending deadline trips hmac seal and blocks purge dos without expiring immediately
        let mut raw_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&tp).unwrap()).unwrap();
        raw_val["plugins"]["demoPlug"]["deadline_at"] = serde_json::json!(9_999_999_999u64);
        fs::write(&tp, serde_json::to_vec(&raw_val).unwrap()).unwrap();
        let (tr3, tampered3) = load_or_create_tracker_at(&tp, 1_000_100);
        assert!(tampered3);
        assert!(tr3.integrity_anomaly);
        assert!(!can_auto_purge(&tr3));
        assert_eq!(
            tr3.plugins.get("demoPlug").unwrap().deadline_at,
            Some(1_000_100 + SUNSET_WINDOW_SECS)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_7_day_quarantine_default_restore_and_authenticated_purge() {
        let tmp = std::env::temp_dir().join(format!("plugxel_upd_test2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let plugins_dir = tmp.join("plugins");
        let demo_dir = plugins_dir.join("demoPlug");
        fs::create_dir_all(&demo_dir).unwrap();

        let original_wasm = b"\0asm\x01\x00\x00\x00test_wasm_payload_bytes";
        let bin_path = demo_dir.join("demoPlug.deadbeef");
        fs::write(&bin_path, original_wasm).unwrap();
        fs::write(demo_dir.join("demoPlug.hash"), "deadbeef").unwrap();
        fs::write(demo_dir.join("demoPlug.integrity"), "wasm_sha256 = \"oldsha\"\n").unwrap();
        fs::write(
            plugins_dir.join("plugin.toml"),
            "[[plugin]]\nname = \"demoPlug\"\nversion = \"1.0.0\"\nauthor = \"plugxel\"\napi_version = \"0.1.2a\"\npermissions = []\n\n[[plugin]]\nname = \"keepMe\"\nversion = \"1.0.0\"\nauthor = \"plugxel\"\napi_version = \"0.1.2a\"\npermissions = []\n",
        )
        .unwrap();

        let installed = vec![InstalledSnapshot {
            name: "demoPlug".to_string(),
            version: "1.0.0".to_string(),
            wasm_sha256: "oldsha".to_string(),
        }];
        let repo = sample_repo("1.1.0", "newsha");
        let tp = tmp.join("plugin_updates.json");
        let (mut tracker, _) = load_or_create_tracker_at(&tp, 10_000);

        let (cd0, outdated0) =
            evaluate_tracker_against_plugins(&mut tracker, &plugins_dir, &installed, Some(&repo), 10_000, false);
        assert!(outdated0);
        assert_eq!(cd0.get("demoPlug").map(|s| s.as_str()), Some("7d 0h left"));

        // day 7 + 1s offline: default mode quarantines plugin and disconnects it safely
        let (cd7, _) = evaluate_tracker_against_plugins(
            &mut tracker,
            &plugins_dir,
            &installed,
            None,
            10_000 + SUNSET_WINDOW_SECS + 1,
            false,
        );
        assert_eq!(cd7.get("demoPlug").map(|s| s.as_str()), Some("EXPIRED"));
        assert_eq!(
            tracker.plugins.get("demoPlug").unwrap().status,
            TrackedPluginStatus::Quarantined
        );
        assert!(!bin_path.exists());
        assert!(quarantine_root_for(&plugins_dir).join("demoPlug").join("demoPlug.deadbeef").exists());
        let toml_q = fs::read_to_string(plugins_dir.join("plugin.toml")).unwrap();
        assert!(!toml_q.contains("demoPlug"));
        assert!(toml_q.contains("keepMe"));

        // restore recovers plugin safely cleanly
        let restored_ver = restore_quarantined_plugin_in(&plugins_dir, "demoPlug").unwrap();
        assert_eq!(restored_ver, "1.0.0");
        assert!(bin_path.exists());
        assert!(fs::read_to_string(plugins_dir.join("plugin.toml")).unwrap().contains("demoPlug"));

        // explicit purge creates authenticated container (.destroyed.enc) without plaintext header
        assert!(purge_expired_plugin_in(&plugins_dir, "demoPlug"));
        assert!(!bin_path.exists());
        let tombstone = demo_dir.join("demoPlug.destroyed.enc");
        assert!(tombstone.exists());
        let enc_bytes = fs::read(&tombstone).unwrap();
        assert!(enc_bytes.starts_with(DESTROY_MAGIC));
        assert_eq!(enc_bytes.len(), DESTROY_MAGIC.len() + original_wasm.len() + 32);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_tuf_freshness_rejects_seq_rollback_and_expired_manifest() {
        let mut tracker = UpdateTrackerFile::default();
        tracker.highest_seen_clock = 10_000;
        let mut repo1 = sample_repo("1.0.0", "sha1");
        repo1.repo_version = "2.0.0".to_string();
        repo1.repo_seq = Some(5);
        repo1.expires_at = Some(20_000);
        assert!(verify_repo_freshness(&mut tracker, &repo1, 10_000).is_ok());

        // sequence regression (freeze/replay) must fail
        let mut repo_replay = sample_repo("1.0.0", "sha0");
        repo_replay.repo_version = "2.0.0".to_string();
        repo_replay.repo_seq = Some(4);
        assert!(verify_repo_freshness(&mut tracker, &repo_replay, 10_100).is_err());

        // repo version regression must fail
        let mut repo_downgrade = sample_repo("1.0.0", "sha0");
        repo_downgrade.repo_version = "1.9.0".to_string();
        repo_downgrade.repo_seq = Some(6);
        assert!(verify_repo_freshness(&mut tracker, &repo_downgrade, 10_100).is_err());

        // expired signed manifest must fail even if seq increments
        let mut repo_expired = sample_repo("1.0.0", "sha2");
        repo_expired.repo_version = "2.1.0".to_string();
        repo_expired.repo_seq = Some(6);
        repo_expired.expires_at = Some(15_000);
        assert!(verify_repo_freshness(&mut tracker, &repo_expired, 16_000).is_err());
    }

    #[test]
    fn test_http_date_parser() {
        // 2026-12-09T00:00:00Z = 1796774400
        let parsed = parse_http_date_epoch("Wed, 09 Dec 2026 00:00:00 GMT");
        assert_eq!(parsed, Some(1_796_774_400));
    }

    #[test]
    fn test_resolve_plugin_identifier_by_session_hash() {
        {
            let mut sess = SESSION_PLUGINS.lock().unwrap();
            sess.insert(
                "deadbeef1234pYTB".to_string(),
                ("pYTB-adblock".to_string(), "sha".to_string(), None),
            );
        }
        assert_eq!(resolve_plugin_identifier("deadbeef1234pYTB"), "pYTB-adblock");
        assert_eq!(resolve_plugin_identifier("pYTB-adblock"), "pYTB-adblock");
        {
            let mut sess = SESSION_PLUGINS.lock().unwrap();
            sess.remove("deadbeef1234pYTB");
        }
    }
}
