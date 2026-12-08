use std::collections::HashMap;
use wasmer::{Instance, Module, Store, Function, imports, Memory, FunctionEnv, FunctionEnvMut};
use wasmer_compiler_cranelift::Cranelift;
use std::path::{Path, PathBuf};
use std::fs;
use std::cell::RefCell;
use once_cell::sync::Lazy;
use std::sync::{Mutex, Arc, mpsc};
use std::process::{Command, Stdio};
use std::io::{BufRead, BufReader};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use serde::{Deserialize, Serialize};
use toml;
use crate::ops::host::{
    print_info, print_error,
    add_tab, set_tab_cwd, set_tab_owner,
    get_current_print_tab, set_prompt_visibility,
    set_tab_status
};
use crate::ops::net::http_post_json;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;
const HOST_API_VERSION: &str = "0.1.2a";
// maximum allowed lengths for FFI string reads (prevent OOB/alloc DoS)
const MAX_FFI_STRING_LEN: usize = 64 * 1024;      // 64 KiB general
const MAX_ARGS_LEN: usize = 4096;                  // command args
const MAX_ENV_NAME_LEN: usize = 256;               // env var name
const MAX_URL_LEN: usize = 2048;                   // URL
const MAX_JSON_PAYLOAD_LEN: usize = 16 * 1024;     // JSON body
const MAX_RESPONSE_BUF_LEN: usize = 1024 * 1024;   // 1 MiB response buffer
const MAX_TAB_LABEL_LEN: usize = 256;              // tab label

// thread-local storage for current command args (avoids race between plugins)
thread_local! {
    static CURRENT_ARGS: RefCell<String> = RefCell::new(String::new());
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct AllowedCommand {
    pub path: String,
    pub args_pattern: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Manifest {
    #[serde(default)]
    pub suite: Option<String>,
    pub name: String,
    pub version: String,
    pub author: String,
    pub api_version: String,
    pub permissions: Vec<String>,
    pub allowed_commands: Option<Vec<AllowedCommand>>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct SuiteMetadata {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub plugins: Vec<String>,
}

fn resolve_binary_path(exe: &str) -> Option<PathBuf> {
    let path = Path::new(exe);
    if path.is_absolute() {
        return fs::canonicalize(path).ok();
    }
    
    if let Ok(cur) = std::env::current_dir() {
        let p = cur.join(exe);
        if p.exists() {
            return fs::canonicalize(p).ok();
        }
    }
    
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let sibling = dir.join(exe);
            if sibling.exists() {
                return fs::canonicalize(sibling).ok();
            }
        }
    }

    if let Some(plug_dir) = crate::ops::utils::get_plugins_dir() {
        if let Some(root) = plug_dir.parent() {
            let bin_candidate = root.join("bin").join(exe);
            if bin_candidate.exists() {
                return fs::canonicalize(bin_candidate).ok();
            }
        }
    }

    if let Ok(paths) = std::env::var("PATH") {
        for p in std::env::split_paths(&paths) {
            let bin_path = p.join(exe);
            if bin_path.exists() {
                return fs::canonicalize(bin_path).ok();
            }
            if cfg!(windows) {
                for ext in &[".exe", ".bat", ".cmd", ".com"] {
                    let bin_path_ext = p.join(format!("{}{}", exe, ext));
                    if bin_path_ext.exists() {
                        return fs::canonicalize(bin_path_ext).ok();
                    }
                }
            }
        }
    }
    None
}

static TRUSTED_PLUGIN_HASHES: &[&str] = &[
    include_str!("../../pterm_hash.txt"),
    include_str!("../../pYTB_adblock_hash.txt"),
];

#[derive(Deserialize, Clone, Debug)]
pub struct PluginManifest {
    pub plugin: Vec<Manifest>,
    #[serde(default)]
    pub suites: std::collections::BTreeMap<String, SuiteMetadata>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct SinglePluginManifest {
    pub plugin: Manifest,
}

// TOML format for .integrity sidecar
#[derive(Deserialize)]
struct IntegrityToml {
    wasm_sha256: String,
    permissions_hash: Option<String>,
}

pub struct Plugin {
    pub name: String,
    pub hash: String,
    pub manifest: Manifest,
    pub is_trusted: bool,
    store: Store,
    instance: Instance,
}


#[allow(dead_code)]
enum FdEntry {
    PreopenDir { path: PathBuf },
    File { file: fs::File, path: PathBuf },
    Dir { path: PathBuf },
}

struct Env {
    memory: Option<Memory>,
    permissions: Vec<String>,
    allowed_commands: Vec<AllowedCommand>,
    is_trusted: bool,
    scoped_dir: Option<PathBuf>,
    fd_table: Arc<Mutex<HashMap<i32, FdEntry>>>,
}

static PLUGINS: Lazy<Mutex<Vec<Plugin>>> = Lazy::new(|| Mutex::new(Vec::new()));
static PLUGIN_EXEC_LOCKS: Lazy<Mutex<std::collections::HashMap<String, Arc<Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(std::collections::HashMap::new()));
static TAB_CWDS: Lazy<Mutex<std::collections::HashMap<i32, String>>> = Lazy::new(|| Mutex::new(std::collections::HashMap::new()));
static TAB_LABELS: Lazy<Mutex<std::collections::HashMap<i32, String>>> = Lazy::new(|| Mutex::new(std::collections::HashMap::new()));

type Job = Box<dyn FnOnce() + Send + 'static>;

struct SimpleThreadPool {
    sender: mpsc::Sender<Job>,
}

impl SimpleThreadPool {
    fn new(size: usize) -> Self {
        let (sender, receiver) = mpsc::channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));

        for _ in 0..size {
            let receiver = Arc::clone(&receiver);
            std::thread::spawn(move || {
                loop {
                    let job = {
                        let Ok(lock) = receiver.lock() else { break };
                        match lock.recv() {
                            Ok(j) => j,
                            Err(_) => break,
                        }
                    };

                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        job();
                    }));
                }
            });
        }
        Self { sender }
    }

    fn execute<F>(&self, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let job = Box::new(f);
        let _ = self.sender.send(job);
    }
}

static POOL: Lazy<SimpleThreadPool> = Lazy::new(|| SimpleThreadPool::new(4));

fn plugin_exec_lock(name: &str) -> Arc<Mutex<()>> {
    let mut locks = PLUGIN_EXEC_LOCKS.lock().unwrap();
    locks
        .entry(name.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn import_requires_permission(name: &str) -> Option<&'static str> {
    match name {
        "host_exec" => Some("host_exec"),
        "host_add_tab" => Some("host_add_tab"),
        "host_set_tab_owner" => Some("host_set_tab_owner"),
        "host_get_tab_label" => Some("host_get_tab_label"),
        "get_env" => Some("get_env"),
        "net_post" => Some("net_post"),
        "host_get_platform" => Some("host_get_platform"),
        _ => None,
    }
}

fn has_permission(permissions: &[String], required: &str) -> bool {
    permissions.iter().any(|p| p == required)
}

pub fn init_plugins(plugins_dir: &str) {
    let path = Path::new(plugins_dir);
    
    {
        let mut plugins = PLUGINS.lock().unwrap();
        plugins.clear();
    }

    if !path.exists() {
        let _ = fs::create_dir_all(path);
        return;
    }

    let mut plug_files = Vec::new();

    fn walk_dir(dir: &Path, files: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk_dir(&p, files);
                } else if p.extension().map_or(false, |ext| ext == "hash") {
                    files.push(p);
                }
            }
        }
    }
    walk_dir(path, &mut plug_files);

    let dest_root = path.parent().unwrap_or(path);
    let marker_path = dest_root.join(".integrity_migration_v1_done");

    // phase 1.5 one-time global migration check
    if !marker_path.exists() {
        print_info("[SECURITY-WARNING] Global integrity migration started. Backfilling plugin .integrity files...");
        for p in &plug_files {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                let name = stem.split('.').next().unwrap_or(stem);
                let mut integrity_path = p.parent().unwrap().to_path_buf();
                integrity_path.push(format!("{}.integrity", name));
                if !integrity_path.exists() {
                    let hash_val = fs::read_to_string(p).unwrap_or_default().trim().to_string();
                    if !hash_val.is_empty() {
                        let wasm_path = p.with_extension(&hash_val);
                        if wasm_path.exists() {
                            if let Ok(bytes) = fs::read(&wasm_path) {
                                let sha256_hex = crate::ops::utils::calculate_buffer_sha256(&bytes);
                                // write in TOML format with wasm_sha256 only (permissions_hash comes
                                // from registry install, not from migration)
                                let integrity_content = format!("wasm_sha256 = \"{}\"\n", sha256_hex);
                                if let Err(e) = crate::ops::utils::write_atomic(&integrity_path, integrity_content.as_bytes()) {
                                    print_error(&format!("Migration failed to write integrity file for {}: {}", name, e));
                                } else {
                                    print_info(&format!("[SECURITY-WARNING] Generated integrity file for pre-existing plugin: {}", name));
                                }
                            }
                        }
                    }
                }
            }
        }

        // write marker atomically
        if let Err(e) = crate::ops::utils::write_atomic(&marker_path, b"v1_done") {
            print_error(&format!("Failed to write global migration marker: {}", e));
        } else {
            print_info("[SECURITY] Global integrity migration complete. Marker written.");
        }
    }

    let unified_manifest_path = path.join("plugin.toml");
    let mut manifest_map = std::collections::HashMap::new();
    if unified_manifest_path.exists() {
        if let Ok(content) = fs::read_to_string(&unified_manifest_path) {
            if let Ok(p_manifest) = toml::from_str::<PluginManifest>(&content) {
                for m in p_manifest.plugin {
                    manifest_map.insert(m.name.clone(), m);
                }
            } else {
                print_error(&format!("[SECURITY] Failed to parse unified manifest: {}", unified_manifest_path.display()));
            }
        }
    } else {
         print_error(&format!("[SECURITY] Missing unified manifest: {}", unified_manifest_path.display()));
    }

    for p in plug_files {
        let stem_opt = p.file_stem().and_then(|s| s.to_str());
        if let Some(stem) = stem_opt {
            if let Some(manifest) = manifest_map.get(stem) {
                let hash_val = fs::read_to_string(&p).unwrap_or_default().trim().to_string();
                let wasm_path = p.with_extension(&hash_val);
                if let Err(e) = load_plugin(&wasm_path, manifest, &hash_val) {
                     print_error(&format!("[WASM] Failed to load {}: {}", wasm_path.display(), e));
                }
            } else {
                let individual_toml = p.with_extension("toml");
                if individual_toml.exists() {
                    if let Ok(content) = fs::read_to_string(&individual_toml) {
                        if let Ok(single) = toml::from_str::<SinglePluginManifest>(&content) {
                            let hash_val = fs::read_to_string(&p).unwrap_or_default().trim().to_string();
                            let wasm_path = p.with_extension(&hash_val);
                            if let Err(e) = load_plugin(&wasm_path, &single.plugin, &hash_val) {
                                 print_error(&format!("[WASM] Failed to load {}: {}", wasm_path.display(), e));
                            }
                        } else {
                            print_error(&format!("[SECURITY] Invalid manifest format: {}", individual_toml.display()));
                        }
                    }
                } else {
                    print_error(&format!("[SECURITY] Missing manifest entry for {}", p.display()));
                }
            }
        }
    }
}


// normalize path for capability boundary compare
fn normalize_for_comparison(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy().to_lowercase();
        let stripped = if let Some(rest) = s.strip_prefix(r"\\?\\") {
            rest
        } else {
            &s
        };
        PathBuf::from(stripped.replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

// check if path is symlink or reparse point (junction / mount point)
fn is_reparse_or_symlink(path: &Path) -> bool {
    if path.is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if let Ok(meta) = path.symlink_metadata() {
            if meta.file_attributes() & 0x400 != 0 {
                return true;
            }
        }
    }
    false
}

// retrieve canonical path from open file handle via kernel
fn get_file_canonical_path(file: &fs::File) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::ffi::OsStringExt;
        extern "system" {
            fn GetFinalPathNameByHandleW(
                h_file: *mut std::ffi::c_void,
                file_path: *mut u16,
                max_path_len: u32,
                flags: u32,
            ) -> u32;
        }
        let handle = file.as_raw_handle();
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(
                handle as *mut _,
                buf.as_mut_ptr(),
                buf.len() as u32,
                0,
            )
        };
        if len == 0 || len >= buf.len() as u32 {
            return None;
        }
        let os_str = std::ffi::OsString::from_wide(&buf[..len as usize]);
        Some(PathBuf::from(os_str))
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        std::fs::read_link(format!("/proc/self/fd/{}", fd)).ok()
    }
}

// capability-based path resolution rooted at capability base_dir
// enforces wasi capability boundary: path must not escape base_dir
fn resolve_capability_path(base_dir: &Path, raw_path: &str, follow_symlinks: bool) -> Result<PathBuf, i32> {
    // 1. directory-relative capability lookup rejects rooted paths
    // guest path must be resolved relative to directory handle capability
    if raw_path.starts_with('/') || raw_path.starts_with('\\') || raw_path.contains(':') {
        return Err(76); // ENOTCAPABLE
    }

    let canonical_root = match base_dir.canonicalize() {
        Ok(c) => c,
        Err(_) => return Err(44), // ENOENT
    };
    let norm_root = normalize_for_comparison(&canonical_root);

    let mut current = canonical_root.clone();

    // 2. iterate path components relative to directory capability handle
    for comp in raw_path.split(|c| c == '/' || c == '\\') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            let norm_curr = normalize_for_comparison(&current);
            if norm_curr == norm_root {
                // capability boundary exceeded: cannot traverse above preopen root
                return Err(76); // ENOTCAPABLE
            }
            if !current.pop() {
                return Err(76); // ENOTCAPABLE
            }
            let norm_popped = normalize_for_comparison(&current);
            if !norm_popped.starts_with(&norm_root) {
                return Err(76); // ENOTCAPABLE
            }
            continue;
        }

        current.push(comp);

        // 3. check symlink / junction boundary during traversal
        if is_reparse_or_symlink(&current) {
            if !follow_symlinks {
                return Err(76); // ENOTCAPABLE
            }
            let target = match current.canonicalize() {
                Ok(t) => t,
                Err(_) => return Err(44),
            };
            let norm_target = normalize_for_comparison(&target);
            if !norm_target.starts_with(&norm_root) {
                // symlink target escapes capability root
                return Err(76); // ENOTCAPABLE
            }
            current = target;
        }
    }

    // 4. final capability boundary verification
    if current.exists() {
        let canon = match current.canonicalize() {
            Ok(c) => c,
            Err(_) => return Err(44),
        };
        let norm_canon = normalize_for_comparison(&canon);
        if !norm_canon.starts_with(&norm_root) {
            return Err(76); // ENOTCAPABLE
        }
        Ok(canon)
    } else {
        // path does not exist yet (e.g. O_CREAT)
        // ensure its parent exists and is within capability root
        if let Some(parent) = current.parent() {
            if parent.exists() {
                let canon_parent = match parent.canonicalize() {
                    Ok(cp) => cp,
                    Err(_) => return Err(44),
                };
                let norm_parent = normalize_for_comparison(&canon_parent);
                if !norm_parent.starts_with(&norm_root) {
                    return Err(76); // ENOTCAPABLE
                }
            } else {
                return Err(44);
            }
        }
        Ok(current)
    }
}

fn load_plugin(wasm_path: &Path, manifest: &Manifest, hash: &str) -> Result<(), Box<dyn std::error::Error>> {
    let wasm_bytes = fs::read(wasm_path)?;
    let sha256_hex = crate::ops::utils::calculate_buffer_sha256(&wasm_bytes);

    let mut is_trusted = false;
    if TRUSTED_PLUGIN_HASHES.iter().any(|h| {
        let trimmed = h.trim();
        !trimmed.is_empty() && trimmed == sha256_hex
    }) {
        is_trusted = true;
    }

    if !is_trusted {
        let stem_opt = wasm_path.file_stem().and_then(|s| s.to_str());
        let name = if let Some(stem) = stem_opt {
            stem.split('.').next().unwrap_or(stem)
        } else {
            manifest.name.as_str()
        };
        let integrity_path = wasm_path.parent().unwrap().join(format!("{}.integrity", name));
        if !integrity_path.exists() {
            return Err(format!("[SECURITY] Missing integrity sidecar for {}", name).into());
        }

        // parse integrity file — support TOML format (wasm_sha256 + permissions_hash)
        // fall back to legacy single-line SHA256 hex
        let integrity_raw = fs::read_to_string(&integrity_path)?.trim().to_string();
        let (expected_wasm_hash, expected_perms_hash) = if integrity_raw.starts_with("wasm_sha256") {
            // TOML format
            match toml::from_str::<IntegrityToml>(&integrity_raw) {
                Ok(t) => (t.wasm_sha256, t.permissions_hash),
                Err(_) => return Err(format!("[SECURITY] Corrupt integrity file for {}", name).into()),
            }
        } else {
            // legacy single-line SHA256
            (integrity_raw, None)
        };

        if expected_wasm_hash != sha256_hex {
            return Err(format!("[SECURITY] Integrity mismatch for {}", name).into());
        }

        // if integrity pins permissions_hash, compute current manifest permissions hash
        // and compare. fail-closed on mismatch — manifest may have been tampered.
        if let Some(ref pinned_perms_hash) = expected_perms_hash {
            let current_perms_hash = crate::ops::utils::calculate_permissions_hash(manifest);
            if current_perms_hash != *pinned_perms_hash {
                return Err(format!("[SECURITY] Permissions hash mismatch for {} (manifest may have been tampered)", name).into());
            }
        }
    }

    if !manifest.api_version.starts_with("0.1") {
        return Err(format!("Incompatible API version: {} (Host: {})", manifest.api_version, HOST_API_VERSION).into());
    }

    let mut store = Store::new(Cranelift::default());
    let module = Module::new(&store, &wasm_bytes)?;

    // verify imported function against manifest permission declaration
    for import in module.imports() {
        if import.module() == "env" {
            let name = import.name();
            if let Some(required) = import_requires_permission(name) {
                if !has_permission(&manifest.permissions, required) {
                    return Err(format!("[SECURITY] Unauthorized import: {}", name).into());
                }
            }
        } else if import.module() == "wasi_snapshot_preview1" {
            // SECURITY: wasi_snapshot_preview1 imports MUST be explicitly allowed
            let name = import.name();
            const SCOPED_FS_WASI: &[&str] = &[
                "path_open",
                "path_create_directory",
                "path_remove_directory",
                "path_unlink_file",
                "path_readlink",
                "path_symlink",
                "path_filestat_get",
                "path_filestat_set_times",
                "path_rename",
            ];
            const ALLOWED_WASI: &[&str] = &[
                // process / exit
                "proc_exit",
                // file descriptor ops
                "fd_write", "fd_read", "fd_close", "fd_seek", "fd_fdstat_get",
                "fd_fdstat_set_flags", "fd_fdstat_set_rights", "fd_prestat_get",
                "fd_prestat_dir_name", "fd_advise", "fd_allocate", "fd_datasync",
                "fd_filestat_get", "fd_filestat_set_size", "fd_filestat_set_times",
                "fd_pread", "fd_pwrite", "fd_readdir", "fd_renumber", "fd_sync",
                "fd_tell",
                // clocks / args / env (read-only stubs)
                "clock_res_get", "clock_time_get",
                "args_sizes_get", "args_get", "environ_sizes_get", "environ_get",
                // poll / sched (stubs returning ENOSYS)
                "poll_oneoff", "sched_yield",
            ];
            if SCOPED_FS_WASI.contains(&name) {
                if !manifest.permissions.contains(&"fs_scoped".to_string()) {
                    return Err(format!("[SECURITY] Unauthorized WASI import: {}", name).into());
                }
            } else if !ALLOWED_WASI.contains(&name) {
                return Err(format!("[SECURITY] Unauthorized WASI import: {}", name).into());
            }
        }
    }

    let has_fs_scoped = manifest.permissions.contains(&"fs_scoped".to_string());
    let (scoped_dir, fd_table) = if has_fs_scoped {
        let dir = crate::ops::utils::get_data_dir()
            .unwrap_or_else(|| PathBuf::from(".plugxel").join("data"))
            .join(hash);
        let _ = fs::create_dir_all(&dir);
        let mut map = HashMap::new();
        // preopen capability directory mapped at fd 3
        map.insert(3, FdEntry::PreopenDir { path: dir.clone() });
        (Some(dir), Arc::new(Mutex::new(map)))
    } else {
        (None, Arc::new(Mutex::new(HashMap::new())))
    };

    let env = FunctionEnv::new(&mut store, Env { 
        memory: None, 
        permissions: manifest.permissions.clone(),
        allowed_commands: manifest.allowed_commands.clone().unwrap_or_default(),
        is_trusted,
        scoped_dir,
        fd_table,
    });

    let import_object = imports! {
        "env" => {
            "print_info" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, ptr: i32, len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if len <= 0 || len as usize > MAX_FFI_STRING_LEN { return; }
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut buffer = vec![0u8; len as usize];
                    if view.read(ptr as u64, &mut buffer).is_ok() {
                        if let Ok(s) = std::str::from_utf8(&buffer) {
                             print_info(s);
                        }
                    }
                }
            }),
            "print_error" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, ptr: i32, len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if len <= 0 || len as usize > MAX_FFI_STRING_LEN { return; }
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut buffer = vec![0u8; len as usize];
                    if view.read(ptr as u64, &mut buffer).is_ok() {
                        if let Ok(s) = std::str::from_utf8(&buffer) {
                             print_error(&format!("[PLUGIN ERROR] {}", s));
                        }
                    }
                }
            }),

            "get_args" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, ptr: i32, max_len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if max_len <= 0 || max_len as usize > MAX_ARGS_LEN { return; }
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    CURRENT_ARGS.with(|args| {
                        let args = args.borrow();
                        let bytes = args.as_bytes();
                        let cap = (max_len as usize).saturating_sub(1);
                        let n = std::cmp::min(bytes.len(), cap);
                        if view.write(ptr as u64, &bytes[..n]).is_ok() {
                            let _ = view.write((ptr as u64) + n as u64, &[0u8]);
                        }
                    });
                }
            }),

            "host_exec" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, ptr: i32, len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if !env_data.permissions.iter().any(|p| p == "host_exec") {
                    print_error("[SECURITY] Plugin attempted to call host_exec without permission");
                    return;
                }
                if len <= 0 || len as usize > MAX_FFI_STRING_LEN { return; }
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut buf = vec![0u8; len as usize];
                    if view.read(ptr as u64, &mut buf).is_ok() {
                        let full_cmd_line = std::str::from_utf8(&buf).unwrap_or("").trim();
                        if full_cmd_line.is_empty() { return; }
                        


                        let tab_idx = get_current_print_tab();
                        
                        if full_cmd_line.to_lowercase().starts_with("cd ") || full_cmd_line.to_lowercase() == "cd" {
                            let mut target_dir = full_cmd_line[2..].trim().to_string();
                            if target_dir.is_empty() { return; }
                            if target_dir.starts_with('"') && target_dir.ends_with('"') {
                                target_dir = target_dir[1..target_dir.len()-1].to_string();
                            }
                            let base_dir = {
                                let cwds = TAB_CWDS.lock().unwrap();
                                cwds.get(&tab_idx).cloned().unwrap_or_else(|| {
                                    std::env::current_dir().unwrap_or_default().to_string_lossy().to_string()
                                })
                            };
                            let new_path = Path::new(&base_dir).join(target_dir);
                            if let Ok(abs_path) = fs::canonicalize(new_path) {
                                let path_str = abs_path.to_string_lossy().replace("\\\\?\\", "").to_string();
                                // security: enforce path containment within fixed jail root
                                // use the tab's original working directory as the jail root
                                // (not the dynamic CWD which can be changed via cd)
                                let jail_root = {
                                    let cwds = TAB_CWDS.lock().unwrap();
                                    cwds.get(&tab_idx).cloned().unwrap_or_else(|| {
                                        std::env::current_dir().unwrap_or_default().to_string_lossy().replace("\\\\?\\", "").to_string()
                                    })
                                };
                                if !path_str.starts_with(&jail_root) {
                                    print_error("Access denied: path escapes allowed directory");
                                    return;
                                };
                                {
                                    let mut cwds = TAB_CWDS.lock().unwrap();
                                    cwds.insert(tab_idx, path_str.clone());
                                }
                                set_tab_cwd(tab_idx, &path_str);
                            } else {
                                print_error("The system cannot find the path specified.");
                            }
                            return;
                        }

                        let mut parsed_args = parse_args(full_cmd_line);
                        if parsed_args.is_empty() { return; }
                        let exe = parsed_args.remove(0);

                        let canonical_exe = if env_data.is_trusted {
                            resolve_binary_path(&exe).unwrap_or_else(|| std::path::PathBuf::from(&exe))
                        } else {
                            // b1. resolve absolute canonical path
                            match resolve_binary_path(&exe) {
                                Some(p) => p,
                                None => {
                                    print_error(&format!("[SECURITY] Blocked execution: binary not found: {}", exe));
                                    return;
                                }
                            }
                        };

                        if !env_data.is_trusted {
                            // allowlist-only execution: no blacklist (blacklists are bypassable)
                            // only binaries explicitly declared in manifest allowed_commands with matching
                            // canonical path and args regex are permitted
                            let mut allowed = false;
                            let args_string = parsed_args.join(" ");
                            for entry in &env_data.allowed_commands {
                                if let Ok(entry_canonical) = fs::canonicalize(&entry.path) {
                                    if entry_canonical == canonical_exe {
                                        if let Ok(re) = regex::Regex::new(&entry.args_pattern) {
                                            if re.is_match(&args_string) {
                                                allowed = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            
                            if !allowed {
                                // test coupling: this message is asserted in tests/integration/test_sandbox_rules.py
                                // (has_unauth_block check). rename here → must update assertion string there
                                print_error(&format!("[SECURITY] Blocked execution of unauthorized binary: {}", canonical_exe.display()));
                                return;
                            }
                        }

                        let sub_cwd = {
                            let cwds = TAB_CWDS.lock().unwrap();
                            cwds.get(&tab_idx).cloned().unwrap_or_else(|| {
                                std::env::current_dir().unwrap_or_default().to_string_lossy().to_string()
                            })
                        };
                        let mut cmd = Command::new(&canonical_exe);
                        cmd.args(&parsed_args)
                           .current_dir(sub_cwd)
                           .stdout(Stdio::piped())
                           .stderr(Stdio::piped());
                        
                        #[cfg(windows)]
                        cmd.creation_flags(CREATE_NO_WINDOW);
                        
                        match cmd.spawn() {
                            Ok(mut child) => {
                                let stdout_opt = child.stdout.take();
                                let stderr_opt = child.stderr.take();
                                std::thread::scope(|s| {
                                    if let Some(stdout) = stdout_opt {
                                        s.spawn(move || {
                                            let reader = BufReader::new(stdout);
                                            for line in reader.lines().flatten() {
                                                print_info(&line);
                                            }
                                        });
                                    }
                                    if let Some(stderr) = stderr_opt {
                                        s.spawn(move || {
                                            let reader = BufReader::new(stderr);
                                            for line in reader.lines().flatten() {
                                                print_error(&format!("[STDERR] {}", line));
                                            }
                                        });
                                    }
                                });
                                let _ = child.wait();
                            }
                            Err(e) => {
                                if e.kind() == std::io::ErrorKind::NotFound { print_error("Unknown command."); }
                                else { print_error(&format!("[EXEC FAILED] '{}': {}", exe, e)); }
                            }
                        }
                    }
                }
            }),
            "get_env" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, name_ptr: i32, name_len: i32, resp_ptr: i32, resp_max_len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if !has_permission(&env_data.permissions, "get_env") {
                    print_error("[SECURITY] Plugin attempted to call get_env without permission");
                    return;
                }
                if name_len <= 0 || name_len as usize > MAX_ENV_NAME_LEN { return; }
                if resp_max_len <= 0 || resp_max_len as usize > MAX_FFI_STRING_LEN { return; }
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut name_buf = vec![0u8; name_len as usize];
                    if view.read(name_ptr as u64, &mut name_buf).is_ok() {
                        let name = std::str::from_utf8(&name_buf).unwrap_or("");
                        let val = std::env::var(name).unwrap_or_default();
                        let val_bytes = val.as_bytes();
                        let len = std::cmp::min(val_bytes.len(), resp_max_len as usize);
                        let _ = view.write(resp_ptr as u64, &val_bytes[..len]);
                    }
                }
            }),
            "host_get_platform" => Function::new_typed_with_env(&mut store, &env, |mut _env: FunctionEnvMut<Env>| -> i32 {
                if cfg!(windows) { 0 } else { 1 }
            }),
            "host_add_tab" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, ptr: i32, len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut buffer = vec![0u8; len as usize];
                    if view.read(ptr as u64, &mut buffer).is_ok() {
                        if let Ok(name) = std::str::from_utf8(&buffer) {
                             add_tab(name);
                             let tab_idx = get_current_print_tab();
                             let mut labels = TAB_LABELS.lock().unwrap();
                             labels.insert(tab_idx, name.to_string());
                             return;
                        }
                    }
                }
                add_tab("");
            }),
            "host_set_tab_owner" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, ptr: i32, len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut buffer = vec![0u8; len as usize];
                    if view.read(ptr as u64, &mut buffer).is_ok() {
                        if let Ok(name) = std::str::from_utf8(&buffer) {
                             let tab_idx = get_current_print_tab();
                             set_tab_owner(tab_idx, name);
                        }
                    }
                }
            }),
            "host_get_tab_label" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, ptr: i32, max_len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if max_len <= 0 || max_len as usize > MAX_TAB_LABEL_LEN { return 0; }
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let tab_idx = get_current_print_tab();
                    let labels = TAB_LABELS.lock().unwrap();
                    if let Some(label) = labels.get(&tab_idx) {
                        let bytes = label.as_bytes();
                        let n = std::cmp::min(bytes.len(), max_len as usize);
                        let _ = view.write(ptr as u64, &bytes[..n]);
                        return n as i32;
                    }
                }
                0
            }),
            "net_post" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, url_ptr: i32, url_len: i32, body_ptr: i32, body_len: i32, resp_ptr: i32, resp_max_len: i32| {
                let (env_data, store) = env.data_and_store_mut();
                if !has_permission(&env_data.permissions, "net_post") {
                    print_error("[SECURITY] Plugin attempted to call net_post without permission");
                    return;
                }
                if url_len <= 0 || url_len as usize > MAX_URL_LEN { return; }
                if body_len <= 0 || body_len as usize > MAX_JSON_PAYLOAD_LEN { return; }
                if resp_max_len <= 0 || resp_max_len as usize > MAX_RESPONSE_BUF_LEN { return; }
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut url_buf = vec![0u8; url_len as usize];
                    let mut body_buf = vec![0u8; body_len as usize];
                    if view.read(url_ptr as u64, &mut url_buf).is_ok() && view.read(body_ptr as u64, &mut body_buf).is_ok() {
                        let url = std::str::from_utf8(&url_buf).unwrap_or("");
                        let body = std::str::from_utf8(&body_buf).unwrap_or("");
                        match http_post_json(url, body) {
                            Ok(resp) => {
                                let resp_bytes = resp.as_bytes();
                                let len = std::cmp::min(resp_bytes.len(), resp_max_len as usize);
                                let _ = view.write(resp_ptr as u64, &resp_bytes[..len]);
                            }
                            Err(e) => {
                                print_error(&format!("[NET ERROR] {}", e));
                                let _ = view.write(resp_ptr as u64, b"{}");
                            }
                        }
                    }
                }
            }),
        },
        "wasi_snapshot_preview1" => {
            "args_sizes_get" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, argc_ptr: i32, argv_buf_size_ptr: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    CURRENT_ARGS.with(|args| {
                        let args = args.borrow();
                        let parsed = parse_args(&args);
                        let mut argc = 1;
                        let mut size = "plugin\0".len();
                        for arg in parsed.iter() { argc += 1; size += arg.len() + 1; }
                        let _ = view.write(argc_ptr as u64, &(argc as u32).to_le_bytes());
                        let _ = view.write(argv_buf_size_ptr as u64, &(size as u32).to_le_bytes());
                    });
                }
                0
            }),
            "args_get" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, mut argv_ptr: i32, mut argv_buf_ptr: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    CURRENT_ARGS.with(|args| {
                        let args = args.borrow();
                        let parsed = parse_args(&args);
                        let mut write_arg = |arg: &str| {
                            let _ = view.write(argv_ptr as u64, &(argv_buf_ptr as u32).to_le_bytes());
                            argv_ptr += 4;
                            let bytes = arg.as_bytes();
                            let _ = view.write(argv_buf_ptr as u64, bytes);
                            argv_buf_ptr += bytes.len() as i32;
                            let _ = view.write(argv_buf_ptr as u64, &[0u8]);
                            argv_buf_ptr += 1;
                        };
                        write_arg("plugin");
                        for arg in parsed.iter() { write_arg(arg); }
                    });
                }
                0
            }),
            "environ_sizes_get" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, count: i32, buf_size: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let _ = view.write(count as u64, &0u32.to_le_bytes());
                    let _ = view.write(buf_size as u64, &0u32.to_le_bytes());
                }
                0
            }),
            "environ_get" => Function::new_typed(&mut store, |_: i32, _: i32| -> i32 { 0 }),
            "proc_exit" => Function::new_typed(&mut store, |_: i32| {}),
            "fd_write" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32, iovs_ptr: i32, iovs_len: i32, nwritten: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if fd == 1 || fd == 2 {
                    if let Some(memory) = &env_data.memory {
                        let view = memory.view(&store);
                        let mut total_written = 0;
                        for i in 0..iovs_len {
                            let mut iov_buf = [0u8; 8];
                            if view.read((iovs_ptr + i * 8) as u64, &mut iov_buf).is_ok() {
                                let ptr = u32::from_le_bytes(iov_buf[0..4].try_into().unwrap()) as u64;
                                let len = u32::from_le_bytes(iov_buf[4..8].try_into().unwrap()) as usize;
                                let mut str_buf = vec![0u8; len];
                                if view.read(ptr, &mut str_buf).is_ok() {
                                    let s = String::from_utf8_lossy(&str_buf);
                                    let cleaned = s.trim_end_matches(|c| c == '\n' || c == '\r');
                                    if !cleaned.is_empty() {
                                        if fd == 1 { print_info(cleaned); } else { print_error(cleaned); }
                                    }
                                    total_written += len as i32;
                                }
                            }
                        }
                        let _ = view.write(nwritten as u64, &total_written.to_le_bytes());
                    }
                    return 0;
                }
                // file descriptor write
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut table = env_data.fd_table.lock().unwrap();
                    if let Some(FdEntry::File { file, .. }) = table.get_mut(&fd) {
                        use std::io::Write;
                        let mut total_written = 0usize;
                        for i in 0..iovs_len {
                            let mut iov_buf = [0u8; 8];
                            if view.read((iovs_ptr + i * 8) as u64, &mut iov_buf).is_ok() {
                                let ptr = u32::from_le_bytes(iov_buf[0..4].try_into().unwrap()) as u64;
                                let len = u32::from_le_bytes(iov_buf[4..8].try_into().unwrap()) as usize;
                                let mut data = vec![0u8; len];
                                if view.read(ptr, &mut data).is_ok() {
                                    if file.write_all(&data).is_ok() {
                                        total_written += len;
                                    } else {
                                        return 5; // EIO
                                    }
                                }
                            }
                        }
                        let _ = view.write(nwritten as u64, &(total_written as u32).to_le_bytes());
                        return 0;
                    }
                }
                8 // EBADF
            }),
            "fd_read" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32, iovs_ptr: i32, iovs_len: i32, nread: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut table = env_data.fd_table.lock().unwrap();
                    if let Some(FdEntry::File { file, .. }) = table.get_mut(&fd) {
                        use std::io::Read;
                        let mut total_read = 0usize;
                        for i in 0..iovs_len {
                            let mut iov_buf = [0u8; 8];
                            if view.read((iovs_ptr + i * 8) as u64, &mut iov_buf).is_ok() {
                                let ptr = u32::from_le_bytes(iov_buf[0..4].try_into().unwrap()) as u64;
                                let len = u32::from_le_bytes(iov_buf[4..8].try_into().unwrap()) as usize;
                                let mut data = vec![0u8; len];
                                match file.read(&mut data) {
                                    Ok(n) => {
                                        if view.write(ptr, &data[..n]).is_ok() {
                                            total_read += n;
                                        }
                                        if n < len { break; }
                                    }
                                    Err(_) => return 5,
                                }
                            }
                        }
                        let _ = view.write(nread as u64, &(total_read as u32).to_le_bytes());
                        return 0;
                    }
                }
                8 // EBADF
            }),
            "fd_close" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32| -> i32 {
                let (env_data, _) = env.data_and_store_mut();
                let mut table = env_data.fd_table.lock().unwrap();
                if let Some(FdEntry::PreopenDir { .. }) = table.get(&fd) {
                    return 76; // ENOTCAPABLE
                }
                if table.remove(&fd).is_some() {
                    0
                } else {
                    8
                }
            }),
            "fd_seek" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32, offset: i64, whence: i32, newoffset_ptr: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut table = env_data.fd_table.lock().unwrap();
                    if let Some(FdEntry::File { file, .. }) = table.get_mut(&fd) {
                        use std::io::Seek;
                        let seek_from = match whence {
                            0 => std::io::SeekFrom::Start(offset as u64),
                            1 => std::io::SeekFrom::Current(offset),
                            2 => std::io::SeekFrom::End(offset),
                            _ => return 28, // EINVAL
                        };
                        match file.seek(seek_from) {
                            Ok(pos) => {
                                let _ = view.write(newoffset_ptr as u64, &(pos as u64).to_le_bytes());
                                return 0;
                            }
                            Err(_) => return 28,
                        }
                    }
                }
                8
            }),
            "fd_fdstat_get" => Function::new_typed(&mut store, |_: i32, _: i32| -> i32 { 0 }),
            "fd_fdstat_set_flags" => Function::new_typed(&mut store, |_: i32, _: i32| -> i32 { 0 }),
            "fd_fdstat_set_rights" => Function::new_typed(&mut store, |_: i32, _: i64, _: i64| -> i32 { 0 }),
            "fd_prestat_get" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32, prestat_ptr: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if env_data.scoped_dir.is_some() {
                    let table = env_data.fd_table.lock().unwrap();
                    if let Some(FdEntry::PreopenDir { .. }) = table.get(&fd) {
                        if let Some(memory) = &env_data.memory {
                            let view = memory.view(&store);
                            let mut buf = [0u8; 8];
                            buf[0] = 0; // dir tag
                            let name_len = 5u32; // "/data"
                            buf[4..8].copy_from_slice(&name_len.to_le_bytes());
                            if view.write(prestat_ptr as u64, &buf).is_ok() {
                                return 0;
                            }
                        }
                    }
                }
                8 // EBADF
            }),
            "fd_prestat_dir_name" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32, path_ptr: i32, path_len: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if env_data.scoped_dir.is_some() {
                    let table = env_data.fd_table.lock().unwrap();
                    if let Some(FdEntry::PreopenDir { .. }) = table.get(&fd) {
                        if let Some(memory) = &env_data.memory {
                            let view = memory.view(&store);
                            let name = b"/data";
                            let to_write = std::cmp::min(path_len as usize, name.len());
                            if view.write(path_ptr as u64, &name[..to_write]).is_ok() {
                                return 0;
                            }
                        }
                    }
                }
                8 // EBADF
            }),
            "path_open" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, dirfd: i32, dirflags: i32, path_ptr: i32, path_len: i32, oflags: i32, _fs_rights_base: i64, _fs_rights_inheriting: i64, _fdflags: i32, opened_fd_ptr: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if env_data.scoped_dir.is_none() {
                    return 76; // ENOTCAPABLE
                }
                let base_dir = {
                    let table = env_data.fd_table.lock().unwrap();
                    match table.get(&dirfd) {
                        Some(FdEntry::PreopenDir { path }) | Some(FdEntry::Dir { path }) => path.clone(),
                        _ => return 8, // EBADF
                    }
                };
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut path_bytes = vec![0u8; path_len as usize];
                    if view.read(path_ptr as u64, &mut path_bytes).is_err() {
                        return 28; // EINVAL
                    }
                    let raw_path = match std::str::from_utf8(&path_bytes) {
                        Ok(s) => s,
                        Err(_) => return 28,
                    };

                    let follow_symlinks = (dirflags & 1) != 0;
                    let target_path = match resolve_capability_path(&base_dir, raw_path, follow_symlinks) {
                        Ok(p) => p,
                        Err(errno) => return errno,
                    };

                    if oflags & 2 != 0 {
                        // O_DIRECTORY
                        if target_path.is_dir() {
                            let canon_dir = match target_path.canonicalize() {
                                Ok(c) => c,
                                Err(_) => return 44,
                            };
                            let norm_dir = normalize_for_comparison(&canon_dir);
                            let norm_root = match base_dir.canonicalize() {
                                Ok(c) => normalize_for_comparison(&c),
                                Err(_) => return 44,
                            };
                            if !norm_dir.starts_with(&norm_root) {
                                return 76; // ENOTCAPABLE
                            }
                            let mut table = env_data.fd_table.lock().unwrap();
                            let mut next_fd = 4;
                            while table.contains_key(&next_fd) {
                                next_fd += 1;
                            }
                            table.insert(next_fd, FdEntry::Dir { path: target_path });
                            let _ = view.write(opened_fd_ptr as u64, &(next_fd as u32).to_le_bytes());
                            return 0;
                        } else {
                            return 44; // ENOENT
                        }
                    }
                    let mut opts = fs::OpenOptions::new();
                    opts.read(true);
                    if oflags & 1 != 0 {
                        // O_CREAT
                        opts.write(true);
                        opts.create(true);
                    } else {
                        opts.write(true);
                    }
                    // deferred truncate: never truncate before handle verification
                    // prevents host file corruption on namespace race

                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::OpenOptionsExt;
                        // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000)
                        // prevents kernel CreateFileW from following reparse points / symlinks
                        opts.custom_flags(0x00200000);
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        if !follow_symlinks {
                            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                        }
                    }

                    match opts.open(&target_path) {
                        Ok(file) => {
                            // post-open kernel handle verification
                            let norm_root = match base_dir.canonicalize() {
                                Ok(c) => normalize_for_comparison(&c),
                                Err(_) => return 44,
                            };
                            if let Some(opened_path) = get_file_canonical_path(&file) {
                                let norm_opened = normalize_for_comparison(&opened_path);
                                if !norm_opened.starts_with(&norm_root) {
                                    drop(file);
                                    // fail-closed: never touch or delete out-of-boundary objects
                                    return 76; // ENOTCAPABLE
                                }
                            } else {
                                drop(file);
                                return 76;
                            }

                            // reject reparse points (symlinks, junctions) on opened handle
                            #[cfg(windows)]
                            {
                                use std::os::windows::fs::MetadataExt;
                                if let Ok(meta) = file.metadata() {
                                    if meta.file_attributes() & 0x400 != 0 {
                                        drop(file);
                                        return 76; // ENOTCAPABLE
                                    }
                                }
                            }
                            #[cfg(not(windows))]
                            {
                                if !follow_symlinks {
                                    if let Ok(meta) = target_path.symlink_metadata() {
                                        if meta.file_type().is_symlink() {
                                            drop(file);
                                            return 76; // ENOTCAPABLE
                                        }
                                    }
                                }
                            }

                            // deferred atomic truncate: executed strictly on verified handle
                            if oflags & 8 != 0 {
                                if file.set_len(0).is_err() {
                                    drop(file);
                                    return 5; // EIO
                                }
                            }

                            let mut table = env_data.fd_table.lock().unwrap();
                            let mut next_fd = 4;
                            while table.contains_key(&next_fd) {
                                next_fd += 1;
                            }
                            table.insert(next_fd, FdEntry::File { file, path: target_path });
                            let _ = view.write(opened_fd_ptr as u64, &(next_fd as u32).to_le_bytes());
                            0
                        }
                        Err(e) => match e.kind() {
                            std::io::ErrorKind::NotFound => 44, // ENOENT
                            std::io::ErrorKind::PermissionDenied => 2, // EACCES
                            std::io::ErrorKind::AlreadyExists => 20, // EEXIST
                            _ => 28, // EINVAL
                        },
                    }
                } else {
                    28
                }
            }),
            "path_create_directory" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, dirfd: i32, path_ptr: i32, path_len: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if env_data.scoped_dir.is_none() { return 76; }
                let base_dir = {
                    let table = env_data.fd_table.lock().unwrap();
                    match table.get(&dirfd) {
                        Some(FdEntry::PreopenDir { path }) | Some(FdEntry::Dir { path }) => path.clone(),
                        _ => return 8,
                    }
                };
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut path_bytes = vec![0u8; path_len as usize];
                    if view.read(path_ptr as u64, &mut path_bytes).is_err() { return 28; }
                    let raw_path = match std::str::from_utf8(&path_bytes) {
                        Ok(s) => s,
                        Err(_) => return 28,
                    };
                    let target_path = match resolve_capability_path(&base_dir, raw_path, false) {
                        Ok(p) => p,
                        Err(errno) => return errno,
                    };
                    let res = if target_path.exists() {
                        0
                    } else if std::fs::create_dir(&target_path).is_ok() {
                        0
                    } else {
                        28
                    };
                    if res == 0 {
                        let norm_root = match base_dir.canonicalize() {
                            Ok(c) => normalize_for_comparison(&c),
                            Err(_) => return 44,
                        };
                        if let Ok(canon) = target_path.canonicalize() {
                            let norm_canon = normalize_for_comparison(&canon);
                            if !norm_canon.starts_with(&norm_root) {
                                // fail-closed: do not remove foreign directory
                                return 76;
                            }
                            0
                        } else {
                            28
                        }
                    } else {
                        res
                    }
                } else {
                    28
                }
            }),
            "path_remove_directory" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, dirfd: i32, path_ptr: i32, path_len: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if env_data.scoped_dir.is_none() { return 76; }
                let base_dir = {
                    let table = env_data.fd_table.lock().unwrap();
                    match table.get(&dirfd) {
                        Some(FdEntry::PreopenDir { path }) | Some(FdEntry::Dir { path }) => path.clone(),
                        _ => return 8,
                    }
                };
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut path_bytes = vec![0u8; path_len as usize];
                    if view.read(path_ptr as u64, &mut path_bytes).is_err() { return 28; }
                    let raw_path = match std::str::from_utf8(&path_bytes) {
                        Ok(s) => s,
                        Err(_) => return 28,
                    };
                    let target_path = match resolve_capability_path(&base_dir, raw_path, false) {
                        Ok(p) => p,
                        Err(errno) => return errno,
                    };
                    let norm_root = match base_dir.canonicalize() {
                        Ok(c) => normalize_for_comparison(&c),
                        Err(_) => return 44,
                    };
                    let canon = match target_path.canonicalize() {
                        Ok(c) => c,
                        Err(_) => return 44,
                    };
                    let norm_canon = normalize_for_comparison(&canon);
                    if !norm_canon.starts_with(&norm_root) || norm_canon == norm_root {
                        return 76;
                    }
                    if std::fs::remove_dir(&target_path).is_ok() { 0 } else { 44 }
                } else {
                    28
                }
            }),
            "path_unlink_file" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, dirfd: i32, path_ptr: i32, path_len: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if env_data.scoped_dir.is_none() { return 76; }
                let base_dir = {
                    let table = env_data.fd_table.lock().unwrap();
                    match table.get(&dirfd) {
                        Some(FdEntry::PreopenDir { path }) | Some(FdEntry::Dir { path }) => path.clone(),
                        _ => return 8,
                    }
                };
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut path_bytes = vec![0u8; path_len as usize];
                    if view.read(path_ptr as u64, &mut path_bytes).is_err() { return 28; }
                    let raw_path = match std::str::from_utf8(&path_bytes) {
                        Ok(s) => s,
                        Err(_) => return 28,
                    };
                    let target_path = match resolve_capability_path(&base_dir, raw_path, false) {
                        Ok(p) => p,
                        Err(errno) => return errno,
                    };
                    let norm_root = match base_dir.canonicalize() {
                        Ok(c) => normalize_for_comparison(&c),
                        Err(_) => return 44,
                    };
                    let canon = match target_path.canonicalize() {
                        Ok(c) => c,
                        Err(_) => return 44,
                    };
                    let norm_canon = normalize_for_comparison(&canon);
                    if !norm_canon.starts_with(&norm_root) || norm_canon == norm_root {
                        return 76;
                    }
                    if std::fs::remove_file(&target_path).is_ok() { 0 } else { 44 }
                } else {
                    28
                }
            }),
            "path_readlink" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { 76 }),
            "path_symlink" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { 76 }),
            "path_filestat_get" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { 76 }),
            "path_filestat_set_times" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i32, _: i64, _: i64, _: i32| -> i32 { 76 }),
            "path_rename" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { 76 }),
            "fd_advise" => Function::new_typed(&mut store, |_: i32, _: i64, _: i64, _: i32| -> i32 { 0 }),
            "fd_allocate" => Function::new_typed(&mut store, |_: i32, _: i64, _: i64| -> i32 { 0 }),
            "fd_datasync" => Function::new_typed(&mut store, |_: i32| -> i32 { 0 }),
            "fd_filestat_get" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32, buf_ptr: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let table = env_data.fd_table.lock().unwrap();
                    if let Some(entry) = table.get(&fd) {
                        let metadata = match entry {
                            FdEntry::File { file, .. } => file.metadata().ok(),
                            FdEntry::PreopenDir { path } | FdEntry::Dir { path } => std::fs::metadata(path).ok(),
                        };
                        if let Some(meta) = metadata {
                            let mut buf = [0u8; 64];
                            let filetype: u8 = if meta.is_dir() { 4 } else { 3 };
                            buf[16] = filetype;
                            buf[32..40].copy_from_slice(&meta.len().to_le_bytes());
                            let _ = view.write(buf_ptr as u64, &buf);
                            return 0;
                        }
                    }
                }
                8
            }),
            "fd_filestat_set_size" => Function::new_typed(&mut store, |_: i32, _: i64| -> i32 { 0 }),
            "fd_filestat_set_times" => Function::new_typed(&mut store, |_: i32, _: i64, _: i64, _: i32| -> i32 { 0 }),
            "fd_pread" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i64, _: i32| -> i32 { 0 }),
            "fd_pwrite" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i64, _: i32| -> i32 { 0 }),
            "fd_readdir" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i64, _: i32| -> i32 { 0 }),
            "fd_renumber" => Function::new_typed(&mut store, |_: i32, _: i32| -> i32 { 0 }),
            "fd_sync" => Function::new_typed(&mut store, |_: i32| -> i32 { 0 }),
            "fd_tell" => Function::new_typed_with_env(&mut store, &env, |mut env: FunctionEnvMut<Env>, fd: i32, offset_ptr: i32| -> i32 {
                let (env_data, store) = env.data_and_store_mut();
                if let Some(memory) = &env_data.memory {
                    let view = memory.view(&store);
                    let mut table = env_data.fd_table.lock().unwrap();
                    if let Some(FdEntry::File { file, .. }) = table.get_mut(&fd) {
                        use std::io::Seek;
                        if let Ok(pos) = file.stream_position() {
                            let _ = view.write(offset_ptr as u64, &(pos as u64).to_le_bytes());
                            return 0;
                        }
                    }
                }
                8
            }),
            "poll_oneoff" => Function::new_typed(&mut store, |_: i32, _: i32, _: i32, _: i32| -> i32 { 0 }),
            "sched_yield" => Function::new_typed(&mut store, || -> i32 { 0 }),
        }
    };

    let instance = Instance::new(&mut store, &module, &import_object)?;
    let memory = instance.exports.get_memory("memory")?.clone();
    env.as_mut(&mut store).memory = Some(memory);

    if let Ok(ctors) = instance.exports.get_typed_function::<(), ()>(&store, "__wasm_call_ctors") {
        let _ = ctors.call(&mut store);
    }

    let mut plugins = PLUGINS.lock().unwrap();
    plugins.push(Plugin {
        name: manifest.name.clone(),
        hash: hash.to_string(),
        manifest: manifest.clone(),
        is_trusted,
        store,
        instance,
    });
    Ok(())
}

fn parse_args(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current_arg = String::new();
    let mut in_quotes = false;
    for c in s.trim().chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            ' ' if !in_quotes => {
                if !current_arg.is_empty() { args.push(current_arg.clone()); current_arg.clear(); }
            }
            _ => current_arg.push(c),
        }
    }
    if !current_arg.is_empty() { args.push(current_arg); }
    args
}

pub fn get_loaded_plugins() -> Vec<(String, String)> {
    let plugins = PLUGINS.lock().unwrap();
    plugins.iter().filter(|p| p.name != "api").map(|p| (p.name.clone(), p.hash.clone())).collect()
}

pub fn get_loaded_plugins_info() -> Vec<(String, String, String)> {
    let plugins = PLUGINS.lock().unwrap();
    plugins.iter().filter(|p| p.name != "api").map(|p| (p.name.clone(), p.hash.clone(), p.manifest.version.clone())).collect()
}

/// called when ui tab is closed. drops any plugin instance that was
/// running inside that tab so we don't leak wasm memory or get stale
/// callback firing into now-deleted tab index
pub fn unload_plugin_by_tab(tab_idx: i32) {
    use crate::ops::host::get_tab_owner;
    let owner = match get_tab_owner(tab_idx) {
        Some(o) if !o.is_empty() => o,
        _ => return, // Tab had no plugin owner — nothing to do
    };
    let mut plugins = PLUGINS.lock().unwrap();
    let before = plugins.len();
    plugins.retain(|p| p.name != owner);
    let removed = before - plugins.len();
    if removed > 0 {
        drop(plugins); // Release lock before calling back into UI
        crate::ops::host::print_info(&format!("[PLUGXEL] Plugin '{}' unloaded (tab closed).", owner));
    }
}


fn dispatch_call_plugin_entry(plugin: &mut Plugin) -> bool {
    if let Ok(f) = plugin.instance.exports.get_typed_function::<(), i32>(&plugin.store, "main_plugin") {
        let _ = f.call(&mut plugin.store); return true;
    }
    if let Ok(f) = plugin.instance.exports.get_typed_function::<(), i32>(&plugin.store, "run") {
        let _ = f.call(&mut plugin.store); return true;
    }
    if let Ok(f) = plugin.instance.exports.get_typed_function::<(), ()>(&plugin.store, "run") {
        let _ = f.call(&mut plugin.store); return true;
    }
    if let Ok(f) = plugin.instance.exports.get_typed_function::<(), ()>(&plugin.store, "_start") {
        let _ = f.call(&mut plugin.store); return true;
    }
    if let Ok(f) = plugin.instance.exports.get_typed_function::<(), i32>(&plugin.store, "main") {
        let _ = f.call(&mut plugin.store); return true;
    }
    print_error(&format!("[WASM] Plugin '{}' is loaded but has no callable export.", plugin.name));
    false
}

static PYTB_MONITOR_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

struct PytbLocalConfig {
    port: u16,
    mode: String,
    sb_on: bool,
    sb_cats: usize,
    ssai: bool,
    spoof: bool,
    whitelist: usize,
}

fn pytb_read_config() -> PytbLocalConfig {
    let mut cfg = PytbLocalConfig {
        port: 8787,
        mode: "wire+js".to_string(),
        sb_on: true,
        sb_cats: 8,
        ssai: true,
        spoof: true,
        whitelist: 0,
    };
    let data_dir = if let Ok(custom) = std::env::var("PYTB_DATA_DIR") {
        if !custom.trim().is_empty() {
            PathBuf::from(custom)
        } else {
            PathBuf::new()
        }
    } else if let Some(root_data) = crate::ops::utils::get_data_dir() {
        root_data.join("pYTB").join("pYTB-adblock")
    } else {
        PathBuf::new()
    };
    if !data_dir.as_os_str().is_empty() {
        if let Ok(raw) = fs::read_to_string(data_dir.join("config.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(p) = v.get("proxy_port").and_then(|x| x.as_u64()) {
                    if (1..=65535).contains(&p) {
                        cfg.port = p as u16;
                    }
                }
                if let Some(m) = v.get("mode").and_then(|x| x.as_str()) {
                    cfg.mode = m.to_string();
                }
                if let Some(b) = v.get("sponsorblock_enabled").and_then(|x| x.as_bool()) {
                    cfg.sb_on = b;
                }
                if let Some(arr) = v.get("sponsorblock_categories").and_then(|x| x.as_array()) {
                    cfg.sb_cats = arr.len();
                }
                if let Some(b) = v.get("sabr_ssai_scrub").and_then(|x| x.as_bool()) {
                    cfg.ssai = b;
                }
                if let Some(b) = v.get("decoy_telemetry_spoof").and_then(|x| x.as_bool()) {
                    cfg.spoof = b;
                }
                if let Some(arr) = v.get("whitelist_channels").and_then(|x| x.as_array()) {
                    cfg.whitelist = arr.len();
                }
            }
        }
    }
    cfg
}

fn fetch_pytb_json(port: u16, path: &str) -> Option<serde_json::Value> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        path, port
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let (head, body) = resp.split_once("\r\n\r\n")?;
    if !head.lines().next().unwrap_or("").contains(" 200 ") {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(body.trim()).ok()
}

fn poll_pytb_live_json(port: u16) -> Option<serde_json::Value> {
    fetch_pytb_json(port, "/live.json").or_else(|| fetch_pytb_json(port, "/stats.json"))
}

fn ensure_pytb_live_monitor() {
    use std::sync::atomic::Ordering;
    if PYTB_MONITOR_ACTIVE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    std::thread::spawn(move || {
        struct ResetFlag;
        impl Drop for ResetFlag {
            fn drop(&mut self) {
                PYTB_MONITOR_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _reset = ResetFlag;

        let mut last_screen = String::new();
        let mut tick: u64 = 0;

        // brief wait so synchronous host_add_tab + set_tab_owner finishes
        std::thread::sleep(std::time::Duration::from_millis(80));

        loop {
            let loaded = {
                let plugins = PLUGINS.lock().unwrap();
                plugins.iter().any(|p| p.name == "pYTB-adblock")
            };
            if !loaded {
                break;
            }

            let cfg = pytb_read_config();
            let screen = if let Some(v) = poll_pytb_live_json(cfg.port) {
                let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
                let mode = v.get("mode").and_then(|x| x.as_str()).unwrap_or(&cfg.mode);
                let sb_on = v.get("sponsorblock_enabled").and_then(|x| x.as_bool()).unwrap_or(cfg.sb_on);
                let sb_cats = v.get("sponsorblock_cats").and_then(|x| x.as_u64()).unwrap_or(cfg.sb_cats as u64);
                let ssai = v.get("sabr_ssai_scrub").and_then(|x| x.as_bool()).unwrap_or(cfg.ssai);
                let spoof = v.get("decoy_telemetry_spoof").and_then(|x| x.as_bool()).unwrap_or(cfg.spoof);
                let wl = v.get("whitelist_count").and_then(|x| x.as_u64()).unwrap_or(cfg.whitelist as u64);
                let reqs = v.get("requests_total").and_then(|x| x.as_u64()).unwrap_or(0);
                let ads = v.get("ads_stripped").and_then(|x| x.as_u64()).unwrap_or(0);
                let json_c = v.get("json_rewritten").and_then(|x| x.as_u64()).unwrap_or(0);
                let html_c = v.get("html_injected").and_then(|x| x.as_u64()).unwrap_or(0);
                let decoy = v.get("decoy_spoofed").and_then(|x| x.as_u64()).unwrap_or(0);
                let sb = v.get("sponsor_skipped").and_then(|x| x.as_u64()).unwrap_or(0);

                let state_tag = if enabled { "ONLINE" } else { "PAUSED" };
                format!(
                    "pYTB-adblock  [{} 127.0.0.1:{} | {}]\nReq: {}   Ads: {}   SB: {}   JSON: {}   HTML: {}   Decoy: {}\nSB: {} ({})   SSAI: {}   Spoof: {}   Whitelist: {}\n------------------------------------------------------------\nsetup | off | status | doctor | ca | proxy | mode | sb | help",
                    state_tag,
                    cfg.port,
                    mode,
                    reqs,
                    ads,
                    sb,
                    json_c,
                    html_c,
                    decoy,
                    if sb_on { "ON" } else { "OFF" },
                    sb_cats,
                    if ssai { "ON" } else { "OFF" },
                    if spoof { "ON" } else { "OFF" },
                    wl
                )
            } else {
                format!(
                    "pYTB-adblock  [OFFLINE | {}]\nReq: 0   Ads: 0   SB: 0   JSON: 0   HTML: 0   Decoy: 0\nSB: {} ({})   SSAI: {}   Spoof: {}   Whitelist: {}\n------------------------------------------------------------\nsetup | off | status | doctor | ca | proxy | mode | sb | help",
                    cfg.mode,
                    if cfg.sb_on { "ON" } else { "OFF" },
                    cfg.sb_cats,
                    if cfg.ssai { "ON" } else { "OFF" },
                    if cfg.spoof { "ON" } else { "OFF" },
                    cfg.whitelist
                )
            };

            if tick < 3 || screen != last_screen {
                set_tab_status("pYTB-adblock", &screen);
                last_screen = screen;
            }
            tick = tick.saturating_add(1);
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    });
}

pub fn dispatch_plugin_cmd(cmd: &str, args: &str) -> bool {
    let args_str = args.to_string();
    let cmd_str = cmd.to_string();
    {
        let plugins = PLUGINS.lock().unwrap();
        if !plugins.iter().any(|p| p.name == cmd_str) {
            return false;
        }
    }

    if cmd_str == "pYTB-adblock" {
        ensure_pytb_live_monitor();
    }

    let exec_lock = plugin_exec_lock(&cmd_str);
    set_prompt_visibility(false);

    POOL.execute(move || {
        struct PromptUnlockGuard;
        impl Drop for PromptUnlockGuard {
            fn drop(&mut self) {
                set_prompt_visibility(true);
            }
        }
        let _unlock_guard = PromptUnlockGuard;
        let _guard = exec_lock.lock().unwrap();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let start_time = std::time::Instant::now();
            let label = cmd_str.to_uppercase();
            let is_tab_open = args_str.trim().is_empty() && cmd_str == "pYTB-adblock";
            // set thread-local args for this plugin execution
            CURRENT_ARGS.with(|args| {
                *args.borrow_mut() = args_str;
            });

            let dispatched = {
                let mut plugins = PLUGINS.lock().unwrap();
                if let Some(plugin) = plugins.iter_mut().find(|p| p.name == cmd_str) {
                    dispatch_call_plugin_entry(plugin)
                } else {
                    false
                }
            };

            if dispatched && !is_tab_open {
                let elapsed = start_time.elapsed().as_secs_f32();
                print_info(&format!("<~> {} responded in {:.1}s.", label, elapsed));
            }
        }));

        if let Err(e) = res {
            print_error(&format!("[RUST PANIC] Plugin task failed! {:?}", e));
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_import_requires_permission_mapping() {
        assert_eq!(import_requires_permission("host_exec"), Some("host_exec"));
        assert_eq!(import_requires_permission("get_env"), Some("get_env"));
        assert_eq!(import_requires_permission("net_post"), Some("net_post"));
        assert_eq!(import_requires_permission("print_info"), None);
        assert_eq!(import_requires_permission("host_get_platform"), Some("host_get_platform"));
    }

    #[test]
    fn test_has_permission() {
        let perms = vec!["host_exec".to_string(), "get_env".to_string()];
        assert!(has_permission(&perms, "host_exec"));
        assert!(has_permission(&perms, "get_env"));
        assert!(!has_permission(&perms, "net_post"));
    }

    #[test]
    fn test_parse_args_empty() {
        let args = parse_args("");
        assert!(args.is_empty(), "Empty input should return empty vector");
    }

    #[test]
    fn test_parse_args_simple() {
        let args = parse_args("command arg1 arg2");
        assert_eq!(args, vec!["command", "arg1", "arg2"]);
    }

    #[test]
    fn test_parse_args_with_quotes() {
        let args = parse_args("command \"quoted argument\" regular_arg");
        assert_eq!(args, vec!["command", "quoted argument", "regular_arg"]);
    }

    #[test]
    fn test_parse_args_multiple_spaces() {
        let args = parse_args("   command    arg1   \"arg  with  spaces\"  ");
        assert_eq!(args, vec!["command", "arg1", "arg  with  spaces"]);
    }
}
