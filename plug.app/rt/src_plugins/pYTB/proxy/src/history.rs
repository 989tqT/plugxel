// host-exit watchdog and persistent log/metrics history stored under \.plugxel/data/pYTB/pYTB-adblock/logs

use crate::mitm::{ProxyState, ProxyStatsSnapshot};
use crate::setup;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEvent {
    pub ts_ms: u64,
    pub ts_utc: String,
    pub level: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub details: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CumulativeTotals {
    pub sessions_started: u64,
    pub auto_shutdowns: u64,
    pub total_requests: u64,
    pub total_ads_stripped: u64,
    pub total_json_rewritten: u64,
    pub total_html_injected: u64,
    pub total_decoy_spoofed: u64,
    pub total_sponsor_skipped: u64,
    #[serde(default)]
    pub last_shutdown_reason: String,
    #[serde(default)]
    pub last_updated_utc: String,
}

#[derive(Debug, Clone, Copy)]
pub struct HostWatchTarget {
    pub pid: u32,
    pub ctime: u64,
}

pub fn logs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("logs")
}

pub fn events_log_path(data_dir: &Path) -> PathBuf {
    logs_dir(data_dir).join("events.jsonl")
}

pub fn archived_log_path(data_dir: &Path) -> PathBuf {
    logs_dir(data_dir).join("events.jsonl.1")
}

pub fn totals_path(data_dir: &Path) -> PathBuf {
    logs_dir(data_dir).join("totals.json")
}

pub fn now_epoch_ms_and_utc() -> (u64, String) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    (secs * 1000 + millis as u64, format_utc_timestamp(secs, millis))
}

fn format_utc_timestamp(epoch_secs: u64, millis: u32) -> String {
    let days = (epoch_secs / 86400) as i64;
    let rem = (epoch_secs % 86400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, m, d, hour, min, sec, millis
    )
}

pub fn sanitize_url_path(raw: &str) -> String {
    let stripped = raw.split('?').next().unwrap_or(raw);
    if stripped.len() > 120 {
        format!("{}...", &stripped[..120])
    } else {
        stripped.to_string()
    }
}

pub fn append_event(data_dir: &Path, level: &str, kind: &str, summary: &str, details: &str) {
    let dir = logs_dir(data_dir);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let log_file = events_log_path(data_dir);
    if let Ok(meta) = fs::metadata(&log_file) {
        if meta.len() >= MAX_LOG_BYTES {
            let bak = archived_log_path(data_dir);
            let _ = fs::remove_file(&bak);
            let _ = fs::rename(&log_file, &bak);
        }
    }

    let (ts_ms, ts_utc) = now_epoch_ms_and_utc();
    let ev = LogEvent {
        ts_ms,
        ts_utc,
        level: level.to_string(),
        kind: kind.to_string(),
        summary: summary.to_string(),
        details: details.to_string(),
    };
    if let Ok(mut line) = serde_json::to_string(&ev) {
        line.push('\n');
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_file) {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

pub fn load_totals(data_dir: &Path) -> CumulativeTotals {
    if let Ok(raw) = fs::read_to_string(totals_path(data_dir)) {
        if let Ok(t) = serde_json::from_str::<CumulativeTotals>(&raw) {
            return t;
        }
    }
    CumulativeTotals::default()
}

pub fn save_totals(data_dir: &Path, totals: &CumulativeTotals) {
    let dir = logs_dir(data_dir);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(raw) = serde_json::to_string_pretty(totals) {
        let _ = fs::write(totals_path(data_dir), raw.as_bytes());
    }
}

pub fn record_session_started(data_dir: &Path) {
    let mut totals = load_totals(data_dir);
    totals.sessions_started = totals.sessions_started.saturating_add(1);
    totals.last_updated_utc = now_epoch_ms_and_utc().1;
    save_totals(data_dir, &totals);
}

pub fn flush_stats_delta(
    data_dir: &Path,
    cur: &ProxyStatsSnapshot,
    prev: &mut ProxyStatsSnapshot,
    auto_shutdown_reason: Option<&str>,
) {
    let d_req = cur.requests_total.saturating_sub(prev.requests_total);
    let d_ads = cur.ads_stripped.saturating_sub(prev.ads_stripped);
    let d_json = cur.json_rewritten.saturating_sub(prev.json_rewritten);
    let d_html = cur.html_injected.saturating_sub(prev.html_injected);
    let d_decoy = cur.decoy_spoofed.saturating_sub(prev.decoy_spoofed);
    let d_sb = cur.sponsor_skipped.saturating_sub(prev.sponsor_skipped);

    if d_req == 0
        && d_ads == 0
        && d_json == 0
        && d_html == 0
        && d_decoy == 0
        && d_sb == 0
        && auto_shutdown_reason.is_none()
    {
        return;
    }

    let mut totals = load_totals(data_dir);
    totals.total_requests = totals.total_requests.saturating_add(d_req);
    totals.total_ads_stripped = totals.total_ads_stripped.saturating_add(d_ads);
    totals.total_json_rewritten = totals.total_json_rewritten.saturating_add(d_json);
    totals.total_html_injected = totals.total_html_injected.saturating_add(d_html);
    totals.total_decoy_spoofed = totals.total_decoy_spoofed.saturating_add(d_decoy);
    totals.total_sponsor_skipped = totals.total_sponsor_skipped.saturating_add(d_sb);
    if let Some(reason) = auto_shutdown_reason {
        if reason.starts_with("host_exit") {
            totals.auto_shutdowns = totals.auto_shutdowns.saturating_add(1);
        }
        totals.last_shutdown_reason = reason.to_string();
    }
    totals.last_updated_utc = now_epoch_ms_and_utc().1;
    save_totals(data_dir, &totals);

    prev.requests_total = cur.requests_total;
    prev.ads_stripped = cur.ads_stripped;
    prev.json_rewritten = cur.json_rewritten;
    prev.html_injected = cur.html_injected;
    prev.decoy_spoofed = cur.decoy_spoofed;
    prev.sponsor_skipped = cur.sponsor_skipped;
}

fn read_events_from_file(path: &Path, out: &mut Vec<LogEvent>) {
    if let Ok(f) = fs::File::open(path) {
        let reader = BufReader::new(f);
        for line in reader.lines().flatten() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<LogEvent>(trimmed) {
                out.push(ev);
            }
        }
    }
}

pub fn read_all_events(data_dir: &Path) -> Vec<LogEvent> {
    let mut all = Vec::new();
    let bak = archived_log_path(data_dir);
    if bak.exists() {
        read_events_from_file(&bak, &mut all);
    }
    let cur = events_log_path(data_dir);
    if cur.exists() {
        read_events_from_file(&cur, &mut all);
    }
    all
}

pub fn format_event_line(ev: &LogEvent) -> String {
    let ts_short = ev.ts_utc.trim_end_matches('Z').replace('T', " ");
    if ev.details.is_empty() {
        format!("{} [{}][{}] {}", ts_short, ev.level, ev.kind, ev.summary)
    } else {
        format!(
            "{} [{}][{}] {} :: {}",
            ts_short, ev.level, ev.kind, ev.summary, ev.details
        )
    }
}

pub fn write_watch_meta(data_dir: &Path, target: Option<HostWatchTarget>) {
    let meta_path = data_dir.join("host_watch.txt");
    match target {
        Some(t) => {
            let _ = fs::write(&meta_path, format!("{}:{}\n", t.pid, t.ctime));
        }
        None => {
            let _ = fs::remove_file(&meta_path);
        }
    }
}

pub fn read_watch_meta(data_dir: &Path) -> Option<HostWatchTarget> {
    let raw = fs::read_to_string(data_dir.join("host_watch.txt")).ok()?;
    let trimmed = raw.trim();
    let (pid_s, ct_s) = trimmed.split_once(':')?;
    let pid = pid_s.parse::<u32>().ok()?;
    let ctime = ct_s.parse::<u64>().ok().unwrap_or(0);
    Some(HostWatchTarget { pid, ctime })
}

#[cfg(windows)]
mod win_proc {
    use super::HostWatchTarget;
    use std::ffi::c_void;

    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x00100000;
    const INFINITE: u32 = 0xFFFFFFFF;
    const WAIT_OBJECT_0: u32 = 0;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct ProcessEntry32W {
        dwSize: u32,
        cntUsage: u32,
        th32ProcessID: u32,
        th32DefaultHeapID: usize,
        th32ModuleID: u32,
        cntThreads: u32,
        th32ParentProcessID: u32,
        pcPriClassBase: i32,
        dwFlags: u32,
        szExeFile: [u16; 260],
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    #[derive(Default)]
    struct FileTime {
        dwLowDateTime: u32,
        dwHighDateTime: u32,
    }

    extern "system" {
        fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> *mut c_void;
        fn Process32FirstW(hSnapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(hSnapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            hProcess: *mut c_void,
            dwFlags: u32,
            lpExeName: *mut u16,
            lpdwSize: *mut u32,
        ) -> i32;
        fn GetProcessTimes(
            hProcess: *mut c_void,
            lpCreationTime: *mut FileTime,
            lpExitTime: *mut FileTime,
            lpKernelTime: *mut FileTime,
            lpUserTime: *mut FileTime,
        ) -> i32;
        fn GetExitCodeProcess(hProcess: *mut c_void, lpExitCode: *mut u32) -> i32;
        fn WaitForSingleObject(hHandle: *mut c_void, dwMilliseconds: u32) -> u32;
        fn CloseHandle(hObject: *mut c_void) -> i32;
    }

    fn invalid_handle(h: *mut c_void) -> bool {
        h.is_null() || (h as isize) == -1
    }

    fn find_parent_and_name(pid: u32) -> Option<(u32, String)> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if invalid_handle(snap) {
                return None;
            }
            let mut pe: ProcessEntry32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<ProcessEntry32W>() as u32;
            let mut res = None;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    if pe.th32ProcessID == pid {
                        let len = pe
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(pe.szExeFile.len());
                        let name = String::from_utf16_lossy(&pe.szExeFile[..len]);
                        res = Some((pe.th32ParentProcessID, name));
                        break;
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            res
        }
    }

    fn query_process_image_and_ctime(pid: u32) -> Option<(String, u64)> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 512];
            let mut sz = buf.len() as u32;
            let name = if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz) != 0 {
                String::from_utf16_lossy(&buf[..sz as usize])
            } else {
                String::new()
            };
            let (mut ct, mut et, mut kt, mut ut) = (
                FileTime::default(),
                FileTime::default(),
                FileTime::default(),
                FileTime::default(),
            );
            let ctime = if GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) != 0 {
                ((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64)
            } else {
                0
            };
            CloseHandle(h);
            Some((name, ctime))
        }
    }

    pub fn detect_host_plugxel() -> Option<HostWatchTarget> {
        let mut cursor = std::process::id();
        for _ in 0..4 {
            let (ppid, _) = find_parent_and_name(cursor)?;
            if ppid <= 4 || ppid == cursor {
                return None;
            }
            if let Some((img, ctime)) = query_process_image_and_ctime(ppid) {
                let base = std::path::Path::new(&img)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&img)
                    .to_ascii_lowercase();
                if base.contains("plugxel") {
                    return Some(HostWatchTarget { pid: ppid, ctime });
                }
            } else if let Some((_, exe_name)) = find_parent_and_name(ppid) {
                if exe_name.to_ascii_lowercase().contains("plugxel") {
                    return Some(HostWatchTarget {
                        pid: ppid,
                        ctime: 0,
                    });
                }
            }
            cursor = ppid;
        }
        None
    }

    pub fn query_ctime(pid: u32) -> u64 {
        query_process_image_and_ctime(pid)
            .map(|(_, c)| c)
            .unwrap_or(0)
    }

    pub fn wait_for_exit(target: HostWatchTarget) {
        unsafe {
            let h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, target.pid);
            if !h.is_null() {
                if target.ctime != 0 {
                    let (mut ct, mut et, mut kt, mut ut) = (
                        FileTime::default(),
                        FileTime::default(),
                        FileTime::default(),
                        FileTime::default(),
                    );
                    if GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) != 0 {
                        let actual = ((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64);
                        if actual != target.ctime {
                            CloseHandle(h);
                            return;
                        }
                    }
                }
                let mut code: u32 = 0;
                // STILL_ACTIVE == 259
                if GetExitCodeProcess(h, &mut code) != 0 && code != 259 {
                    CloseHandle(h);
                    return;
                }
                let w = WaitForSingleObject(h, INFINITE);
                CloseHandle(h);
                if w == WAIT_OBJECT_0 {
                    return;
                }
            }
        }
        // fallback poll when SYNCHRONIZE handle could not be opened
        loop {
            if let Some((_, ctime)) = query_process_image_and_ctime(target.pid) {
                if target.ctime != 0 && ctime != 0 && ctime != target.ctime {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            } else {
                return;
            }
        }
    }
}

#[cfg(not(windows))]
mod unix_proc {
    use super::HostWatchTarget;
    use std::fs;
    use std::path::Path;

    extern "C" {
        fn getppid() -> i32;
    }

    fn read_proc_stat(pid: u32) -> Option<(u32, char, u64)> {
        let raw = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
        let rparen = raw.rfind(')')?;
        let after = raw.get(rparen + 2..)?;
        let fields: Vec<&str> = after.split_whitespace().collect();
        // after ')': [0]=state, [1]=ppid, ... [19]=starttime (field 22 overall)
        let state = fields.first()?.chars().next()?;
        let ppid = fields.get(1)?.parse::<u32>().ok()?;
        let starttime = fields.get(19)?.parse::<u64>().ok()?;
        Some((ppid, state, starttime))
    }

    pub fn detect_host_plugxel() -> Option<HostWatchTarget> {
        let mut cursor = unsafe { getppid() };
        if cursor <= 1 {
            return None;
        }
        let mut pid = cursor as u32;
        for _ in 0..4 {
            let exe_name = fs::read_link(format!("/proc/{}/exe", pid))
                .ok()
                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                .or_else(|| {
                    fs::read_to_string(format!("/proc/{}/comm", pid))
                        .ok()
                        .map(|s| s.trim().to_string())
                })
                .unwrap_or_default();
            let (ppid, state, ctime) = read_proc_stat(pid)?;
            if state != 'Z' && exe_name.to_ascii_lowercase().contains("plugxel") {
                return Some(HostWatchTarget { pid, ctime });
            }
            if ppid <= 1 || ppid == pid {
                return None;
            }
            pid = ppid;
        }
        let _ = Path::new("");
        let _ = &mut cursor;
        None
    }

    pub fn query_ctime(pid: u32) -> u64 {
        read_proc_stat(pid).map(|(_, _, st)| st).unwrap_or(0)
    }

    pub fn wait_for_exit(target: HostWatchTarget) {
        loop {
            match read_proc_stat(target.pid) {
                Some((_, state, ctime)) if state != 'Z' => {
                    if target.ctime != 0 && ctime != target.ctime {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                _ => return,
            }
        }
    }
}

pub fn detect_host_plugxel_target() -> Option<HostWatchTarget> {
    #[cfg(windows)]
    {
        win_proc::detect_host_plugxel()
    }
    #[cfg(not(windows))]
    {
        unix_proc::detect_host_plugxel()
    }
}

pub fn query_pid_ctime(pid: u32) -> u64 {
    #[cfg(windows)]
    {
        win_proc::query_ctime(pid)
    }
    #[cfg(not(windows))]
    {
        unix_proc::query_ctime(pid)
    }
}

pub fn spawn_host_exit_watchdog(
    data_dir: PathBuf,
    target: Option<HostWatchTarget>,
    state: Arc<ProxyState>,
) {
    let last_flushed = Arc::new(Mutex::new(ProxyStatsSnapshot {
        requests_total: 0,
        json_rewritten: 0,
        html_injected: 0,
        decoy_spoofed: 0,
        ads_stripped: 0,
        sponsor_skipped: 0,
    }));

    // periodic session totals checkpoint (every 5s while running)
    let checkpoint_dir = data_dir.clone();
    let checkpoint_state = Arc::clone(&state);
    let checkpoint_flushed = Arc::clone(&last_flushed);
    std::thread::spawn(move || {
        while checkpoint_state.running.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(5));
            let snap = checkpoint_state.stats.snapshot();
            if let Ok(mut prev) = checkpoint_flushed.lock() {
                flush_stats_delta(&checkpoint_dir, &snap, &mut prev, None);
            }
        }
    });

    if let Some(t) = target {
        std::thread::spawn(move || {
            #[cfg(windows)]
            win_proc::wait_for_exit(t);
            #[cfg(not(windows))]
            unix_proc::wait_for_exit(t);

            state.running.store(false, Ordering::SeqCst);
            let _ = setup::proxy_off();

            let snap = state.stats.snapshot();
            if let Ok(mut prev) = last_flushed.lock() {
                flush_stats_delta(
                    &data_dir,
                    &snap,
                    &mut prev,
                    Some(&format!("host_exit(pid={})", t.pid)),
                );
            }

            append_event(
                &data_dir,
                "INFO",
                "AUTO_SHUTDOWN",
                &format!("Host plugxel (PID {}) exited; disabled PAC and terminated proxy.", t.pid),
                &format!(
                    "req={} ads={} json={} html={} decoy={} sb={}",
                    snap.requests_total,
                    snap.ads_stripped,
                    snap.json_rewritten,
                    snap.html_injected,
                    snap.decoy_spoofed,
                    snap.sponsor_skipped
                ),
            );

            let pid_path = data_dir.join("proxy.pid");
            if let Ok(cur_pid_txt) = fs::read_to_string(&pid_path) {
                if cur_pid_txt.trim().parse::<u32>().ok() == Some(std::process::id()) {
                    let _ = fs::remove_file(&pid_path);
                }
            }
            write_watch_meta(&data_dir, None);
            std::process::exit(0);
        });
    }
}

pub fn cmd_logs(data_dir: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("tail");
    let log_file = events_log_path(data_dir);
    let bak_file = archived_log_path(data_dir);

    match sub {
        "clear" | "reset" => {
            let _ = fs::remove_file(&log_file);
            let _ = fs::remove_file(&bak_file);
            let _ = fs::remove_file(totals_path(data_dir));
            println!("[OK] Cleared pYTB-adblock log history & cumulative metrics at {}", logs_dir(data_dir).display());
            Ok(())
        }
        "stats" | "metrics" => {
            let totals = load_totals(data_dir);
            let cfg_raw = fs::read_to_string(data_dir.join("config.json")).unwrap_or_default();
            let port = serde_json::from_str::<serde_json::Value>(&cfg_raw)
                .ok()
                .and_then(|v| v.get("proxy_port").and_then(|p| p.as_u64()))
                .unwrap_or(8787) as u16;
            let live_opt = setup::check_daemon_alive(port);
            let pid_str = fs::read_to_string(data_dir.join("proxy.pid"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "none".to_string());
            let watch_str = read_watch_meta(data_dir)
                .map(|w| format!("PID {} (ctime {})", w.pid, w.ctime))
                .unwrap_or_else(|| "none".to_string());
            let pac_status = setup::proxy_status(port);
            let log_bytes = fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0)
                + fs::metadata(&bak_file).map(|m| m.len()).unwrap_or(0);
            let ev_count = read_all_events(data_dir).len();

            println!("pYTB-adblock Log & Telemetry History");
            println!("------------------------------------------------------------");
            println!("  Data Dir      {}", data_dir.display());
            println!("  Events File   {} ({} entries, {} B)", log_file.display(), ev_count, log_bytes);
            println!("  Totals File   {}", totals_path(data_dir).display());
            println!("  Daemon        {} (PID: {}, port: {})", if live_opt.is_some() { "RUNNING" } else { "STOPPED" }, pid_str, port);
            println!("  Host Watchdog {}", watch_str);
            println!("  System PAC    {}", pac_status);
            println!("  Cumulative    Sessions: {} | Auto-Shutdowns: {}", totals.sessions_started, totals.auto_shutdowns);
            println!(
                "  All-Time Ads  Req: {} | Ads: {} | JSON: {} | HTML: {} | Decoy: {} | SB: {}",
                totals.total_requests,
                totals.total_ads_stripped,
                totals.total_json_rewritten,
                totals.total_html_injected,
                totals.total_decoy_spoofed,
                totals.total_sponsor_skipped
            );
            if let Some(body) = live_opt {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                    let g = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
                    println!(
                        "  Current Run   Req: {} | Ads: {} | JSON: {} | HTML: {} | Decoy: {} | SB: {}",
                        g("requests_total"), g("ads_stripped"), g("json_rewritten"), g("html_injected"), g("decoy_spoofed"), g("sponsor_skipped")
                    );
                }
            }
            if !totals.last_shutdown_reason.is_empty() {
                println!("  Last Exit     {} ({})", totals.last_shutdown_reason, totals.last_updated_utc);
            }
            println!("------------------------------------------------------------");
            Ok(())
        }
        _ => {
            let all = read_all_events(data_dir);
            let totals = load_totals(data_dir);
            println!("pYTB-adblock Logs ({})", log_file.display());
            println!(
                "Totals: Sessions={} AutoStops={} Req={} Ads={} JSON={} HTML={} Decoy={} SB={}",
                totals.sessions_started,
                totals.auto_shutdowns,
                totals.total_requests,
                totals.total_ads_stripped,
                totals.total_json_rewritten,
                totals.total_html_injected,
                totals.total_decoy_spoofed,
                totals.total_sponsor_skipped
            );
            println!("------------------------------------------------------------");

            let filtered: Vec<&LogEvent> = match sub {
                "errors" | "error" | "warn" => all
                    .iter()
                    .filter(|e| e.level.eq_ignore_ascii_case("ERROR") || e.level.eq_ignore_ascii_case("WARN"))
                    .collect(),
                "filter" => {
                    let q = args.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    if q.is_empty() {
                        return Err("usage: logs filter <keyword>".to_string());
                    }
                    all.iter()
                        .filter(|e| {
                            e.kind.to_ascii_lowercase().contains(&q)
                                || e.level.to_ascii_lowercase().contains(&q)
                                || e.summary.to_ascii_lowercase().contains(&q)
                                || e.details.to_ascii_lowercase().contains(&q)
                        })
                        .collect()
                }
                _ => all.iter().collect(),
            };

            if filtered.is_empty() {
                println!("  (no matching log entries recorded yet)");
                return Ok(());
            }

            let show_slice: &[&LogEvent] = if sub == "all" {
                &filtered
            } else {
                let n = if sub == "tail" {
                    args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(25)
                } else {
                    sub.parse::<usize>().ok().unwrap_or(25)
                }
                .clamp(1, 500);
                let start = filtered.len().saturating_sub(n);
                &filtered[start..]
            };

            for ev in show_slice {
                println!("  {}", format_event_line(ev));
            }
            if show_slice.len() < filtered.len() {
                println!(
                    "  ... showing latest {} of {} entries (use 'logs all' for full history)",
                    show_slice.len(),
                    filtered.len()
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_utc_timestamp_format_epoch() {
        assert_eq!(format_utc_timestamp(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_utc_timestamp(1796726604, 125),
            "2026-12-08T10:43:24.125Z"
        );
    }

    #[test]
    fn test_log_append_read_clear_and_totals_delta() {
        let tmp = std::env::temp_dir().join(format!("pYTB_hist_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        append_event(&tmp, "INFO", "START", "started daemon", "port=8787");
        append_event(&tmp, "ERROR", "MITM_ERROR", "upstream timeout", "host=www.youtube.com");
        let events = read_all_events(&tmp);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, "START");
        assert_eq!(events[1].level, "ERROR");

        let mut prev = ProxyStatsSnapshot {
            requests_total: 0,
            json_rewritten: 0,
            html_injected: 0,
            decoy_spoofed: 0,
            ads_stripped: 0,
            sponsor_skipped: 0,
        };
        let cur = ProxyStatsSnapshot {
            requests_total: 10,
            json_rewritten: 2,
            html_injected: 1,
            decoy_spoofed: 3,
            ads_stripped: 7,
            sponsor_skipped: 1,
        };
        flush_stats_delta(&tmp, &cur, &mut prev, Some("host_exit(pid=999)"));
        let totals = load_totals(&tmp);
        assert_eq!(totals.total_requests, 10);
        assert_eq!(totals.total_ads_stripped, 7);
        assert_eq!(totals.auto_shutdowns, 1);
        assert_eq!(totals.last_shutdown_reason, "host_exit(pid=999)");

        assert_eq!(sanitize_url_path("/watch?v=abc&token=secret"), "/watch");

        cmd_logs(&tmp, &["clear".to_string()]).unwrap();
        assert!(read_all_events(&tmp).is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }
}
