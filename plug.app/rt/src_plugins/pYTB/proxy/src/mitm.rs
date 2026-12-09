// multi threaded mitm https proxy and pac bridge for youtube adblock

use crate::assets::{build_userscript_js, PytbConfig};
use crate::ca::CaAuthority;
use crate::history;
use crate::http::{
    finalize_rewritten_response, gunzip, read_body_for_headers, read_headers_only, read_request,
    write_all_flush, HttpMessage, MAX_REWRITE_BODY_BYTES,
};
use crate::sanitizer::{
    is_ad_telemetry_endpoint, sanitize_and_inject_html, sanitize_json_bytes,
    should_rewrite_html, should_sanitize_json_path, synthetic_ad_probe_response,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::io::{self, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ProxyStats {
    pub requests_total: AtomicU64,
    pub json_rewritten: AtomicU64,
    pub html_injected: AtomicU64,
    pub decoy_spoofed: AtomicU64,
    pub ads_stripped: AtomicU64,
    pub sponsor_skipped: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyStatsSnapshot {
    pub requests_total: u64,
    pub json_rewritten: u64,
    pub html_injected: u64,
    pub decoy_spoofed: u64,
    pub ads_stripped: u64,
    pub sponsor_skipped: u64,
}

impl ProxyStats {
    pub fn snapshot(&self) -> ProxyStatsSnapshot {
        ProxyStatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            json_rewritten: self.json_rewritten.load(Ordering::Relaxed),
            html_injected: self.html_injected.load(Ordering::Relaxed),
            decoy_spoofed: self.decoy_spoofed.load(Ordering::Relaxed),
            ads_stripped: self.ads_stripped.load(Ordering::Relaxed),
            sponsor_skipped: self.sponsor_skipped.load(Ordering::Relaxed),
        }
    }
}

pub struct ProxyState {
    pub ca: Arc<CaAuthority>,
    pub config: RwLock<PytbConfig>,
    pub stats: ProxyStats,
    pub client_tls_cfg: Arc<ClientConfig>,
    pub running: AtomicBool,
    pub data_dir: Option<PathBuf>,
}

impl ProxyState {
    pub fn new(ca: Arc<CaAuthority>, initial_cfg: PytbConfig, data_dir: Option<PathBuf>) -> Arc<Self> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut client_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        Arc::new(Self {
            ca,
            config: RwLock::new(initial_cfg),
            stats: ProxyStats::default(),
            client_tls_cfg: Arc::new(client_cfg),
            running: AtomicBool::new(true),
            data_dir,
        })
    }
}

fn log_mitm_event(state: &ProxyState, level: &str, kind: &str, summary: &str, details: &str) {
    if let Some(ref dir) = state.data_dir {
        history::append_event(dir, level, kind, summary, details);
    }
}

pub fn build_pac_script(port: u16) -> String {
    format!(
        r#"function FindProxyForURL(url, host) {{
  host = host.toLowerCase();
  if (
    host === "youtube.com" || dnsDomainIs(host, ".youtube.com") ||
    host === "youtube-nocookie.com" || dnsDomainIs(host, ".youtube-nocookie.com") ||
    host === "youtubei.googleapis.com" ||
    host === "doubleclick.net" || dnsDomainIs(host, ".doubleclick.net") ||
    host === "googlesyndication.com" || dnsDomainIs(host, ".googlesyndication.com") ||
    host === "adservice.google.com" ||
    host === "googleadservices.com" || dnsDomainIs(host, ".googleadservices.com")
  ) {{
    return "PROXY 127.0.0.1:{}; DIRECT";
  }}
  return "DIRECT";
}}
"#,
        port
    )
}

fn is_mitm_scope_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "youtube.com"
        || h.ends_with(".youtube.com")
        || h == "youtube-nocookie.com"
        || h.ends_with(".youtube-nocookie.com")
        || h == "youtubei.googleapis.com"
        || h == "doubleclick.net"
        || h.ends_with(".doubleclick.net")
        || h == "googlesyndication.com"
        || h.ends_with(".googlesyndication.com")
        || h == "adservice.google.com"
        || h == "googleadservices.com"
        || h.ends_with(".googleadservices.com")
}

fn is_forbidden_connect_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

fn resolve_public_target(host: &str, port: u16) -> Result<SocketAddr, String> {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower == "localhost.localdomain" {
        return Err("loopback connect denied".to_string());
    }
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("dns resolve failed: {}", e))?;
    for addr in addrs {
        if !is_forbidden_connect_ip(&addr.ip()) {
            return Ok(addr);
        }
    }
    Err("private or loopback target blocked".to_string())
}

pub fn run_proxy_server(state: Arc<ProxyState>, port: u16) -> Result<(), String> {
    let addr = format!("127.0.0.1:{}", port);
    let listener =
        TcpListener::bind(&addr).map_err(|e| format!("bind {} failed: {}", addr, e))?;
    println!("[pYTB/proxy] listening on http://{}", addr);

    for stream_res in listener.incoming() {
        if !state.running.load(Ordering::Relaxed) {
            break;
        }
        if let Ok(stream) = stream_res {
            let st = Arc::clone(&state);
            std::thread::spawn(move || {
                let _ = handle_client_connection(stream, st);
            });
        }
    }
    Ok(())
}

fn handle_client_connection(mut stream: TcpStream, state: Arc<ProxyState>) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));

    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let Some(req) = read_request(&mut reader)? else {
        return Ok(());
    };
    let (method, target) = req.request_method_and_target();
    let method_upper = method.to_ascii_uppercase();

        if method_upper == "CONNECT" {
        let (host, port) = split_host_port(target, 443);
        let upstream_addr = match resolve_public_target(&host, port) {
            Ok(a) => a,
            Err(reason) => {
                log_mitm_event(&state, "WARN", "SSRF_BLOCK", &format!("Blocked CONNECT {}", host), &reason);
                let msg = format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{}", reason.len(), reason);
                let _ = write_all_flush(&mut stream, msg.as_bytes());
                return Ok(());
            }
        };

        write_all_flush(&mut stream, b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        // release buffered reader back into raw tcp stream after handshake
        let raw_client = reader.into_inner();
        if is_mitm_scope_host(&host) {
            return handle_tls_mitm(raw_client, &host, upstream_addr, state);
        }
        return handle_blind_tunnel(raw_client, upstream_addr);
    }

    handle_local_http_endpoint(&mut stream, &method_upper, target, &req.body, &state)
}

fn split_host_port(target: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = target.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(&['[', ']'][..]).to_string(), port);
        }
    }
    (target.to_string(), default_port)
}

fn handle_local_http_endpoint(
    stream: &mut TcpStream,
    method: &str,
    target: &str,
    body: &[u8],
    state: &ProxyState,
) -> Result<(), String> {
    let path = target.split('?').next().unwrap_or(target);
    let cfg = state.config.read().unwrap().clone();

    if method == "OPTIONS" {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\n\r\n";
        return write_all_flush(stream, resp.as_bytes());
    }

    match path {
        "/proxy.pac" => {
            let pac = build_pac_script(cfg.proxy_port);
            send_simple_http(stream, 200, "application/x-ns-proxy-autoconfig", pac.as_bytes())
        }
        "/ca.crt" => send_simple_http(
            stream,
            200,
            "application/x-x509-ca-cert",
            state.ca.root_pem().as_bytes(),
        ),
        "/pYTB-adblock.user.js" => {
            let js = build_userscript_js(&cfg);
            send_simple_http(
                stream,
                200,
                "application/javascript; charset=utf-8",
                js.as_bytes(),
            )
        }
        "/config.json" => {
            let json = serde_json::to_vec_pretty(&cfg).unwrap_or_else(|_| b"{}".to_vec());
            send_simple_http(stream, 200, "application/json", &json)
        }
        "/stats.json" | "/health" => {
            let snap = state.stats.snapshot();
            let json = serde_json::to_vec_pretty(&snap).unwrap_or_else(|_| b"{}".to_vec());
            send_simple_http(stream, 200, "application/json", &json)
        }
        "/live.json" => {
            let snap = state.stats.snapshot();
            let watch_pid = state
                .data_dir
                .as_ref()
                .and_then(|d| history::read_watch_meta(d))
                .map(|w| w.pid);
            let live = serde_json::json!({
                "running": true,
                "build_tag": "2026-12-09-watchdog-logs",
                "enabled": cfg.enabled,
                "mode": cfg.mode,
                "sponsorblock_enabled": cfg.sponsorblock_enabled,
                "sponsorblock_cats": cfg.sponsorblock_categories.len(),
                "sabr_ssai_scrub": cfg.sabr_ssai_scrub,
                "decoy_telemetry_spoof": cfg.decoy_telemetry_spoof,
                "whitelist_count": cfg.whitelist_channels.len(),
                "proxy_port": cfg.proxy_port,
                "watch_pid": watch_pid,
                "requests_total": snap.requests_total,
                "json_rewritten": snap.json_rewritten,
                "html_injected": snap.html_injected,
                "decoy_spoofed": snap.decoy_spoofed,
                "ads_stripped": snap.ads_stripped,
                "sponsor_skipped": snap.sponsor_skipped
            });
            let json = serde_json::to_vec(&live).unwrap_or_else(|_| b"{}".to_vec());
            send_simple_http(stream, 200, "application/json", &json)
        }
        "/stats/bump" if method == "OPTIONS" => {
            let head = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())
        }
        "/stats/bump" if method == "POST" => {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
                if v.get("kind").and_then(|k| k.as_str()) == Some("sb") {
                    state.stats.sponsor_skipped.fetch_add(1, Ordering::Relaxed);
                    log_mitm_event(state, "INFO", "SPONSOR_SKIP", "Skipped sponsored segment", "");
                } else {
                    state.stats.ads_stripped.fetch_add(1, Ordering::Relaxed);
                    log_mitm_event(state, "INFO", "JS_AD_BLOCK", "Client blocked/skipped ad", "");
                }
            }
            send_simple_http(stream, 200, "application/json", b"{\"ok\":true}")
        }
        _ => send_simple_http(
            stream,
            404,
            "text/plain",
            b"pYTB proxy bridge active. Endpoints: /proxy.pac /ca.crt /pYTB-adblock.user.js /config.json /stats.json",
        ),
    }
}

fn send_simple_http(stream: &mut TcpStream, status: u16, ct: &str, body: &[u8]) -> Result<(), String> {
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        reason,
        ct,
        body.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    write_all_flush(stream, body)
}

fn handle_blind_tunnel(client: TcpStream, upstream_addr: SocketAddr) -> Result<(), String> {
    let upstream = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(10))
        .map_err(|e| format!("upstream connect failed: {}", e))?;
    let mut c_read = client.try_clone().map_err(|e| e.to_string())?;
    let mut c_write = client;
    let mut u_read = upstream.try_clone().map_err(|e| e.to_string())?;
    let mut u_write = upstream;

    let t = std::thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
    });
    let _ = io::copy(&mut u_read, &mut c_write);
    let _ = t.join();
    Ok(())
}

fn handle_tls_mitm(
    client_tcp: TcpStream,
    host: &str,
    upstream_addr: SocketAddr,
    state: Arc<ProxyState>,
) -> Result<(), String> {
    let srv_cfg = state.ca.server_config_for_host(host)?;
    let mut server_conn =
        ServerConnection::new(srv_cfg).map_err(|e| format!("server tls init failed: {}", e))?;
    let mut client_tcp = client_tcp;
    server_conn
        .complete_io(&mut client_tcp)
        .map_err(|e| format!("client tls handshake failed: {}", e))?;

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| "invalid upstream sni host".to_string())?;
    let mut upstream_tcp = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(10))
        .map_err(|e| format!("upstream tcp failed: {}", e))?;
    let _ = upstream_tcp.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = upstream_tcp.set_write_timeout(Some(Duration::from_secs(20)));

    let mut client_conn = ClientConnection::new(Arc::clone(&state.client_tls_cfg), server_name)
        .map_err(|e| format!("upstream tls init failed: {}", e))?;
    client_conn
        .complete_io(&mut upstream_tcp)
        .map_err(|e| format!("upstream tls handshake failed: {}", e))?;

    let client_tls = StreamOwned::new(server_conn, client_tcp);
    let mut upstream_tls = StreamOwned::new(client_conn, upstream_tcp);
    let mut client_reader = BufReader::new(client_tls);

    for _ in 0..256 {
        let Some(mut req) = read_request(&mut client_reader)? else {
            break;
        };
        state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
        let cfg = state.config.read().unwrap().clone();
        let (method, target) = req.request_method_and_target();
        let method_owned = method.to_ascii_uppercase();
        let path_owned = target.to_string();

        if cfg.enabled && cfg.decoy_telemetry_spoof && is_ad_telemetry_endpoint(host, &path_owned) {
            let probe_resp = synthetic_ad_probe_response(&path_owned);
            state.stats.decoy_spoofed.fetch_add(1, Ordering::Relaxed);
            state.stats.ads_stripped.fetch_add(1, Ordering::Relaxed);
            log_mitm_event(&state, "INFO", "DECOY_SPOOF", &format!("Spoofed ad probe on {}", host), &history::sanitize_url_path(&path_owned));
            write_all_flush(client_reader.get_mut(), &probe_resp.to_wire_bytes())?;
            continue;
        }

        let is_json_candidate = cfg.enabled && should_sanitize_json_path(host, &path_owned);
        let may_be_html = cfg.enabled
            && (host == "www.youtube.com"
                || host == "m.youtube.com"
                || host == "music.youtube.com"
                || host == "www.youtube-nocookie.com")
            && method_owned == "GET"
            && !path_owned.starts_with("/s/")
            && !path_owned.starts_with("/yts/");

        if is_json_candidate || may_be_html {
            // ask upstream for gzip or plain so we never deal with zstd/br during rewrite
            req.set_header("Accept-Encoding", "gzip, identity");
        }
        req.set_header("Connection", "close");

        write_all_flush(&mut upstream_tls, &req.to_wire_bytes())?;

        let is_head = method_owned == "HEAD";
        let mut upstream_reader = BufReader::new(&mut upstream_tls);
        let Some((resp_start, resp_headers)) = read_headers_only(&mut upstream_reader)? else {
            break;
        };

        let content_type = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str());
        let content_len = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok());

        let is_html_candidate =
            may_be_html && should_rewrite_html(host, &path_owned, content_type);
        let within_cap = content_len.map_or(true, |n| n <= MAX_REWRITE_BODY_BYTES);

        if (is_json_candidate || is_html_candidate) && within_cap {
            // read full buffered response for rewrite
            let status_code = resp_start
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let no_body =
                is_head || (100..200).contains(&status_code) || status_code == 204 || status_code == 304;
            let body = if no_body {
                Vec::new()
            } else {
                read_body_for_headers(&mut upstream_reader, &resp_headers, true)?
            };
            let mut resp = HttpMessage {
                start_line: resp_start,
                headers: resp_headers,
                body,
            };
            resp.remove_header("alt-svc");
            resp.remove_header("alt-used");
            resp.set_header("Connection", "close");

            let was_gzip = resp
                .header("content-encoding")
                .map_or(false, |ce| ce.to_ascii_lowercase().contains("gzip"));

            if !resp.body.is_empty() && (!was_gzip || resp.header("content-encoding").map_or(true, |ce| ce.eq_ignore_ascii_case("gzip") || ce.eq_ignore_ascii_case("identity"))) {
                let plain = if was_gzip {
                    gunzip(&resp.body).unwrap_or_else(|_| resp.body.clone())
                } else {
                    resp.body.clone()
                };

                if is_json_candidate {
                    if let Some((cleaned, count)) = sanitize_json_bytes(&plain, &cfg) {
                        state.stats.json_rewritten.fetch_add(1, Ordering::Relaxed);
                        state.stats.ads_stripped.fetch_add(count, Ordering::Relaxed);
                        if count > 0 {
                            log_mitm_event(
                                &state,
                                "INFO",
                                "JSON_STRIP",
                                &format!("Stripped {} ad fields on {}", count, host),
                                &history::sanitize_url_path(&path_owned),
                            );
                        }
                        finalize_rewritten_response(&mut resp, cleaned, was_gzip);
                    }
                } else if is_html_candidate {
                    let csp = resp.header("content-security-policy").map(|s| s.to_string());
                    let (rewritten, count) = sanitize_and_inject_html(&plain, csp.as_deref(), &cfg);
                    state.stats.html_injected.fetch_add(1, Ordering::Relaxed);
                    if count > 0 {
                        state.stats.ads_stripped.fetch_add(count, Ordering::Relaxed);
                    }
                    log_mitm_event(
                        &state,
                        "INFO",
                        "HTML_INJECT",
                        &format!("Injected stealth engine on {} (stripped={})", host, count),
                        &history::sanitize_url_path(&path_owned),
                    );
                    finalize_rewritten_response(&mut resp, rewritten, was_gzip);
                }
            }

            write_all_flush(client_reader.get_mut(), &resp.to_wire_bytes())?;
            break;
        }

        // passthrough streaming mode for large assets and media with alt svc stripped
        let mut passthrough_headers = resp_headers;
        passthrough_headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("alt-svc")
                && !k.eq_ignore_ascii_case("alt-used")
                && !k.eq_ignore_ascii_case("connection")
                && !k.eq_ignore_ascii_case("keep-alive")
        });
        passthrough_headers.push(("Connection".to_string(), "close".to_string()));
        let mut header_bytes = Vec::new();
        header_bytes.extend_from_slice(resp_start.as_bytes());
        header_bytes.extend_from_slice(b"\r\n");
        for (k, v) in &passthrough_headers {
            header_bytes.extend_from_slice(k.as_bytes());
            header_bytes.extend_from_slice(b": ");
            header_bytes.extend_from_slice(v.as_bytes());
            header_bytes.extend_from_slice(b"\r\n");
        }
        header_bytes.extend_from_slice(b"\r\n");

        let client_writer = client_reader.get_mut();
        client_writer
            .write_all(&header_bytes)
            .map_err(|e| format!("write passthrough header failed: {}", e))?;
        let _ = io::copy(&mut upstream_reader, client_writer);
        let _ = client_writer.flush();
        break;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pac_and_scope_rules() {
        let pac = build_pac_script(8787);
        assert!(pac.contains("PROXY 127.0.0.1:8787; DIRECT"));
        assert!(pac.contains("youtubei.googleapis.com"));
        assert!(!pac.contains("googlevideo.com"));

        assert!(is_mitm_scope_host("www.youtube.com"));
        assert!(is_mitm_scope_host("youtubei.googleapis.com"));
        assert!(!is_mitm_scope_host("example.com"));
    }

    #[test]
    fn test_ssrf_connect_target_guard() {
        assert!(resolve_public_target("127.0.0.1", 8080).is_err());
        assert!(resolve_public_target("localhost", 80).is_err());
        assert!(resolve_public_target("192.168.1.1", 443).is_err());
        assert!(resolve_public_target("169.254.169.254", 80).is_err());
    }
}
