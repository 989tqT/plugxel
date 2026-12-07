// wire level youtube json sanitizer html injector and decoy probe responder

use crate::assets::{PytbConfig, PYTB_CORE_JS};
use crate::http::HttpMessage;
use serde_json::Value;

const MAX_JSON_DEPTH: usize = 32;

const AD_ARRAY_KEYS: &[&str] = &["adPlacements", "playerAds", "adSlots"];

const AD_RENDERER_KEYS: &[&str] = &[
    "adSlotRenderer",
    "inFeedAdLayoutRenderer",
    "promotedSparklesWebRenderer",
    "promotedSparklesTextSearchRenderer",
    "promotedVideoRenderer",
    "compactPromotedVideoRenderer",
    "compactPromotedItemRenderer",
    "bannerPromoRenderer",
    "statementBannerRenderer",
    "brandVideoSingletonRenderer",
    "brandVideoShelfRenderer",
    "displayAdRenderer",
    "searchPyvRenderer",
    "videoMastheadAdRenderer",
    "primetimePromoRenderer",
    "mealbarPromoRenderer",
    "enforcementMessageViewModel",
    "bkaEnforcementMessageViewModel",
];

pub fn is_ad_telemetry_endpoint(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h.ends_with("doubleclick.net")
        || h.ends_with("googlesyndication.com")
        || h.ends_with("adservice.google.com")
        || h.ends_with("googleadservices.com")
    {
        return true;
    }
    if h.contains("youtube.com") || h.contains("youtube-nocookie.com") {
        return p.starts_with("/pagead/")
            || p.starts_with("/api/stats/ads")
            || (p.starts_with("/ptracking") && p.contains("ad_type="));
    }
    false
}

pub fn synthetic_ad_probe_response(path: &str) -> HttpMessage {
    let p = path.to_ascii_lowercase();
    let clean_path = p.split('?').next().unwrap_or(&p);
    if clean_path.ends_with(".js") {
        let body = b"window.canRunAds=true;window.isAdBlockActive=false;".to_vec();
        return HttpMessage {
            start_line: "HTTP/1.1 200 OK".to_string(),
            headers: vec![
                ("Content-Type".to_string(), "application/javascript; charset=utf-8".to_string()),
                ("Content-Length".to_string(), body.len().to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
                ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
            ],
            body,
        };
    }
    HttpMessage {
        start_line: "HTTP/1.1 204 No Content".to_string(),
        headers: vec![
            ("Content-Length".to_string(), "0".to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
        ],
        body: Vec::new(),
    }
}

pub fn should_sanitize_json_path(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if !(h.contains("youtube.com") || h.contains("youtubei.googleapis.com")) {
        return false;
    }
    path.starts_with("/youtubei/v1/player")
        || path.starts_with("/youtubei/v1/next")
        || path.starts_with("/youtubei/v1/browse")
        || path.starts_with("/youtubei/v1/search")
        || path.starts_with("/youtubei/v1/reel/")
}

pub fn should_rewrite_html(host: &str, path: &str, content_type: Option<&str>) -> bool {
    let h = host.to_ascii_lowercase();
    if !(h == "www.youtube.com"
        || h == "m.youtube.com"
        || h == "music.youtube.com"
        || h == "www.youtube-nocookie.com")
    {
        return false;
    }
    if path.starts_with("/s/") || path.starts_with("/yts/") || path.starts_with("/img/") {
        return false;
    }
    content_type.map_or(false, |ct| ct.to_ascii_lowercase().contains("text/html"))
}

fn is_whitelisted_json(val: &Value, cfg: &PytbConfig) -> bool {
    if cfg.whitelist_channels.is_empty() {
        return false;
    }
    let author = val
        .pointer("/videoDetails/author")
        .and_then(|v| v.as_str())
        .or_else(|| val.pointer("/videoDetails/channelId").and_then(|v| v.as_str()))
        .or_else(|| {
            val.pointer("/microformat/playerMicroformatRenderer/ownerChannelName")
                .and_then(|v| v.as_str())
        });
    let Some(name) = author else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    cfg.whitelist_channels
        .iter()
        .any(|w| !w.trim().is_empty() && lower.contains(&w.trim().to_ascii_lowercase()))
}

fn has_ad_renderer_key(map: &serde_json::Map<String, Value>) -> bool {
    AD_RENDERER_KEYS.iter().any(|k| map.contains_key(*k))
}

fn is_ad_entry(item: &Value) -> bool {
    let Some(map) = item.as_object() else {
        return false;
    };
    if has_ad_renderer_key(map) {
        return true;
    }
    for wrapper in ["richItemRenderer", "richSectionRenderer"] {
        if let Some(content) = map.get(wrapper).and_then(|w| w.get("content")).and_then(|c| c.as_object()) {
            if has_ad_renderer_key(content) {
                return true;
            }
        }
    }
    if let Some(first) = map
        .get("itemSectionRenderer")
        .and_then(|s| s.get("contents"))
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_object())
    {
        if has_ad_renderer_key(first) {
            return true;
        }
    }
    false
}

// prune ad placement array enforcement dialog and feed wrapper recursively
pub fn sanitize_json_value(val: &mut Value, depth: usize, stripped: &mut u64) {
    if depth > MAX_JSON_DEPTH {
        return;
    }
    match val {
        Value::Array(arr) => {
            let mut i = arr.len();
            while i > 0 {
                i -= 1;
                if is_ad_entry(&arr[i]) {
                    arr.remove(i);
                    *stripped += 1;
                } else {
                    sanitize_json_value(&mut arr[i], depth + 1, stripped);
                }
            }
        }
        Value::Object(map) => {
            for key in AD_ARRAY_KEYS {
                if let Some(Value::Array(arr)) = map.get_mut(*key) {
                    if !arr.is_empty() {
                        *stripped += arr.len() as u64;
                        arr.clear();
                    }
                }
            }
            if map.remove("adBreakHeartbeatParams").is_some() {
                *stripped += 1;
            }
            for rk in AD_RENDERER_KEYS {
                if map.remove(*rk).is_some() {
                    *stripped += 1;
                }
            }
            for v in map.values_mut() {
                sanitize_json_value(v, depth + 1, stripped);
            }
        }
        _ => {}
    }
}

pub fn sanitize_json_bytes(raw: &[u8], cfg: &PytbConfig) -> Option<(Vec<u8>, u64)> {
    if !cfg.enabled {
        return None;
    }
    let Ok(mut val) = serde_json::from_slice::<Value>(raw) else {
        return None;
    };
    if is_whitelisted_json(&val, cfg) {
        return None;
    }
    let mut stripped = 0u64;
    sanitize_json_value(&mut val, 0, &mut stripped);
    if stripped == 0 {
        return None;
    }
    serde_json::to_vec(&val).ok().map(|b| (b, stripped))
}

// find brace balanced json literal span right after prefix pattern
fn find_balanced_json_span(src: &str, start_brace: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    if bytes.get(start_brace).copied() != Some(b'{') {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    for (offset, &b) in bytes[start_brace..].iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(start_brace + offset + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn rewrite_initial_global_json(html: &mut String, marker: &str, cfg: &PytbConfig) -> u64 {
    let mut total_stripped = 0u64;
    let mut search_from = 0usize;
    for _ in 0..8 {
        let Some(rel_idx) = html[search_from..].find(marker) else {
            break;
        };
        let marker_end = search_from + rel_idx + marker.len();
        let rest = &html[marker_end..];
        let ws = rest.len() - rest.trim_start().len();
        let json_start = marker_end + ws;
        let Some(json_end) = find_balanced_json_span(html, json_start) else {
            search_from = marker_end;
            continue;
        };
        if let Some((cleaned, stripped)) = sanitize_json_bytes(html[json_start..json_end].as_bytes(), cfg) {
            if let Ok(cleaned_str) = std::str::from_utf8(&cleaned) {
                let escaped_script_close = cleaned_str.replace("</script", "<\\/script");
                html.replace_range(json_start..json_end, &escaped_script_close);
                total_stripped += stripped;
                search_from = json_start + escaped_script_close.len();
                continue;
            }
        }
        search_from = json_end;
    }
    total_stripped
}

fn extract_csp_nonce(csp_header: Option<&str>, html: &str) -> Option<String> {
    if let Some(csp) = csp_header {
        if let Some(pos) = csp.find("'nonce-") {
            let tail = &csp[pos + 7..];
            if let Some(end) = tail.find('\'') {
                let n = &tail[..end];
                if !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' || b == b'-' || b == b'_') {
                    return Some(n.to_string());
                }
            }
        }
    }
    if let Some(pos) = html.find("nonce=\"") {
        let tail = &html[pos + 7..];
        if let Some(end) = tail.find('"') {
            let n = &tail[..end];
            if !n.is_empty() && n.len() <= 128 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' || b == b'-' || b == b'_') {
                return Some(n.to_string());
            }
        }
    }
    None
}

pub fn sanitize_and_inject_html(
    raw_html: &[u8],
    csp_header: Option<&str>,
    cfg: &PytbConfig,
) -> (Vec<u8>, u64) {
    let mut html = String::from_utf8_lossy(raw_html).into_owned();
    let mut stripped = 0u64;
    if cfg.enabled {
        stripped += rewrite_initial_global_json(&mut html, "var ytInitialPlayerResponse =", cfg);
        stripped += rewrite_initial_global_json(&mut html, "var ytInitialData =", cfg);
    }

    if cfg.enabled && cfg.mode == "wire+js" {
        let cfg_json = serde_json::to_string(cfg)
            .unwrap_or_else(|_| "{}".to_string())
            .replace("</script", "<\\/script");
        let safe_core = PYTB_CORE_JS.replace("</script", "<\\/script");
        let nonce_attr = extract_csp_nonce(csp_header, &html)
            .map(|n| format!(" nonce=\"{}\"", n))
            .unwrap_or_default();
        let script_tag = format!(
            "<script{}>window.__pYTB_CONFIG__={};{}</script>",
            nonce_attr, cfg_json, safe_core
        );

        let lower = html.to_ascii_lowercase();
        if let Some(head_pos) = lower.find("<head") {
            if let Some(gt_rel) = lower[head_pos..].find('>') {
                let insert_at = head_pos + gt_rel + 1;
                html.insert_str(insert_at, &script_tag);
            }
        } else {
            html.insert_str(0, &script_tag);
        }
    }

    (html.into_bytes(), stripped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_sanitizer_strips_ads_and_respects_whitelist() {
        let mut cfg = PytbConfig::default();
        let sample = br#"{
            "videoDetails": {"author": "TestCreator", "videoId": "abc12345678"},
            "adPlacements": [{"adPlacementRenderer": {"foo": 1}}],
            "playerAds": [{"playerLegacyDesktopWatchAdsRenderer": {}}],
            "adSlots": [{"adSlotRenderer": {}}],
            "adBreakHeartbeatParams": "secret",
            "contents": [
                {"richItemRenderer": {"content": {"adSlotRenderer": {"x": 1}}}},
                {"richItemRenderer": {"content": {"videoRenderer": {"id": "ok"}}}}
            ]
        }"#;
        let (out, count) = sanitize_json_bytes(sample, &cfg).unwrap();
        assert!(count >= 5);
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["adPlacements"].as_array().unwrap().len(), 0);
        assert_eq!(parsed["playerAds"].as_array().unwrap().len(), 0);
        assert_eq!(parsed["adSlots"].as_array().unwrap().len(), 0);
        assert!(parsed.get("adBreakHeartbeatParams").is_none());
        assert_eq!(parsed["contents"].as_array().unwrap().len(), 1);

        cfg.whitelist_channels = vec!["TestCreator".to_string()];
        assert!(sanitize_json_bytes(sample, &cfg).is_none());
    }

    #[test]
    fn test_html_sanitizer_and_csp_nonce_injection() {
        let cfg = PytbConfig::default();
        let html = br#"<!doctype html><html><head><script nonce="AbCdEf123==">var ytInitialPlayerResponse = {"adPlacements":[{"a":1}],"ok":true};</script></head><body></body></html>"#;
        let (out_bytes, count) = sanitize_and_inject_html(html, None, &cfg);
        let out = String::from_utf8(out_bytes).unwrap();
        assert_eq!(count, 1);
        assert!(out.contains("<head><script nonce=\"AbCdEf123==\">window.__pYTB_CONFIG__="));
        assert!(out.contains("{\"adPlacements\":[],\"ok\":true}"));
    }

    #[test]
    fn test_decoy_ad_probe_detection() {
        assert!(is_ad_telemetry_endpoint("googleads.g.doubleclick.net", "/pagead/id"));
        assert!(is_ad_telemetry_endpoint("www.youtube.com", "/api/stats/ads?v=1"));
        assert!(!is_ad_telemetry_endpoint("www.youtube.com", "/watch?v=dQw4w9WgXcQ"));

        let js_resp = synthetic_ad_probe_response("/pagead/ad_status.js?x=1");
        assert_eq!(js_resp.status_code(), 200);
        assert!(String::from_utf8_lossy(&js_resp.body).contains("canRunAds=true"));

        let ping_resp = synthetic_ad_probe_response("/api/stats/ads");
        assert_eq!(ping_resp.status_code(), 204);
    }
}
