// bounded http 1.1 parser gzip codec and alt svc stripper

use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::decompress_to_vec_with_limit;
use std::io::{BufRead, BufReader, Read, Write};

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_REWRITE_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HttpMessage {
    pub start_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        for (k, v) in self.headers.iter_mut() {
            if k.eq_ignore_ascii_case(name) {
                *v = value.to_string();
                return;
            }
        }
        self.headers.push((name.to_string(), value.to_string()));
    }

    pub fn remove_header(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    pub fn request_method_and_target(&self) -> (&str, &str) {
        let mut parts = self.start_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        (method, target)
    }

    pub fn status_code(&self) -> u16 {
        self.start_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0)
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.start_line.len() + 256 + self.body.len());
        out.extend_from_slice(self.start_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        for (k, v) in &self.headers {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

pub fn read_headers_only<R: Read>(reader: &mut BufReader<R>) -> Result<Option<(String, Vec<(String, String)>)>, String> {
    let mut start_line = String::new();
    let n = read_line_crlf(reader, &mut start_line, MAX_HEADER_BYTES)?;
    if n == 0 {
        return Ok(None);
    }
    let start_trimmed = start_line.trim_end_matches(&['\r', '\n'][..]).to_string();
    if start_trimmed.is_empty() {
        return Ok(None);
    }

    let mut total = n;
    let mut headers = Vec::new();
    for _ in 0..256 {
        let mut line = String::new();
        let ln = read_line_crlf(reader, &mut line, MAX_HEADER_BYTES)?;
        if ln == 0 {
            break;
        }
        total += ln;
        if total > MAX_HEADER_BYTES {
            return Err("http header size exceeded".to_string());
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Ok(Some((start_trimmed, headers)));
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Err("malformed http header terminator".to_string())
}

pub fn read_request<R: Read>(reader: &mut BufReader<R>) -> Result<Option<HttpMessage>, String> {
    let Some((start_line, headers)) = read_headers_only(reader)? else {
        return Ok(None);
    };
    let body = read_body_for_headers(reader, &headers, false)?;
    Ok(Some(HttpMessage {
        start_line,
        headers,
        body,
    }))
}

pub fn read_response<R: Read>(reader: &mut BufReader<R>, is_head_req: bool) -> Result<Option<HttpMessage>, String> {
    let Some((start_line, headers)) = read_headers_only(reader)? else {
        return Ok(None);
    };
    let status = start_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let no_body = is_head_req || (100..200).contains(&status) || status == 204 || status == 304;
    let body = if no_body {
        Vec::new()
    } else {
        read_body_for_headers(reader, &headers, true)?
    };
    Ok(Some(HttpMessage {
        start_line,
        headers,
        body,
    }))
}

pub fn read_body_for_headers<R: Read>(
    reader: &mut BufReader<R>,
    headers: &[(String, String)],
    eof_delimited_allowed: bool,
) -> Result<Vec<u8>, String> {
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
    });
    if is_chunked {
        return read_chunked_body(reader);
    }

    if let Some((_, cl_val)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        let len: usize = cl_val
            .trim()
            .parse()
            .map_err(|_| "invalid content length".to_string())?;
        if len > MAX_REWRITE_BODY_BYTES {
            return Err("body exceed rewrite cap".to_string());
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read exact body failed: {}", e))?;
        return Ok(buf);
    }

    if eof_delimited_allowed {
        let mut out = Vec::new();
        let mut tmp = [0u8; 8192];
        loop {
            let n = reader
                .read(&mut tmp)
                .map_err(|e| format!("read eof body failed: {}", e))?;
            if n == 0 {
                break;
            }
            if out.len() + n > MAX_REWRITE_BODY_BYTES {
                return Err("eof body exceed rewrite cap".to_string());
            }
            out.extend_from_slice(&tmp[..n]);
        }
        return Ok(out);
    }

    Ok(Vec::new())
}

fn read_chunked_body<R: Read>(reader: &mut BufReader<R>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for _ in 0..100_000 {
        let mut line = String::new();
        let n = read_line_crlf(reader, &mut line, 1024)?;
        if n == 0 {
            return Err("unexpected eof in chunked body".to_string());
        }
        let size_hex = line
            .trim_end_matches(&['\r', '\n'][..])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size: {}", size_hex))?;
        if chunk_len == 0 {
            // consume optional trailer line until blank line
            for _ in 0..128 {
                let mut tr = String::new();
                let tn = read_line_crlf(reader, &mut tr, 4096)?;
                if tn == 0 || tr.trim_end_matches(&['\r', '\n'][..]).is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > MAX_REWRITE_BODY_BYTES {
            return Err("chunked body exceed rewrite cap".to_string());
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| format!("read chunk data failed: {}", e))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("read chunk crlf failed: {}", e))?;
    }
    Err("too many http chunks".to_string())
}

fn read_line_crlf<R: Read>(
    reader: &mut BufReader<R>,
    buf: &mut String,
    cap: usize,
) -> Result<usize, String> {
    let mut raw = Vec::new();
    for _ in 0..cap {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("read header buffer failed: {}", e))?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            raw.extend_from_slice(&avail[..=pos]);
            reader.consume(pos + 1);
            *buf = String::from_utf8_lossy(&raw).into_owned();
            return Ok(raw.len());
        } else {
            let len = avail.len();
            if raw.len() + len > cap {
                return Err("http line cap exceeded".to_string());
            }
            raw.extend_from_slice(avail);
            reader.consume(len);
        }
    }
    if raw.is_empty() {
        Ok(0)
    } else {
        *buf = String::from_utf8_lossy(&raw).into_owned();
        Ok(raw.len())
    }
}

pub fn write_all_flush<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<(), String> {
    writer
        .write_all(bytes)
        .and_then(|_| writer.flush())
        .map_err(|e| format!("write failed: {}", e))
}

// decode rfc1952 gzip payload into utf8 byte using miniz_oxide
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 8 {
        return Err("invalid gzip header".to_string());
    }
    let flags = data[3];
    let mut idx = 10usize;
    if (flags & 0x04) != 0 {
        if idx + 2 > data.len() {
            return Err("truncated gzip fextra".to_string());
        }
        let xlen = u16::from_le_bytes([data[idx], data[idx + 1]]) as usize;
        idx += 2 + xlen;
    }
    if (flags & 0x08) != 0 {
        while idx < data.len() && data[idx] != 0 {
            idx += 1;
        }
        idx += 1;
    }
    if (flags & 0x10) != 0 {
        while idx < data.len() && data[idx] != 0 {
            idx += 1;
        }
        idx += 1;
    }
    if (flags & 0x02) != 0 {
        idx += 2;
    }
    if idx + 8 > data.len() {
        return Err("truncated gzip stream".to_string());
    }
    let deflate_slice = &data[idx..data.len() - 8];
    decompress_to_vec_with_limit(deflate_slice, MAX_REWRITE_BODY_BYTES)
        .map_err(|e| format!("gzip inflate failed: {:?}", e))
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let deflated = compress_to_vec(data, 4);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    out.extend_from_slice(&deflated);
    let crc = crc32_ieee(data);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// normalize rewritten response removing alt svc hop header and content encoding mismatch
pub fn finalize_rewritten_response(resp: &mut HttpMessage, plain_body: Vec<u8>, compress_gzip: bool) {
    resp.remove_header("alt-svc");
    resp.remove_header("alt-used");
    resp.remove_header("transfer-encoding");
    resp.remove_header("content-md5");
    if compress_gzip {
        let gz = gzip(&plain_body);
        resp.set_header("Content-Encoding", "gzip");
        resp.set_header("Content-Length", &gz.len().to_string());
        resp.body = gz;
    } else {
        resp.remove_header("content-encoding");
        resp.set_header("Content-Length", &plain_body.len().to_string());
        resp.body = plain_body;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gzip_roundtrip() {
        let src = b"hello youtube adblock wire sanitizer payload 1234567890";
        let gz = gzip(src);
        let dec = gunzip(&gz).unwrap();
        assert_eq!(dec.as_slice(), src);
    }

    #[test]
    fn test_chunked_request_parsing_and_alt_svc_strip() {
        let raw = b"POST /youtubei/v1/player HTTP/1.1\r\nHost: www.youtube.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n1\r\n!\r\n0\r\n\r\n";
        let mut reader = BufReader::new(&raw[..]);
        let req = read_request(&mut reader).unwrap().unwrap();
        assert_eq!(req.request_method_and_target(), ("POST", "/youtubei/v1/player"));
        assert_eq!(&req.body, b"hello!");

        let mut resp = HttpMessage {
            start_line: "HTTP/1.1 200 OK".to_string(),
            headers: vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Alt-Svc".to_string(), "h3=\":443\"; ma=2592000".to_string()),
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ],
            body: Vec::new(),
        };
        finalize_rewritten_response(&mut resp, b"{}".to_vec(), false);
        assert!(resp.header("alt-svc").is_none());
        assert!(resp.header("transfer-encoding").is_none());
        assert_eq!(resp.header("content-length"), Some("2"));
    }
}
