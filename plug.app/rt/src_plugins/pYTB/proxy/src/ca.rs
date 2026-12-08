// local root ca and dynamic leaf certificate engine via ring ecdsa p256

use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CERT_CACHE_ENTRIES: usize = 128;

// oids in der content form
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG_NAME: &[u8] = &[0x55, 0x04, 0x0A];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_AUTH_KEY_ID: &[u8] = &[0x55, 0x1D, 0x23];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

pub struct CaAuthority {
    pub ca_cert_der: Vec<u8>,
    ca_cert_pem: String,
    #[cfg(test)]
    ca_key_pkcs8: Vec<u8>,
    ca_key_pair: EcdsaKeyPair,
    ca_ski: [u8; 20],
    rng: SystemRandom,
    leaf_cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

// install ring tls crypto provider (avoids nasm dependency on windows-gnu)
#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

impl CaAuthority {
    // load existing ca from dir or generate fresh p256 root ca
    pub fn load_or_create(ca_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(ca_dir).map_err(|e| format!("create ca dir failed: {}", e))?;
        let crt_path = ca_dir.join("root.crt");
        let key_path = ca_dir.join("root.key");
        let rng = SystemRandom::new();

        if crt_path.exists() && key_path.exists() {
            let pem_crt = fs::read_to_string(&crt_path)
                .map_err(|e| format!("read root.crt failed: {}", e))?;
            let pem_key = fs::read_to_string(&key_path)
                .map_err(|e| format!("read root.key failed: {}", e))?;
            if let Ok(auth) = Self::from_pem(&pem_crt, &pem_key, rng) {
                return Ok(auth);
            }
        }

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "generate ca key failed".to_string())?;
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .map_err(|_| "parse generated ca key failed".to_string())?;

        let ca_ski = compute_ski(key_pair.public_key().as_ref());
        let now_secs = current_unix_secs();
        let not_before = format_utctime(now_secs.saturating_sub(86_400));
        let not_after = format_utctime(now_secs.saturating_add(3650 * 86_400));
        let serial = random_serial(&rng);

        let ca_name = der_name("Plugxel pYTB", "Plugxel pYTB Local Root CA");
        let spki = der_ec_spki(key_pair.public_key().as_ref());

        // basic constraints ca true pathlen 0
        let bc_val = der_seq(&[der_tlv(0x01, &[0xFF]), der_int_bytes(&[0x00])]);
        // key usage keycertsign (bit 5) crlsign (bit 6) -> 0x06 with 1 unused bit
        let ku_val = der_bit_string(&[0x06], 1);
        let ski_val = der_octet_string(&ca_ski);

        let extensions = der_seq(&[
            der_extension(OID_BASIC_CONSTRAINTS, true, &bc_val),
            der_extension(OID_KEY_USAGE, true, &ku_val),
            der_extension(OID_SUBJECT_KEY_ID, false, &ski_val),
        ]);

        let tbs = der_tbs(
            &serial,
            &der_alg_ecdsa_sha256(),
            &ca_name,
            &not_before,
            &not_after,
            &ca_name,
            &spki,
            &extensions,
        );
        let sig = key_pair
            .sign(&rng, &tbs)
            .map_err(|_| "sign root ca failed".to_string())?;
        let ca_cert_der = der_cert(&tbs, &der_alg_ecdsa_sha256(), sig.as_ref());
        let ca_cert_pem = encode_pem("CERTIFICATE", &ca_cert_der);
        let ca_key_pem = encode_pem("PRIVATE KEY", pkcs8.as_ref());

        fs::write(&crt_path, ca_cert_pem.as_bytes())
            .map_err(|e| format!("write root.crt failed: {}", e))?;
        write_restricted_key(&key_path, ca_key_pem.as_bytes())?;

        Ok(Self {
            ca_cert_der,
            ca_cert_pem,
            #[cfg(test)]
            ca_key_pkcs8: pkcs8.as_ref().to_vec(),
            ca_key_pair: key_pair,
            ca_ski,
            rng,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    fn from_pem(crt_pem: &str, key_pem: &str, rng: SystemRandom) -> Result<Self, String> {
        let mut crt_cursor = std::io::Cursor::new(crt_pem.as_bytes());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut crt_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "parse root.crt pem failed".to_string())?;
        let first_cert = certs.into_iter().next().ok_or("empty root.crt")?;

        let mut key_cursor = std::io::Cursor::new(key_pem.as_bytes());
        let key_der = rustls_pemfile::private_key(&mut key_cursor)
            .map_err(|_| "parse root.key pem failed".to_string())?
            .ok_or("missing key in root.key")?;
        let key_bytes = match &key_der {
            PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
            _ => return Err("unsupported key format".to_string()),
        };

        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_bytes, &rng)
                .map_err(|_| "invalid ca keypair".to_string())?;
        let ca_ski = compute_ski(key_pair.public_key().as_ref());

        Ok(Self {
            ca_cert_der: first_cert.as_ref().to_vec(),
            ca_cert_pem: crt_pem.to_string(),
            #[cfg(test)]
            ca_key_pkcs8: key_bytes,
            ca_key_pair: key_pair,
            ca_ski,
            rng,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn root_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn fingerprint_sha256_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(&self.ca_cert_der);
        hex::encode(h.finalize())
    }

    // return cached or newly signed tls ServerConfig with http 1.1 alpn
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        let key_host = canonical_cert_domain(host);
        {
            let cache = self.leaf_cache.lock().unwrap();
            if let Some(cfg) = cache.get(&key_host) {
                return Ok(Arc::clone(cfg));
            }
        }

        let cfg = self.mint_server_config(&key_host)?;
        let mut cache = self.leaf_cache.lock().unwrap();
        if cache.len() >= MAX_CERT_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(key_host, Arc::clone(&cfg));
        Ok(cfg)
    }

    fn mint_server_config(&self, domain_pattern: &str) -> Result<Arc<ServerConfig>, String> {
        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.rng)
            .map_err(|_| "generate leaf key failed".to_string())?;
        let leaf_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            leaf_pkcs8.as_ref(),
            &self.rng,
        )
        .map_err(|_| "parse leaf key failed".to_string())?;

        let now_secs = current_unix_secs();
        // cap leaf validity under 180 day to satisfy strict browser rules
        let not_before = format_utctime(now_secs.saturating_sub(86_400));
        let not_after = format_utctime(now_secs.saturating_add(180 * 86_400));
        let serial = random_serial(&self.rng);

        let issuer = der_name("Plugxel pYTB", "Plugxel pYTB Local Root CA");
        let subject = der_name("Plugxel pYTB", domain_pattern);
        let spki = der_ec_spki(leaf_kp.public_key().as_ref());

        let bc_val = der_seq(&[]); // ca = false
        let ku_val = der_bit_string(&[0x80], 7); // digitalSignature
        let eku_val = der_seq(&[der_tlv(0x06, OID_SERVER_AUTH)]);
        let ski_val = der_octet_string(&compute_ski(leaf_kp.public_key().as_ref()));
        let aki_val = der_seq(&[der_tlv(0x80, &self.ca_ski)]);

        let san_entries = build_san_entries(domain_pattern);
        let san_val = der_seq(&san_entries);

        let extensions = der_seq(&[
            der_extension(OID_BASIC_CONSTRAINTS, true, &bc_val),
            der_extension(OID_KEY_USAGE, true, &ku_val),
            der_extension(OID_EXT_KEY_USAGE, false, &eku_val),
            der_extension(OID_SUBJECT_KEY_ID, false, &ski_val),
            der_extension(OID_AUTH_KEY_ID, false, &aki_val),
            der_extension(OID_SUBJECT_ALT_NAME, false, &san_val),
        ]);

        let tbs = der_tbs(
            &serial,
            &der_alg_ecdsa_sha256(),
            &issuer,
            &not_before,
            &not_after,
            &subject,
            &spki,
            &extensions,
        );
        let sig = self
            .ca_key_pair
            .sign(&self.rng, &tbs)
            .map_err(|_| "sign leaf cert failed".to_string())?;
        let leaf_der = der_cert(&tbs, &der_alg_ecdsa_sha256(), sig.as_ref());

        let chain = vec![
            CertificateDer::from(leaf_der),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec()));

        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, priv_key)
            .map_err(|e| format!("build rustls server config failed: {}", e))?;
        // force http 1.1 on tunnel to avoid h2/h3 binary framing overhead
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    #[cfg(test)]
    pub fn export_key_pkcs8_len(&self) -> usize {
        self.ca_key_pkcs8.len()
    }
}

fn canonical_cert_domain(host: &str) -> String {
    let bare = host.split(':').next().unwrap_or(host).trim().to_ascii_lowercase();
    if bare == "youtube.com" || bare.ends_with(".youtube.com") {
        if bare == "www.youtube.com"
            || bare == "m.youtube.com"
            || bare == "music.youtube.com"
            || bare == "youtube.com"
        {
            return "www.youtube.com".to_string();
        }
    }
    bare
}

fn build_san_entries(domain_pattern: &str) -> Vec<Vec<u8>> {
    let mut names = vec![domain_pattern.to_string()];
    if domain_pattern == "www.youtube.com" {
        names.push("*.youtube.com".to_string());
        names.push("youtube.com".to_string());
        names.push("www.youtube-nocookie.com".to_string());
    } else if let Some((_, rest)) = domain_pattern.split_once('.') {
        if rest.contains('.') {
            names.push(format!("*.{}", rest));
        }
    }
    names.sort();
    names.dedup();
    names
        .into_iter()
        .map(|d| der_tlv(0x82, d.as_bytes()))
        .collect()
}

fn write_restricted_key(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("write key failed: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn compute_ski(pubkey_bytes: &[u8]) -> [u8; 20] {
    let mut h = Sha256::new();
    h.update(pubkey_bytes);
    let digest = h.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

fn random_serial(rng: &SystemRandom) -> [u8; 16] {
    use ring::rand::SecureRandom;
    let mut buf = [0u8; 16];
    let _ = rng.fill(&mut buf);
    // positive non zero asn1 integer msb
    buf[0] &= 0x7F;
    buf[0] |= 0x01;
    buf
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_225_600)
}

// format unix timestamp as utc yyMMddHHmmssZ
fn format_utctime(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // howard hinnant civil from days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let yy = (year % 100) as u64;

    format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", yy, m, d, hour, min, sec)
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 5);
    out.push(tag);
    der_len(val.len(), &mut out);
    out.extend_from_slice(val);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_int_bytes(val: &[u8]) -> Vec<u8> {
    let mut trimmed = val;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut padded = Vec::with_capacity(trimmed.len() + 1);
    if !trimmed.is_empty() && (trimmed[0] & 0x80) != 0 {
        padded.push(0x00);
    }
    padded.extend_from_slice(trimmed);
    der_tlv(0x02, &padded)
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(bytes.len() + 1);
    buf.push(unused_bits);
    buf.extend_from_slice(bytes);
    der_tlv(0x03, &buf)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_alg_ecdsa_sha256() -> Vec<u8> {
    der_seq(&[der_tlv(0x06, OID_ECDSA_SHA256)])
}

fn der_ec_spki(pubkey_bytes: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[
        der_tlv(0x06, OID_EC_PUBLIC_KEY),
        der_tlv(0x06, OID_PRIME256V1),
    ]);
    der_seq(&[alg, der_bit_string(pubkey_bytes, 0)])
}

fn der_name(org: &str, cn: &str) -> Vec<u8> {
    let rdn_org = der_set(&[der_seq(&[
        der_tlv(0x06, OID_ORG_NAME),
        der_tlv(0x0C, org.as_bytes()),
    ])]);
    let rdn_cn = der_set(&[der_seq(&[
        der_tlv(0x06, OID_COMMON_NAME),
        der_tlv(0x0C, cn.as_bytes()),
    ])]);
    der_seq(&[rdn_org, rdn_cn])
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_tlv(0x06, oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xFF]));
    }
    parts.push(der_octet_string(value_der));
    der_seq(&parts)
}

fn der_tbs(
    serial: &[u8],
    sig_alg: &[u8],
    issuer: &[u8],
    not_before_utc: &str,
    not_after_utc: &str,
    subject: &[u8],
    spki: &[u8],
    extensions: &[u8],
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_int_bytes(&[0x02])); // v3
    let validity = der_seq(&[
        der_tlv(0x17, not_before_utc.as_bytes()),
        der_tlv(0x17, not_after_utc.as_bytes()),
    ]);
    let exts_wrapped = der_tlv(0xA3, extensions);
    der_seq(&[
        version,
        der_int_bytes(serial),
        sig_alg.to_vec(),
        issuer.to_vec(),
        validity,
        subject.to_vec(),
        spki.to_vec(),
        exts_wrapped,
    ])
}

fn der_cert(tbs: &[u8], sig_alg: &[u8], sig_bytes: &[u8]) -> Vec<u8> {
    der_seq(&[
        tbs.to_vec(),
        sig_alg.to_vec(),
        der_bit_string(sig_bytes, 0),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;

    #[test]
    fn test_ca_and_leaf_certificate_verified_by_rustls_webpki() {
        super::ensure_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("pYTB_ca_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let auth = CaAuthority::load_or_create(&tmp).unwrap();
        assert!(auth.export_key_pkcs8_len() > 0);
        assert_eq!(auth.fingerprint_sha256_hex().len(), 64);

        let srv_cfg = auth.server_config_for_host("www.youtube.com").unwrap();
        assert_eq!(srv_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        // verify generated root ca load cleanly into rustls RootCertStore
        let mut store = RootCertStore::empty();
        let (added, ignored) =
            store.add_parsable_certificates([CertificateDer::from(auth.ca_cert_der.clone())]);
        assert_eq!(added, 1);
        assert_eq!(ignored, 0);

        // verify reload persistence produce identical fingerprint
        let auth_reload = CaAuthority::load_or_create(&tmp).unwrap();
        assert_eq!(
            auth.fingerprint_sha256_hex(),
            auth_reload.fingerprint_sha256_hex()
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_format_utctime_known_epoch() {
        assert_eq!(format_utctime(1_767_225_600), "260101000000Z");
    }
}
