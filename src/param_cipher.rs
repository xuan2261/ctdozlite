//! ParamCipher v2 — per-request parameter encryption.
//!
//! Ported from `compact-app-pc-*.js` class `C`. Evidence: `re-notes/01_login.md` §2.1.
//!
//! The server rejects plain `params=` with `18060 Invalid encryption protocol`,
//! so every authenticated and login call must use this path.

use anyhow::Result;
use serde_json::{json, Map, Value};

use crate::crypto;

/// `zsecureSecrets().getParamCipherKey()` — 32 ASCII chars, used directly as the
/// AES-256 key (`{key:"utf-8"}`).
pub const PARAM_CIPHER_KEY: &[u8] = b"3FC4F0D2AB50057BCE0D90D9187A22B1";

/// Split a string into chars at even and odd indices. `processStr`.
fn split_even_odd(s: &str) -> (Vec<char>, Vec<char>) {
    let chars: Vec<char> = s.chars().collect();
    let even = chars.iter().step_by(2).copied().collect();
    let odd = chars.iter().skip(1).step_by(2).copied().collect();
    (even, odd)
}

/// `Math.random().toString(16).substr(2, n)` — 8 random hex chars would be 4 bytes;
/// the bundle produces 6..12 hex chars.
/// Generate `len` CSPRNG base62 characters (`A-Za-z0-9`) using `getrandom`.
pub fn random_base62(len: usize) -> String {
    const B62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 32];
    while out.len() < len {
        if getrandom::fill(&mut buf).is_err() {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1);
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = ((ns >> ((i % 16) * 8)) ^ (i as u128 * 73)) as u8;
            }
        }
        for &b in &buf {
            if b < 248 {
                out.push(B62[(b as usize) % 62] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    out
}

/// Generate `len` lowercase hex characters backed by `getrandom`.
pub fn random_hex(len: usize) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let byte_len = len.div_ceil(2);
    let mut buf = vec![0u8; byte_len];
    if getrandom::fill(&mut buf).is_err() {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = ((ns >> ((i % 16) * 8)) ^ (i as u128 * 97)) as u8;
        }
    }
    let mut out = String::with_capacity(len);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        if out.len() == len {
            break;
        }
        out.push(HEX[(b & 0x0f) as usize] as char);
        if out.len() == len {
            break;
        }
    }
    out
}

/// `C.encodeAES(key, text, "hex", true)` — AES-256-CBC, zero IV, PKCS7, hex, uppercased.
fn encode_hex_upper(key: &[u8], text: &str) -> Result<String> {
    let b64 = crypto::encode_aes(key, text)?;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let raw = B64.decode(b64)?;
    Ok(raw.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write;
        let _ = write!(acc, "{b:02X}");
        acc
    }))
}

/// One ParamCipher instance = one request's worth of encryption material.
pub struct ParamCipher {
    /// `zcid` — AES(key, "{type},{imei},{firstLaunchTime}") hex uppercase.
    pub zcid: String,
    /// `zcid_ext` — 6..12 random hex chars.
    pub zcid_ext: String,
    /// Derived AES key for the payload.
    pub encrypt_key: String,
    pub enc_ver: &'static str,
}

impl ParamCipher {
    /// `new C({type, imei, firstLaunchTime})`.
    pub fn new(api_type: &str, imei: &str, first_launch_time: i64) -> Result<Self> {
        let plain = format!("{api_type},{imei},{first_launch_time}");
        let zcid = encode_hex_upper(PARAM_CIPHER_KEY, &plain)?;
        let zcid_ext = random_hex(10);
        // createEncryptKey(): md5(zcid_ext) hex UPPER, then processStr.
        let md5_upper = crypto::md5_hex(&zcid_ext).to_uppercase();
        let (n_even, _) = split_even_odd(&md5_upper);
        let (a_even, mut a_odd) = split_even_odd(&zcid);
        a_odd.reverse();

        let key: String = format!(
            "{}{}{}",
            n_even.iter().take(8).collect::<String>(),
            a_even.iter().take(12).collect::<String>(),
            a_odd.iter().take(12).collect::<String>()
        );

        Ok(Self {
            zcid,
            zcid_ext,
            encrypt_key: key,
            enc_ver: "v2",
        })
    }

    /// `getParams()` → `{zcid, zcid_ext, enc_ver}`.
    pub fn params(&self) -> Value {
        json!({
            "zcid": self.zcid,
            "zcid_ext": self.zcid_ext,
            "enc_ver": self.enc_ver,
        })
    }

    /// Encrypt a payload object → base64(AES(encrypt_key, JSON)).
    pub fn encrypt_payload(&self, payload: &Value) -> Result<String> {
        crypto::encode_aes(self.encrypt_key.as_bytes(), &payload.to_string())
    }

    /// The full request body, per `encryptParam(tag)`.
    ///
    /// [O] Signed field set, confirmed byte-exact against a working live request:
    /// `{client_version, enc_ver, params, type, zcid, zcid_ext}` — sorted by key name.
    /// Anything added afterwards (`ref`, `nretry`) must stay out of the hash.
    ///
    /// The `tag` is the endpoint name lowercased with dashes removed:
    /// `/api/login/getLoginInfo` → `getlogininfo`.
    pub fn build_body(
        &self,
        api_type: &str,
        api_version: &str,
        payload: &Value,
        tag: &str,
    ) -> Result<Value> {
        let encrypted = self.encrypt_payload(payload)?;

        let mut m = Map::new();
        for (k, v) in self.params().as_object().cloned().unwrap_or_default() {
            m.insert(k, v);
        }
        m.insert("params".into(), json!(encrypted));
        m.insert("type".into(), json!(api_type));
        m.insert("client_version".into(), json!(api_version));

        let sig = crypto::sign_key(tag, &m);
        m.insert("signkey".into(), json!(sig));
        Ok(Value::Object(m))
    }

    /// The AES key for this request. **This is the only key**: it decrypts the response
    /// too. There is no separate `enk` query parameter in the real protocol.
    ///
    /// [O] Verified against a live Zalo Web session: `params` and the response `data`
    /// both decrypt with this value and zero IV.
    pub fn key(&self) -> &str {
        &self.encrypt_key
    }
}
