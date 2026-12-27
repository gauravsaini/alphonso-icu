//! Always-on privacy redaction and pure-Rust SHA-256 hashing.
//!
//! All redaction runs as a pure transformation BEFORE any sink (`journald`, `stderr`,
//! `jsonl`, flight ring, or crash bundle) sees a record.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::IcuResult;
use crate::identity::{encode_hex, random_bytes};

/// Typed structured field value processed by the redaction pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldValue {
    /// String field.
    Str(String),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    Uint(u64),
    /// Floating-point number.
    Float(f64),
    /// Boolean flag.
    Bool(bool),
}

/// Immutable redaction policy holding the per-install salt and optional `$HOME` prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactPolicy {
    /// 256-bit per-install random salt stored in `$XDG_STATE_HOME/alphonso/icu/salt`.
    pub salt: [u8; 32],
    /// Optional `$HOME` directory prefix replaced with `~/<redacted>`.
    pub home_dir: Option<String>,
}

impl Default for RedactPolicy {
    fn default() -> Self {
        Self {
            salt: [0xA5; 32],
            home_dir: None,
        }
    }
}

/// Loads an existing salt without mutating disk (used by read-only CLI commands).
#[must_use]
pub fn load_existing_salt(state_dir: &Path) -> [u8; 32] {
    if let Ok(bytes) = fs::read(state_dir.join("salt"))
        && bytes.len() == 32
    {
        let mut out = [0_u8; 32];
        out.copy_from_slice(&bytes);
        return out;
    }
    [0xA5; 32]
}

/// Atomically loads or creates the 32-byte per-install salt with `0600` mode (`O_CREAT|O_EXCL`).
///
/// Concurrent first-boot daemons cannot overwrite each other's salt: losers observe
/// `AlreadyExists` and re-read the winning salt.
///
/// # Errors
///
/// Returns [`crate::error::IcuError`] if creating the state directory or salt fails.
pub fn load_or_create_salt(state_dir: &Path) -> IcuResult<[u8; 32]> {
    let salt_path = state_dir.join("salt");
    if let Ok(bytes) = fs::read(&salt_path)
        && bytes.len() == 32
    {
        let mut out = [0_u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    fs::create_dir_all(state_dir)?;
    let salt = random_bytes::<32>();
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&salt_path)
    {
        Ok(mut f) => {
            f.write_all(&salt)?;
            let _ = f.sync_all();
            Ok(salt)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(load_existing_salt(state_dir))
        }
        Err(err) => Err(err.into()),
    }
}

/// Pure-Rust SHA-256 digest (FIPS 180-4) with zero external crate dependencies.
#[must_use]
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1,
        0x923f_82a4, 0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
        0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786,
        0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147,
        0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
        0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a,
        0x5b9c_ca4f, 0x682e_6ff3, 0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
        0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c,
        0x1f83_d9ab, 0x5be0_cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0_u32; 64];
        for (idx, chunk) in block.chunks_exact(4).enumerate() {
            w[idx] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0_u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn salted_hash(prefix: &str, bytes: &[u8], policy: &RedactPolicy) -> String {
    let mut data = Vec::with_capacity(32 + prefix.len() + 1 + bytes.len());
    data.extend_from_slice(&policy.salt);
    data.extend_from_slice(prefix.as_bytes());
    data.push(b':');
    data.extend_from_slice(bytes);
    let digest = sha256_bytes(&data);
    format!("{prefix}:{}", encode_hex(&digest[..8]))
}

/// Computes a salted pseudonymous hash for a username (`user:<16-hex>`).
#[must_use]
pub fn hash_username(username: &str, policy: &RedactPolicy) -> String {
    salted_hash("user", strip_debug_quotes(username).as_bytes(), policy)
}

/// Computes a salted pseudonymous hash for raw binary EDID bytes (`edid:<16-hex>`).
#[must_use]
pub fn hash_edid_bytes(edid: &[u8], policy: &RedactPolicy) -> String {
    salted_hash("edid", edid, policy)
}

fn strip_debug_quotes(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
}

/// Redacts any filesystem path residing under `$HOME` or `/home/<user>` while keeping only the extension.
#[must_use]
pub fn redact_path(raw: &str, home_dir: Option<&str>) -> String {
    let path = strip_debug_quotes(raw);
    let is_home_path = home_dir
        .filter(|h| !h.is_empty())
        .is_some_and(|home| path == home || path.starts_with(&format!("{home}/")))
        || path.starts_with("/home/")
        || path.starts_with("~/");

    if !is_home_path {
        let fallback_policy = RedactPolicy {
            salt: [0; 32],
            home_dir: home_dir.map(ToOwned::to_owned),
        };
        return redact_text(raw, &fallback_policy);
    }

    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric()));

    match ext {
        Some(ext) => format!("~/<redacted>.{ext}"),
        None => "~/<redacted>".to_owned(),
    }
}

/// Redacts embedded `$HOME` paths and `/home/<user>/...` tokens inside arbitrary strings.
#[must_use]
pub fn redact_text(text: &str, policy: &RedactPolicy) -> String {
    let mut out = text.to_owned();
    if let Some(ref home) = policy.home_dir
        && !home.is_empty()
        && out.contains(home.as_str())
    {
        out = replace_path_prefix(&out, home, policy.home_dir.as_deref());
    }
    if out.contains("/home/") {
        out = replace_path_prefix(&out, "/home/", policy.home_dir.as_deref());
    }
    out
}

fn replace_path_prefix(input: &str, prefix: &str, home_dir: Option<&str>) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        result.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
            .unwrap_or(after.len());
        let token = &after[..end];
        result.push_str(&redact_path(token, home_dir));
        rest = &after[end..];
    }
    result.push_str(rest);
    result
}

/// Applies mandatory privacy redaction to a single `(key, value)` pair.
#[must_use]
pub fn redact_field(key: &str, value: FieldValue, policy: &RedactPolicy) -> FieldValue {
    let lower = key.to_ascii_lowercase();

    // Secrets & PAM payloads are unconditionally stripped regardless of value type.
    if is_secret_key(&lower) {
        return FieldValue::Str("<redacted:secret>".to_owned());
    }

    // Structural keys keep non-PII identifiers intact while still scrubbing any embedded home path.
    if matches!(
        lower.as_str(),
        "app_id"
            | "exe"
            | "proc"
            | "service"
            | "event"
            | "op_id"
            | "parent_op"
            | "session_id"
            | "boot_id"
            | "err.code"
            | "err.class"
            | "err_code"
            | "outcome"
            | "user_hash"
            | "edid_hash"
    ) {
        return match value {
            FieldValue::Str(s) => FieldValue::Str(redact_text(&s, policy)),
            other => other,
        };
    }

    match value {
        FieldValue::Str(s) => {
            if is_username_key(&lower) {
                return FieldValue::Str(hash_username(&s, policy));
            }
            if is_edid_serial_key(&lower) {
                return FieldValue::Str(hash_edid_bytes(strip_debug_quotes(&s).as_bytes(), policy));
            }
            if is_user_content_key(&lower) {
                return FieldValue::Str(format!("<redacted:text:{}>", s.len()));
            }
            if is_path_key(&lower) {
                return FieldValue::Str(redact_path(&s, policy.home_dir.as_deref()));
            }
            FieldValue::Str(redact_text(&s, policy))
        }
        other => other,
    }
}

fn is_secret_key(lower: &str) -> bool {
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("pam_message")
        || lower.contains("auth_message")
        || lower.contains("auth_response")
        || lower.contains("cookie")
}

fn is_username_key(lower: &str) -> bool {
    matches!(lower, "user" | "username" | "login_user" | "pam_user")
}

fn is_edid_serial_key(lower: &str) -> bool {
    lower.contains("edid_serial") || lower == "serial_number"
}

fn is_user_content_key(lower: &str) -> bool {
    matches!(
        lower,
        "title"
            | "window_title"
            | "notification_body"
            | "notify_body"
            | "body"
            | "summary"
            | "clipboard"
            | "clipboard_text"
            | "query"
            | "search_query"
    )
}

fn is_path_key(lower: &str) -> bool {
    lower == "path" || lower.ends_with("_path") || lower.ends_with("_dir") || lower == "file"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        let digest = sha256_bytes(b"abc");
        assert_eq!(
            encode_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn redacts_debug_quoted_paths_usernames_and_allowlisted_home_paths() {
        let policy = RedactPolicy {
            salt: [7_u8; 32],
            home_dir: Some("/home/alice".to_owned()),
        };

        // Debug-formatted ?path wraps the value in literal quotes.
        assert_eq!(
            redact_field(
                "file_path",
                FieldValue::Str("\"/home/alice/Documents/tax-2026.pdf\"".to_owned()),
                &policy
            ),
            FieldValue::Str("~/<redacted>.pdf".to_owned())
        );
        // Debug-formatted ?user must hash identically to %user.
        assert_eq!(
            redact_field("username", FieldValue::Str("\"alice\"".to_owned()), &policy),
            redact_field("username", FieldValue::Str("alice".to_owned()), &policy),
        );
        // Allowlisted keys still scrub embedded home paths.
        assert_eq!(
            redact_field(
                "exe",
                FieldValue::Str("/home/alice/bin/mytool".to_owned()),
                &policy
            ),
            FieldValue::Str("~/<redacted>".to_owned())
        );
    }
}
