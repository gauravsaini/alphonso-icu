//! Property-style verification guaranteeing zero plaintext leakage of generated
//! secrets, usernames, PAM prompts, `$HOME` paths, titles, bodies, and clipboards
//! across all redaction paths and sinks.

#![cfg(feature = "enabled")]
#![expect(clippy::expect_used, reason = "integration test assertions")]

use std::collections::BTreeMap;
use std::fs;

use alphonso_icu::identity::{EnvSnapshot, identity_from};
use alphonso_icu::record::{IcuRecord, Severity, encode_journald_payload, to_journald_fields};
use alphonso_icu::redact::{FieldValue, RedactPolicy, redact_field, redact_text};
use alphonso_icu::ring::FlightRing;
use alphonso_icu::sinks::fmt::format_record_line;
use alphonso_icu::sinks::JsonlSink;

#[test]
fn generated_sensitive_values_never_appear_in_any_sink_representation() {
    let dir = std::env::temp_dir().join(format!("alphonso-icu-redact-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let jsonl_path = dir.join("out.jsonl");
    let jsonl = JsonlSink::open(&jsonl_path).expect("open jsonl");
    let mut ring = FlightRing::default();

    let id = identity_from(&EnvSnapshot::default(), "alphonso-greeter", "0.1.0", 55, "b", "s");

    for i in 0..220_u32 {
        let user = format!("privuser_{i:04}");
        let password = format!("SuperSecretPass_{i:04}!");
        let pam_msg = format!("PAM_PROMPT_SECRET_{i:04}");
        let home = format!("/home/{user}");
        let secret_file = format!("{home}/Vault/banking_{i:04}.pdf");
        let title = format!("Confidential Window Title {i:04}");
        let body = format!("Private SMS code {i:04}");
        let clipboard = format!("CopiedCreditCard_{i:04}");

        let policy = RedactPolicy {
            salt: [u8::try_from(i % 251).unwrap_or(1); 32],
            home_dir: Some(home.clone()),
        };

        let quoted_path = format!("\"{secret_file}\"");
        let quoted_user = format!("\"{user}\"");
        let raw_fields = [
            ("username", user.as_str()),
            ("login_user", quoted_user.as_str()),
            ("password", password.as_str()),
            ("pam_message", pam_msg.as_str()),
            ("file_path", secret_file.as_str()),
            ("debug_path", quoted_path.as_str()),
            ("window_title", title.as_str()),
            ("notification_body", body.as_str()),
            ("clipboard", clipboard.as_str()),
            ("app_id", "org.alphonso.Finder"),
        ];

        let mut fields = BTreeMap::new();
        for (k, v) in raw_fields {
            fields.insert(
                k.to_owned(),
                redact_field(k, FieldValue::Str(v.to_owned()), &policy),
            );
        }

        let mut rec = IcuRecord::new(
            &id,
            u64::from(i),
            u64::from(i) * 1000,
            u64::from(i) * 1000,
            Severity::Info,
            "alphonso_greeter::app",
            redact_text(&format!("opened {secret_file}"), &policy),
        );
        rec.fields = fields;

        let fmt_line = format_record_line(&rec);
        let j_wire = String::from_utf8_lossy(&encode_journald_payload(&to_journald_fields(&rec)))
            .into_owned();
        let json_line = serde_json::to_string(&rec).expect("serialize record");
        jsonl.emit(&rec).expect("emit jsonl");
        let _ = ring.push(rec);

        let forbidden = [
            &user,
            &password,
            &pam_msg,
            &secret_file,
            &title,
            &body,
            &clipboard,
        ];
        for secret in forbidden {
            assert!(!fmt_line.contains(secret.as_str()), "fmt leaked {secret}");
            assert!(!j_wire.contains(secret.as_str()), "journald leaked {secret}");
            assert!(!json_line.contains(secret.as_str()), "json leaked {secret}");
        }
        assert!(json_line.contains("org.alphonso.Finder"));
        assert!(json_line.contains("~/<redacted>.pdf"));
    }

    let disk_jsonl = fs::read_to_string(&jsonl_path).expect("read jsonl");
    assert!(!disk_jsonl.contains("SuperSecretPass_"));
    assert!(!disk_jsonl.contains("privuser_"));
    assert!(!disk_jsonl.contains("CopiedCreditCard_"));
    assert_eq!(ring.snapshot().len(), 220);

    let _ = fs::remove_dir_all(&dir);
}
