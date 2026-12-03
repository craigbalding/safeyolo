use super::*;
use fancy_regex::Regex;

fn headers(fields: &[(&[u8], &[u8])]) -> Headers {
    Headers::from_ordered(fields.iter().copied()).expect("valid header names")
}

#[test]
fn preserves_parser_order_and_first_spelling_without_regrouping() {
    let fields = headers(&[
        (b"X-Api-Key", b"first"),
        (b"Authorization", b"Bearer key-a"),
        (b"x-api-key", b"second"),
    ]);
    let values = fields
        .values()
        .map(|(name, value)| (name, value.expose_secret()))
        .collect::<Vec<_>>();
    assert_eq!(
        values,
        vec![
            ("X-Api-Key", "first"),
            ("Authorization", "Bearer key-a"),
            ("x-api-key", "second"),
        ]
    );

    // Duplicate grouping belongs to the parser owner. A grouped value is
    // retained byte-for-byte, including the source comma-space separator.
    let grouped = headers(&[(b"X-Api-Key", b"first, second")]);
    assert_eq!(
        grouped.values().next().unwrap().1.expose_secret(),
        "first, second"
    );
}

#[test]
fn parser_fields_share_grouping_and_lossless_text_conversion() {
    let fields = Headers::from_parser_fields([
        (b"X-Value".as_slice(), b"first".as_slice()),
        (b"x-value".as_slice(), b"key-\xff".as_slice()),
    ])
    .expect("valid parser fields");
    assert_eq!(
        fields.text_pairs().collect::<Vec<_>>(),
        vec![("X-Value", "first, key-\u{f00ff}")]
    );
    assert_eq!(
        source_bytes(fields.text_pairs().next().unwrap().1).as_slice(),
        b"first, key-\xff"
    );
}

#[test]
fn preserves_valid_unicode_and_rejects_non_ascii_field_names() {
    let fields = headers(&[(b"X-Label", "café🙂".as_bytes())]);
    assert_eq!(fields.values().next().unwrap().1.expose_secret(), "café🙂");
    assert_eq!(
        Headers::from_ordered([(b"X-Name\xff".as_slice(), b"value".as_slice())]).err(),
        Some(Error::InvalidName)
    );
    assert_eq!(
        Headers::from_ordered([("X-é".as_bytes(), b"value".as_slice())]).err(),
        Some(Error::InvalidName)
    );
}

#[test]
fn malformed_values_round_trip_without_replacement_or_loss() {
    for bytes in [
        b"prefix\xffsuffix".as_slice(),
        b"\xc3\x28".as_slice(),
        b"\xe2\x82".as_slice(),
        b"\xf0\x28\x8c\xbc".as_slice(),
        &[0_u8, 0x7f, 0x80, 0xff],
    ] {
        let text = source_text(bytes);
        assert!(!text.contains('\u{fffd}'));
        assert_eq!(source_bytes(&text).as_slice(), bytes);
        let fields = headers(&[(b"Authorization", bytes)]);
        assert_eq!(
            source_bytes(fields.values().next().unwrap().1.expose_secret()).as_slice(),
            bytes
        );
    }
}

#[test]
fn source_pattern_matches_surrogateescape_and_preserves_backslash_parity() {
    let matching = Regex::new(&source_pattern(r"key-\uDCFF")).unwrap();
    assert!(matching.is_match(&source_text(b"key-\xff")).unwrap());

    // The even backslash run makes the source spelling literal. A raw
    // invalid byte must not match this pattern.
    let literal = Regex::new(&source_pattern(r"key-\\uDCFF")).unwrap();
    assert!(!literal.is_match(&source_text(b"key-\xff")).unwrap());
    assert!(literal.is_match(&source_text(b"key-\\uDCFF")).unwrap());

    let triple = Regex::new(&source_pattern(r"key-\\\uDCFF")).unwrap();
    assert!(triple.is_match(&source_text(b"key-\\\xff")).unwrap());
}

#[test]
#[ignore = "runs the source Python regex oracle when SAFEYOLO_POLICY_PYTHON is set"]
fn source_pattern_backslash_parity_matches_python_oracle() {
    use std::{env, path::PathBuf, process::Command};

    let python = env::var_os("SAFEYOLO_POLICY_PYTHON")
        .expect("SAFEYOLO_POLICY_PYTHON must point to the source Python runtime");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../component-tests/inspection")
        .join("credential_text_source_oracle.py");
    let output = Command::new(python)
        .arg(script)
        .output()
        .expect("run source regex oracle");
    assert!(
        output.status.success(),
        "source oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rows.len(), 136, "source oracle lost exhaustive byte rows");
    for row in rows {
        let pattern = row["pattern"].as_str().unwrap();
        let bytes = row["bytes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|byte| byte.as_u64().unwrap() as u8)
            .collect::<Vec<_>>();
        let expected = row["matched"].as_bool().unwrap();
        let adapted = source_pattern(pattern);
        let compiled = crate::inspection::compile_python_pattern(&adapted, false)
            .unwrap_or_else(|_| panic!("pattern parity case did not compile: {pattern:?}"));
        assert_eq!(
            compiled.is_match(&source_text(&bytes)).unwrap(),
            expected,
            "pattern parity for {pattern:?}"
        );
    }
}

#[test]
fn valid_private_scalars_are_escaped_before_round_trip() {
    let value = "prefix\u{F0000}\u{F1000}suffix";
    assert_eq!(
        source_bytes(&source_text(value.as_bytes())).as_slice(),
        value.as_bytes()
    );
}
