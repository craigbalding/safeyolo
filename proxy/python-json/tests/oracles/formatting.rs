use super::*;
use serde::Deserialize as _;
use serde_json::json;

#[test]
fn raw_value_from_map_rejects_invalid_json_and_preserves_valid_values() {
    use serde_json::{Map, value::RawValue};

    // RUSTSEC-2026-0649: a map must not inject extra fields or JSON values.
    for text in [r#"1,"role":"admin""#, "1\n2", "", "null trailing"] {
        let map = Map::from_iter([(
            "$serde_json::private::RawValue".into(),
            Value::String(text.into()),
        )]);
        assert!(<&RawValue>::deserialize(&map).is_err(), "{text:?}");
        assert!(Box::<RawValue>::deserialize(map).is_err(), "{text:?}");
    }
    for text in ["null", r#"{"items":[1,true]}"#] {
        let map = Map::from_iter([(
            "$serde_json::private::RawValue".into(),
            Value::String(text.into()),
        )]);
        assert_eq!(<&RawValue>::deserialize(&map).unwrap().get(), text);
        assert_eq!(Box::<RawValue>::deserialize(map).unwrap().get(), text);
    }
}

#[test]
fn nested_raw_value_cannot_bypass_the_json_depth_limit() {
    // RUSTSEC-2026-0650: reparsing this string used to reset the depth limit.
    // Two layers reproduce that path without deliberately overflowing a stack.
    let inner = format!(
        r#"{{"$serde_json::private::RawValue":"{}1{}"}}"#,
        "[".repeat(120),
        "]".repeat(120)
    );
    assert!(serde_json::from_str::<Value>(&inner).unwrap().is_array());
    let text = format!("{}{inner}{}", "[".repeat(120), "]".repeat(120));
    let escaped = text.replace('\\', "\\u005c").replace('"', "\\u0022");
    let input = format!(r#"{{"$serde_json::private::RawValue":"{escaped}"}}"#);
    for error in [
        serde_json::from_str::<Value>(&input).unwrap_err(),
        serde_json::from_slice::<Value>(input.as_bytes()).unwrap_err(),
    ] {
        assert!(
            error
                .to_string()
                .starts_with("unsupported nesting of RawValue")
        );
    }
}

#[test]
fn shared_json_preserves_order_escapes_and_python_number_presentation() {
    let value: Value = serde_json::from_str(
        r#"{"é😀\"\n": [true, null, 1e16, 1e-5, 1e-4, 1e15, -0.0, 1.23000, 18446744073709551617]}"#,
    )
    .unwrap();
    let expected = r#"{"\u00e9\ud83d\ude00\"\n": [true, null, 1e+16, 1e-05, 0.0001, 1000000000000000.0, -0.0, 1.23, 18446744073709551617]}"#;
    assert_eq!(encode(&value), expected);
    assert_eq!(encoded_len(&value), expected.len());
    for (raw, expected) in [
        ("1e999", "Infinity"),
        ("-1e999", "-Infinity"),
        ("1e-999", "0.0"),
        ("-1e-999", "-0.0"),
        ("4.9406564584124654e-324", "5e-324"),
    ] {
        assert_eq!(encode(&serde_json::from_str(raw).unwrap()), expected);
    }
}

#[test]
fn json_presentation_matches_python_scalars_and_binary64_samples() {
    use std::{
        io::Write as _,
        process::{Command, Stdio},
    };
    let mut bits = vec![0, 1, u64::MAX >> 1, 1_u64 << 63];
    let mut state = 620_u64;
    for _ in 0..50_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if f64::from_bits(state).is_finite() {
            bits.push(state);
        }
    }
    for exponent in -324..=308 {
        let number: f64 = format!("1e{exponent}").parse().unwrap();
        for offset in -4_i64..=4 {
            let Some(sample) = number.to_bits().checked_add_signed(offset) else {
                continue;
            };
            if f64::from_bits(sample).is_finite() {
                bits.push(sample);
                bits.push(sample | (1 << 63));
            }
        }
    }
    bits.retain(|bits| f64::from_bits(*bits).is_finite());
    let python = std::env::var("SAFEYOLO_POLICY_PYTHON").unwrap_or("python3".into());
    let mut child = Command::new(python)
        .args([
            "-c",
            r#"
import json, struct, sys
bits = json.load(sys.stdin)
numbers = [json.dumps(struct.unpack('>d', value.to_bytes(8, 'big'))[0]) for value in bits]
scalars = ''.join(chr(value) for value in range(0x110000) if not 0xd800 <= value <= 0xdfff)
print(json.dumps({'numbers': numbers, 'scalars': json.dumps(scalars)}))
"#,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&bits).unwrap())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    let source: Value = serde_json::from_slice(&result.stdout).unwrap();
    for (bits, expected) in bits.iter().zip(source["numbers"].as_array().unwrap()) {
        let actual = encode(&json!(f64::from_bits(*bits)));
        assert_eq!(actual, expected.as_str().unwrap(), "binary64 {bits:016x}");
    }
    let scalars: String = (0..=0x10ffff).filter_map(char::from_u32).collect();
    let scalar_value = Value::String(scalars);
    let actual = encode(&scalar_value);
    assert_eq!(actual, source["scalars"].as_str().unwrap());
    assert_eq!(encoded_len(&scalar_value), actual.len());
    eprintln!(
        "Python JSON oracle: {} finite binary64 values and 1,112,064 Unicode scalars",
        bits.len()
    );
}
