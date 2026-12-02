use super::{CircuitValue, ErrorKind};
use crate::{
    circuits::CircuitBreaker,
    policy::{Format, Policy},
};
use serde_json::json;

fn configured(source: &str, format: Format) -> CircuitBreaker {
    let policy = Policy::parse(source, format).unwrap();
    let circuit = CircuitBreaker::new();
    circuit.apply_policy_config(&policy).unwrap();
    circuit
}
fn yaml_operand(value: &str) -> CircuitValue {
    configured(
        &format!("addons:\n  circuit_breaker:\n    timeout_seconds: {value}\n"),
        Format::Yaml,
    )
    .settings()
    .unwrap()
    .timeout_seconds
}

#[test]
fn temporal_types_remain_opaque_until_the_source_operation_consumes_them() {
    for value in [
        "2001-02-03",
        "2001-02-03T04:05:06Z",
        "[2001-02-03]",
        "{key: 2001-02-03}",
        "{2001-02-03: value}",
    ] {
        let operand = yaml_operand(value);
        assert!(operand.annotated().is_some());
        assert!(operand.truthy());
        assert_eq!(operand, operand.clone());
        assert_eq!(format!("{operand:?}"), "<non-numeric circuit field>");
        assert_eq!(operand.float().unwrap_err().kind(), ErrorKind::Type);
        assert_eq!(
            operand.compare(&1.into()).unwrap_err().kind(),
            ErrorKind::Type
        );
        assert_eq!(
            operand.render_json(false).unwrap_err().kind(),
            ErrorKind::Type
        );
        assert!(serde_json::to_value(&operand).is_err());
    }
    let time = configured(
        "[addons.circuit_breaker]\ntimeout_seconds = 00:00:00\n",
        Format::Toml,
    )
    .settings()
    .unwrap()
    .timeout_seconds;
    assert!(
        time.truthy(),
        "Python datetime.time is truthy even at midnight"
    );
    assert_eq!(time.render_json(false).unwrap_err().kind(), ErrorKind::Type);

    for value in [
        "'2001-02-03'",
        "{yaml_date: '2001-02-03'}",
        "{'2001-02-03': value}",
        "{nested: {yaml_date: '2001-02-03'}}",
        "[]",
        "{}",
    ] {
        let ordinary = yaml_operand(value);
        assert!(ordinary.annotated().is_none());
        assert!(ordinary.render_json(false).is_ok());
        assert_ne!(ordinary, yaml_operand("2001-02-03"));
    }
    assert!(!yaml_operand("[]").truthy());
    assert!(!yaml_operand("{}").truthy());
}

#[test]
fn temporal_equality_uses_provenance_instead_of_storage_strings_or_keys() {
    assert_eq!(
        yaml_operand("2001-02-03T04:05:06Z"),
        yaml_operand("2001-02-03T05:05:06+01:00")
    );
    assert_ne!(
        yaml_operand("2001-02-03"),
        yaml_operand("2001-02-03T00:00:00")
    );
    assert_ne!(yaml_operand("2001-02-03"), yaml_operand("2001-02-04"));
    assert_eq!(
        yaml_operand("[{v: 2001-02-03T04:05:06Z}]"),
        yaml_operand("[{v: 2001-02-03T05:05:06+01:00}]")
    );
    assert_ne!(yaml_operand("[2001-02-03]"), yaml_operand("['2001-02-03']"));
    assert_eq!(
        yaml_operand("{2001-02-03: actual, '2001-02-03': quoted}"),
        yaml_operand("{'2001-02-03': quoted, 2001-02-03: actual}")
    );
    assert_ne!(
        yaml_operand("{2001-02-03: actual}"),
        yaml_operand("{'2001-02-03': actual}")
    );
    assert_ne!(
        yaml_operand("{2001-02-03: actual}"),
        yaml_operand("{2001-02-04: actual}")
    );
}

#[test]
fn reached_json_failure_has_no_partial_output_or_file_publication() {
    let circuit = configured(
        "addons:\n  circuit_breaker:\n    timeout_seconds: 2001-02-03\n",
        Format::Yaml,
    );
    let stats = circuit.stats_document(true, 100., &mut || 0.5).unwrap();
    let mut output = String::from("prior bytes");
    assert_eq!(
        stats
            .value
            .write_json(&mut output, false)
            .unwrap_err()
            .kind(),
        ErrorKind::Type
    );
    assert_eq!(output, "prior bytes");
    assert_eq!(
        circuit.stats(true, 100., &mut || 0.5).unwrap_err().kind(),
        ErrorKind::Type
    );
    let settings = circuit.settings().unwrap();
    let duration = settings
        .calculate_timeout(0, &mut || panic!("zero streak bypasses arithmetic"))
        .unwrap();
    assert_eq!(duration, settings.timeout_seconds);
    assert_eq!(
        duration.render_json(true).unwrap_err().kind(),
        ErrorKind::Type
    );

    let state = CircuitValue::Object(
        [(
            "states".into(),
            CircuitValue::Object(
                [(
                    "api".into(),
                    CircuitValue::Object(
                        [
                            ("state".into(), json!("closed").into()),
                            ("metadata".into(), duration),
                        ]
                        .into(),
                    ),
                )]
                .into(),
            ),
        )]
        .into(),
    );
    circuit.restore_document(&state, 100., &mut || 0.5).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    std::fs::write(&path, b"prior file").unwrap();
    assert_eq!(
        circuit.save_file(&path, 100.).unwrap_err().kind(),
        ErrorKind::Type
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"prior file");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    assert_eq!(
        CircuitValue::parse_json("[NaN, Infinity, -Infinity]")
            .unwrap()
            .render_json(false)
            .unwrap(),
        "[NaN, Infinity, -Infinity]"
    );
}
