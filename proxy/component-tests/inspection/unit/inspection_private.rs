use super::compile_python_pattern;

#[test]
fn unicode_name_lowering_preserves_match_offsets() {
    let expression =
        match compile_python_pattern(r"prefix-\N{LATIN CAPITAL LETTER A}-suffix", false) {
            Ok(expression) => expression,
            Err(_) => panic!("named Unicode pattern should compile"),
        };
    let matched = expression
        .find("xxprefix-A-suffixyy")
        .unwrap()
        .expect("named Unicode pattern should match");
    assert_eq!((matched.start(), matched.end()), (2, 17));

    for open in ["(", "(?:"] {
        let nested = format!("prefix-{}a{}-suffix", open.repeat(495), ")".repeat(495));
        let expression = match compile_python_pattern(&nested, false) {
            Ok(expression) => expression,
            Err(_) => panic!("depth-495 pattern should compile: {open:?}"),
        };
        let matched = expression
            .find("xxprefix-a-suffixyy")
            .unwrap()
            .expect("depth-495 pattern should match");
        assert_eq!((matched.start(), matched.end()), (2, 17), "{open:?}");
    }
}
