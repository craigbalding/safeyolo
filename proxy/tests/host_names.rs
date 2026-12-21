use safeyolo_proxy::host_names::decode_punycode_label;

#[test]
fn decoded_punycode_keeps_network_guard_inspection() {
    assert!(safeyolo_proxy::network_guard::dangerous_domain(
        &decode_punycode_label("pi-fia905a").unwrap()
    ));
    assert!(safeyolo_proxy::network_guard::dangerous_domain(
        &decode_punycode_label("pi-6kc646z").unwrap()
    ));
}
