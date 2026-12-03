use super::*;

#[test]
fn selected_export_big5_pair_domain_accepts_every_source_defined_pair() {
    let encoding = Encoding::for_label_no_replacement(b"big5").unwrap();
    let mut defined = 0;
    let mut source_sequences = 0;
    let mut corrected = 0;
    for first in u8::MIN..=u8::MAX {
        for second in u8::MIN..=u8::MAX {
            if first <= 0x7f {
                if second <= 0x7f {
                    source_sequences += 1;
                }
                continue;
            }
            if !big5_pair_is_defined(first, second) {
                continue;
            }
            source_sequences += 1;
            defined += 1;
            if big5_correction(first, second).is_some() {
                corrected += 1;
            } else {
                assert!(decode_with_encoding(encoding, &[first, second]).is_ok());
            }
        }
    }
    assert_eq!(defined, 13_710);
    assert_eq!(source_sequences, 30_094);
    assert_eq!(corrected, 260);
}
