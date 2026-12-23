use super::*;

#[test]
fn base32_round_trips_every_length() {
    for length in 0..40 {
        let data: Vec<u8> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
        let encoded = base32_encode(&data, ALPHABET);
        assert_eq!(encoded.len(), encoded_len(length));
        assert_eq!(base32_decode(&encoded, ALPHABET), Some(data));
    }
}

#[test]
fn base32_decodes_as_go_does_at_the_edges() {
    // A last group of one, three or six characters yields nothing.
    assert_eq!(base32_decode(b"m", ALPHABET), Some(vec![]));
    assert_eq!(
        base32_decode(b"mfrggzdfm", ALPHABET),
        Some(b"abcde".to_vec())
    );
    assert_eq!(base32_decode(b"mfrggz", ALPHABET), Some(vec![]));
    // Line breaks are skipped, anything else outside the alphabet fails.
    assert_eq!(base32_decode(b"m\nf\rra", ALPHABET), Some(b"ab".to_vec()));
    assert_eq!(base32_decode(b"mf1a", ALPHABET), None);
    assert_eq!(base32_decode(b"MFRA", ALPHABET), None);
    // 0xFF near the end is padding, as Go reads byte(NoPadding).
    assert_eq!(
        base32_decode(b"mfra\xFF\xFF\xFF\xFF", ALPHABET),
        Some(b"ab".to_vec())
    );
    assert_eq!(base32_decode(b"mfr\xFF\xFF\xFF\xFF\xFF", ALPHABET), None);
    assert_eq!(base32_decode(b"mfra\xFF\xFF", ALPHABET), None);
    assert_eq!(base32_decode(b"mfra\xFFX\xFF\xFF", ALPHABET), None);
    // Too far from the end it is just not in the alphabet.
    assert_eq!(base32_decode(b"m\xFFrggzdfmztwq", ALPHABET), None);
}

#[test]
fn a_name_is_under_the_domain_whatever_its_case_and_labels() {
    let domain = Domain::new("t.example.com", 255, 63, &[TYPE_TXT], 0, "").unwrap();
    assert!(domain.is_domain(b"x.t.example.com."));
    assert!(domain.is_domain(b"X.T.Example.COM."));
    // Xray checks no label boundary.
    assert!(domain.is_domain(b"xt.example.com."));
    assert!(!domain.is_domain(b"t.example.com."));
    assert!(!domain.is_domain(b"x.t.example.org."));
}

#[test]
fn data_is_split_into_labels_of_the_limit() {
    let domain = Domain::new("t.example.com", 255, 7, &[TYPE_TXT], 0, "").unwrap();
    let name = domain.encode(&[0xFF; 10]);
    assert_eq!(name, b"7777777.7777777.77.t.example.com.".to_vec());
    assert_eq!(domain.decode(&name), vec![0xFF; 10]);
}

#[test]
fn domains_follow_go_idna_and_domain_checks() {
    for name in [
        "",
        ".",
        "a..b",
        "xn--zz9.example",
        "a\u{FFFD}b.example",
        &format!("{}.com", "a".repeat(64)),
    ] {
        assert!(
            Domain::new(name, 255, 63, &[TYPE_TXT], 0, "").is_err(),
            "{name:?}"
        );
    }
    assert!(Domain::new("t.example.com", 255, 63, &[], 0, "").is_err());
    assert!(Domain::new("t.example.com", 255, 63, &[15], 0, "").is_err());
    assert!(Domain::new("t.example.com", 255, 63, &[TYPE_TXT], 511, "").is_err());
    assert!(Domain::new("t.example.com", 255, 63, &[TYPE_TXT], 4097, "").is_err());
    // Edge dots are trimmed and non-ASCII labels become punycode.
    let plain = Domain::new("t.example.com", 255, 63, &[TYPE_TXT], 0, "").unwrap();
    for name in ["t.example.com.", ".t.example.com"] {
        let domain = Domain::new(name, 255, 63, &[TYPE_TXT], 0, "").unwrap();
        assert_eq!(domain.encode(b"data"), plain.encode(b"data"), "{name:?}");
    }
    let upper = Domain::new("T.Example.COM", 255, 63, &[TYPE_TXT], 0, "").unwrap();
    assert_eq!(upper.capacity(), plain.capacity());
    assert!(upper.encode(b"data").ends_with(b".T.Example.COM."));
    let unicode = Domain::new(
        "\u{0442}\u{0435}\u{0441}\u{0442}.\u{0440}\u{0444}",
        255,
        63,
        &[TYPE_TXT],
        0,
        "",
    )
    .unwrap();
    let ascii = Domain::new("xn--e1aybc.xn--p1ai", 255, 63, &[TYPE_TXT], 0, "").unwrap();
    assert_eq!(unicode.encode(b"data"), ascii.encode(b"data"));
}

#[test]
fn custom_alphabet_encodes_and_decodes_ascii_names() {
    let alphabet = "0123456789abcdefghijklmnopqrstuv";
    let domain = Domain::new("t.example.com", 255, 63, &[TYPE_TXT], 0, alphabet).unwrap();
    let data = b"custom alphabet payload";
    let name = domain.encode(data);
    assert!(name[..name.len() - domain.name.len()]
        .iter()
        .all(|b| *b == b'.' || alphabet.as_bytes().contains(b)));
    assert_eq!(domain.decode(&name), data);
    assert_eq!(domain.decode(&name.to_ascii_uppercase()), data);
    assert!(Domain::new("t.example.com", 255, 63, &[TYPE_TXT], 0, "short").is_err());
    assert!(Domain::new(
        "t.example.com",
        255,
        63,
        &[TYPE_TXT],
        0,
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    )
    .is_ok());
}
