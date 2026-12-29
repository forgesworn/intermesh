use intermesh_core::model::hex_encode;
use intermesh_nostr::event::{
    build_nip42_auth_event, compute_event_id, parse_nip65_relays, sign_event, sign_event_with_aux,
    verify_event, NostrEvent, KIND_AUTH, KIND_NIP65_RELAYS, KIND_NIP78_APP_DATA,
};
use intermesh_nostr::identity::{
    create_blind_proof, create_full_proof, decode_nsec, encode_nsec, from_nip78_event,
    pubkey_from_secret, to_nip78_unsigned_event, verify_proof, NsecTreeRoot,
};
use intermesh_nostr::nip17::{gift_wrap, gift_wrap_with_params, unwrap_gift_wrap};
use intermesh_nostr::nip44::{decrypt, encrypt, encrypt_random};
use intermesh_nostr::NostrError;

#[test]
fn nsec_tree_matches_ts_v1_5_1_reference_vectors() {
    // Frozen TS v1.5.1 reference vectors from nsec-tree-py/tests/vectors/ts_reference.json
    let root_bytes = [0x01u8; 32];
    let root = NsecTreeRoot::from_nsec_bytes(&root_bytes).unwrap();
    assert_eq!(
        root.master_npub(),
        "npub13sp7q3awvrqpa9p2svm7w8ghudghlnrraekwl7qh8w7j8747vjwskvzy2u"
    );

    let social0 = root.derive("social", 0).unwrap();
    assert_eq!(
        social0.npub,
        "npub1ehzv62sphgdc4lfjnxmxcwx3xpp6rxktdp7rxnc9yl8l4arykdeqyfhrxy"
    );
    assert_eq!(
        *social0.nsec(),
        "nsec1nr5ck3mw4v7zhj6syrj2v7dyrd6wa0anpgregnzrv8ysv5qjvhnsafv7mx"
    );
    assert_eq!(
        hex_encode(&social0.public_key),
        "cdc4cd2a01ba1b8afd3299b66c38d13043a19acb687c334f0527cffaf464b372"
    );

    let writer0 = root.derive_persona("writer", Some(0)).unwrap();
    assert_eq!(
        writer0.npub,
        "npub1ffrte96jvc3qalf7d7dgnnjcmc4mtp8e5z2jham0hvd9hz688w4qrg72ce"
    );
    assert_eq!(
        *writer0.nsec(),
        "nsec12e0ld6yvrgxjh4t09xj5xtlh33nldrm63wsm8qasyjn6shj4mx6q6cffyr"
    );

    let unicode0 = root.derive("ünïcodë", 0).unwrap();
    assert_eq!(
        unicode0.npub,
        "npub1hdemlkzqtz5dzlzxz5427ryxzrllp8vaeqsp6kemw65mtygw7d7qprrmhf"
    );
    assert_eq!(
        *unicode0.nsec(),
        "nsec12j4jzxhrsu2lz72gtyq8sgzeaefcgzd9krxnzg5jmk6trdjycnesks3swj"
    );

    // nsec encoding/decoding rejects uppercase and wrong HRP.
    let nsec = encode_nsec(&root_bytes);
    assert_eq!(*decode_nsec(&nsec).unwrap(), root_bytes);
    assert_eq!(
        decode_nsec(&nsec.to_uppercase()).unwrap_err(),
        NostrError::InvalidBech32
    );
}

#[test]
fn nsec_tree_linkage_proofs_and_nip78_smuggling_guard() {
    let root = NsecTreeRoot::from_nsec_bytes(&[0x01u8; 32]).unwrap();
    let child = root.derive_persona("intermesh", Some(0)).unwrap();

    let blind = create_blind_proof(&root, &child).unwrap();
    assert!(verify_proof(&blind).unwrap());

    let mut tampered = blind.clone();
    tampered.child_pubkey = "00".repeat(32);
    assert!(!verify_proof(&tampered).unwrap());

    let full = create_full_proof(&root, &child).unwrap();
    assert!(verify_proof(&full).unwrap());

    let unsigned = to_nip78_unsigned_event(&full, 1_700_000_000).unwrap();
    let signed = sign_event(
        root.master_secret(),
        unsigned.created_at,
        unsigned.kind,
        unsigned.tags,
        unsigned.content,
    )
    .unwrap();
    verify_event(&signed).unwrap();

    let extracted = from_nip78_event(&signed).unwrap();
    assert_eq!(extracted, full);
    assert!(verify_proof(&extracted).unwrap());

    // Duplicate tag smuggling must be rejected.
    let mut smuggled = signed.clone();
    smuggled.tags.push(vec!["p".to_string(), "11".repeat(32)]);
    assert!(matches!(
        from_nip78_event(&smuggled),
        Err(NostrError::InvalidProof(_))
    ));

    // Wrong kind rejected.
    let mut wrong_kind = signed;
    wrong_kind.kind = KIND_NIP78_APP_DATA + 1;
    assert!(matches!(
        from_nip78_event(&wrong_kind),
        Err(NostrError::InvalidProof(_))
    ));
}

#[test]
fn nip44_v2_round_trip_and_rejection_cases() {
    let mut alice_sk = [0u8; 32];
    alice_sk[31] = 7;
    let mut bob_sk = [0u8; 32];
    bob_sk[31] = 11;
    let alice_pk = pubkey_from_secret(&alice_sk).unwrap();
    let bob_pk = pubkey_from_secret(&bob_sk).unwrap();

    for text in [
        "a",
        "hello mesh",
        "Unicode 🦀 café line1\nline2",
        &"x".repeat(700),
    ] {
        let ct = encrypt_random(&alice_sk, &bob_pk, text).unwrap();
        let pt = decrypt(&bob_sk, &alice_pk, &ct).unwrap();
        assert_eq!(pt, text);
    }

    // Wrong key rejected.
    let mut eve_sk = [0u8; 32];
    eve_sk[31] = 19;
    let ct = encrypt(&alice_sk, &bob_pk, "secret", [0x55; 32]).unwrap();
    assert!(matches!(
        decrypt(&eve_sk, &alice_pk, &ct),
        Err(NostrError::Nip44(_))
    ));

    // Tampered byte in payload rejected.
    let mut bytes = ct.into_bytes();
    bytes[20] = if bytes[20] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert!(matches!(
        decrypt(&bob_sk, &alice_pk, &tampered),
        Err(NostrError::Nip44(_))
    ));

    // Empty and oversized plaintexts rejected.
    assert!(matches!(
        encrypt(&alice_sk, &bob_pk, "", [1u8; 32]),
        Err(NostrError::Nip44(_))
    ));
    let huge = "a".repeat(65_536);
    assert!(matches!(
        encrypt(&alice_sk, &bob_pk, &huge, [1u8; 32]),
        Err(NostrError::Nip44(_))
    ));
    let huge_b64 = "A".repeat(90_000);
    assert!(matches!(
        decrypt(&bob_sk, &alice_pk, &huge_b64),
        Err(NostrError::Nip44(_))
    ));
}

#[test]
fn nip17_gift_wrap_and_security_rejections() {
    let mut alice_sk = [0u8; 32];
    alice_sk[31] = 21;
    let mut bob_sk = [0u8; 32];
    bob_sk[31] = 22;
    let mut mallory_sk = [0u8; 32];
    mallory_sk[31] = 23;
    let alice_pk = pubkey_from_secret(&alice_sk).unwrap();
    let bob_pk = pubkey_from_secret(&bob_sk).unwrap();

    let wrap = gift_wrap(&alice_sk, &bob_pk, "across borders", 1_700_000_500).unwrap();
    verify_event(&wrap).unwrap();
    let dm = unwrap_gift_wrap(&bob_sk, &wrap).unwrap();
    assert_eq!(dm.pubkey, alice_pk);
    assert_eq!(dm.recipient, bob_pk);
    assert_eq!(dm.content, "across borders");
    assert_eq!(dm.created_at, 1_700_000_500);

    // Wrong recipient cannot unwrap.
    assert!(unwrap_gift_wrap(&mallory_sk, &wrap).is_err());

    // Forged rumor pubkey inside a seal signed by mallory must be rejected.
    let eph_sk = [0x99u8; 32];
    let fake_rumor = serde_json::json!({
        "id": hex_encode(&compute_event_id(&hex_encode(&alice_pk), 1_700_000_500, 14, &[vec!["p".into(), hex_encode(&bob_pk)]], "forged").unwrap()),
        "pubkey": hex_encode(&alice_pk),
        "created_at": 1_700_000_500u64,
        "kind": 14u16,
        "tags": [["p", hex_encode(&bob_pk)]],
        "content": "forged",
    });
    let bad_seal_ct = encrypt(&mallory_sk, &bob_pk, &fake_rumor.to_string(), [0x12; 32]).unwrap();
    let bad_seal = sign_event_with_aux(
        &mallory_sk,
        1_700_000_500,
        13,
        Vec::new(),
        bad_seal_ct,
        &[0x34; 32],
    )
    .unwrap();
    let bad_wrap_ct = encrypt(
        &eph_sk,
        &bob_pk,
        &serde_json::to_string(&bad_seal).unwrap(),
        [0x56; 32],
    )
    .unwrap();
    let bad_wrap = sign_event_with_aux(
        &eph_sk,
        1_700_000_500,
        1059,
        vec![vec!["p".into(), hex_encode(&bob_pk)]],
        bad_wrap_ct,
        &[0x78; 32],
    )
    .unwrap();
    assert_eq!(
        unwrap_gift_wrap(&bob_sk, &bad_wrap).unwrap_err(),
        NostrError::Nip17("rumor pubkey does not match seal signer")
    );

    // Tampered outer signature rejected.
    let mut bad_sig_wrap: NostrEvent = gift_wrap_with_params(
        &alice_sk,
        &bob_pk,
        &eph_sk,
        "ok",
        1_700_000_500,
        1_700_000_400,
        1_700_000_300,
        [1u8; 32],
        [2u8; 32],
        &[3u8; 32],
    )
    .unwrap();
    bad_sig_wrap.content.push('a');
    assert!(unwrap_gift_wrap(&bob_sk, &bad_sig_wrap).is_err());
}

#[test]
fn nip65_parses_read_write_and_scheme_policy() {
    let mut sk = [0u8; 32];
    sk[31] = 31;
    let ev = sign_event(
        &sk,
        1_700_000_000,
        KIND_NIP65_RELAYS,
        vec![
            vec!["r".into(), "wss://read-only.example".into(), "read".into()],
            vec![
                "r".into(),
                "wss://write-only.example".into(),
                "write".into(),
            ],
            vec!["r".into(), "wss://both.example".into()],
            vec!["r".into(), "ws://plain.example".into(), "read".into()],
            vec!["r".into(), "https://not-ws.example".into()],
        ],
        String::new(),
    )
    .unwrap();

    let (read_tls, write_tls) = parse_nip65_relays(&ev, false);
    assert_eq!(
        read_tls,
        vec![
            "wss://read-only.example".to_string(),
            "wss://both.example".to_string()
        ]
    );
    assert_eq!(
        write_tls,
        vec![
            "wss://write-only.example".to_string(),
            "wss://both.example".to_string()
        ]
    );

    let (read_all, _) = parse_nip65_relays(&ev, true);
    assert!(read_all.contains(&"ws://plain.example".to_string()));
}

#[test]
fn nip42_auth_event_signs_relay_and_challenge() {
    let mut sk = [0u8; 32];
    sk[31] = 41;
    let ev =
        build_nip42_auth_event(&sk, "wss://wok.example.org", "chal-123", 1_700_000_200).unwrap();
    assert_eq!(ev.kind, KIND_AUTH);
    assert_eq!(ev.content, "");
    assert_eq!(
        ev.tags,
        vec![
            vec!["relay".to_string(), "wss://wok.example.org".to_string()],
            vec!["challenge".to_string(), "chal-123".to_string()],
        ]
    );
    verify_event(&ev).unwrap();

    assert!(build_nip42_auth_event(&sk, "", "chal-123", 1_700_000_200).is_err());
    assert!(build_nip42_auth_event(&sk, "wss://wok.example.org", "  ", 1_700_000_200).is_err());
}
