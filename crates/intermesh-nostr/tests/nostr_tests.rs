use intermesh_core::model::hex_encode;
use intermesh_nostr::event::{
    build_nip42_auth_event, compute_event_id, parse_nip65_relays, sign_event, sign_event_with_aux,
    verify_event, NostrEvent, KIND_AUTH, KIND_NIP65_RELAYS, KIND_NIP78_APP_DATA,
};
use intermesh_nostr::identity::{
    create_blind_proof, create_full_proof, decode_nsec, encode_nsec, from_nip78_event,
    pubkey_from_secret, to_nip78_unsigned_event, verify_proof, NsecTreeRoot, RENDEZVOUS_PURPOSE,
};
use intermesh_nostr::nip17::{gift_wrap, gift_wrap_with_params, unwrap_gift_wrap};
use intermesh_nostr::nip44::{decrypt, encrypt, encrypt_random};
use intermesh_nostr::NostrError;

#[test]
fn nsec_tree_matches_ts_v1_5_1_reference_vectors() {
    // Frozen Protocol v1.0/v1.1 TS reference vectors from nsec-tree-py/tests/vectors/ts_reference.json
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

#[test]
fn nsec_tree_protocol_v1_2_rendezvous_hierarchy_and_signet_vault_vectors() {
    assert_eq!(RENDEZVOUS_PURPOSE, "rendezvous");

    let r_root = NsecTreeRoot::from_nsec_bytes(&[0x61u8; 32]).unwrap();
    let r3 = r_root.derive_rendezvous(Some(3)).unwrap();
    let generic3 = r_root.derive("rendezvous", 3).unwrap();
    assert_eq!(r3.purpose, "rendezvous");
    assert_eq!(r3.index, 3);
    assert_eq!(r3.public_key, generic3.public_key);
    assert_eq!(r3.secret_key(), generic3.secret_key());

    let r0 = r_root.derive_rendezvous(None).unwrap();
    let generic0 = r_root.derive("rendezvous", 0).unwrap();
    assert_eq!(r0.index, 0);
    assert_eq!(r0.public_key, generic0.public_key);
    assert_eq!(r0.secret_key(), generic0.secret_key());

    let persona = r_root.derive_persona("intermesh", Some(0)).unwrap();
    let child = NsecTreeRoot::derive_from_identity(&persona, "group-sign", 0).unwrap();
    let direct_intermediate = NsecTreeRoot::from_nsec_bytes(persona.secret_key())
        .unwrap()
        .derive("group-sign", 0)
        .unwrap();
    assert_eq!(child.public_key, direct_intermediate.public_key);
    assert_eq!(child.secret_key(), direct_intermediate.secret_key());

    // Raw derivation permits '|' per Protocol v1.2 section 3, while full linkage proofs reject it.
    let pipe_child = r_root.derive("a|b", 0).unwrap();
    assert!(matches!(
        create_full_proof(&r_root, &pipe_child),
        Err(NostrError::InvalidPurpose(_))
    ));

    // All 14 frozen Signet vault vectors from nsec-tree v1.7.0-alpha.2 test/fixtures/signet-vault-v1.json
    let v_root = NsecTreeRoot::from_nsec_bytes(&[0x01u8; 32]).unwrap();
    let signet_vectors: &[(&str, u32, &str, &str)] = &[
        (
            "signet:vault:profiles",
            0,
            "aa98c55baf6bf626ff9396934b3597ca3baa271d10b05ebdf6b83bda0efe0a65",
            "223236577d0e3f7b1b0d8b424a188f5dda49bdcf6f6bfa06469a65a3f47a80c8",
        ),
        (
            "signet:vault:profiles",
            1,
            "84abc273187ec53d977b862d459e1a1cf3eddf60a8dc9bddacac3555736bdc59",
            "0d79736832f6df92ee1b69d4f4e4aed36e7e3559df348d97c0c5496dd2ff0716",
        ),
        (
            "signet:vault:contacts:owner",
            0,
            "a5388004fa6b2b10f1c4403e9a22eb13aebcd9b04f607d62924a6adcbcc64903",
            "c13ab922351c243706d79242e671505ad79bfb06c9669c54f00cf4647c15369c",
        ),
        (
            "signet:vault:contacts:owner",
            1,
            "44c35f5016bc6598e373093da7d6b2315032ee75c01d869380db401dbaaead50",
            "fdc2ca2862ee9c2d5a2f994671489bee55f0bab9131ce816820893b32d426e4d",
        ),
        (
            "signet:vault:contacts:dependant-0",
            0,
            "6bc171216cb918b965b32f8836f6384a71e8e006a2ff1ca31a3253e127014564",
            "bee408e7e92073c159c9971bac83530ab845a12cce7b6890f88459475407ce7a",
        ),
        (
            "signet:vault:contacts:dependant-0",
            1,
            "700cf9ed6af7d5fa65425cd2a9d6ff598d7745cbe72115a72dc5652b26456269",
            "d73e342d4d691ed080db5ac7e4faf328f91c6b9f6ba9f420d549d5f7ea028f9a",
        ),
        (
            "signet:vault:contacts:dependant-1",
            0,
            "0acfaf48210302b74ccf4cbf549ac9baa4a654dfef628a50dba8cb2ea5937d37",
            "1d6e5eb9e094bac26f9947939b7f0f3cc30acc80525570e00c7006aadf60eb33",
        ),
        (
            "signet:vault:contacts:dependant-1",
            1,
            "9929537546dfaf3bffa1b9366535ac5154570a3fef9de3e3233b230fe19de653",
            "c7084d624df94c96dd20c9a38ae22a7b0c308163a2db7d033e399f5f533af60c",
        ),
        (
            "signet:vault:contacts:bots",
            0,
            "cd7f1bc622298fcb045cca98cdd186dcaf089aae648eb837eaca31a6a960d4d2",
            "bfac20349045682860d767328d8e897c34ad61c251140b5b15409d3c29aa6aa5",
        ),
        (
            "signet:vault:contacts:bots",
            1,
            "aed52e8fd5bad0dcbc50bcd9084983141755c7fff10e0c63e3aba2f4adb885e9",
            "4244c689e2a0cff52dfdfc72a78e9c2767bfbf0f7774a9d30a5c832eeb6079c8",
        ),
        (
            "signet:vault:credentials",
            0,
            "d4468b61e1296960cc7e4d4df3586fa440fdd536c96af5910be5c59c7fed6bf8",
            "e2ad51460bab0bc654623e4366cb22d0ba04639f4065dea1c57d9df6cb56a82f",
        ),
        (
            "signet:vault:credentials",
            1,
            "5e4e22426e67c303042c58c78afca1a4acac9c636b5336f181daa7f11b22603a",
            "06afa39b59f1d7af8ff8b45b775ea4c08bf16c590ae0f3a96dbd2718fc13fce7",
        ),
        (
            "signet:vault:settings",
            0,
            "b1dff13164548d08be0ced372a42a076ca6da222e59f74201ba5be5561b2ea82",
            "f8748ee2e0d9e4ddc82aff23ce1967ba9d0c4ed42f09554115e86c8afe3ca73f",
        ),
        (
            "signet:vault:settings",
            1,
            "1d44e05181ad0e8a9df729ecbaaa2ce3e084989df5c79d026462cecba28c47d4",
            "cc82126813d56f6951b03a2650b10efe3e27f3efd24e5e35061df3cb1ea1fef6",
        ),
    ];

    for &(purpose, index, expected_sk, expected_pk) in signet_vectors {
        let d = v_root.derive(purpose, index).unwrap();
        assert_eq!(
            hex_encode(d.secret_key()),
            expected_sk,
            "secret mismatch for {purpose} #{index}"
        );
        assert_eq!(
            hex_encode(&d.public_key),
            expected_pk,
            "pubkey mismatch for {purpose} #{index}"
        );
    }
}
