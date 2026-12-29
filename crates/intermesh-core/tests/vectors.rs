use std::str::FromStr;

use intermesh_core::chunk::{chunk_text, format_prefixed};
use intermesh_core::model::{hex_encode, CanonicalId, ChannelKey, Message, Network};
use intermesh_core::translate::meshcore::{
    from_meshcore_channel, from_meshcore_contact, prepare_meshcore_channel, prepare_meshcore_dm,
};
use intermesh_core::translate::meshtastic::{
    from_meshtastic_packet, prepare_meshtastic_dm, MeshtasticTranslateOptions,
};
use intermesh_core::translate::nostr::{from_nostr_dm, prepare_nostr_dm};
use intermesh_core::wire::meshcore::{
    self, cmd_app_start, cmd_device_query, cmd_get_contacts, cmd_send_channel_txt_msg,
    cmd_send_txt_msg, cmd_sync_next_message, parse_response, Deframer as McDeframer, Response,
    CMD_APP_START, CMD_DEVICE_QUERY, CMD_GET_CONTACTS, CMD_SEND_CHANNEL_TXT_MSG, CMD_SEND_TXT_MSG,
    CMD_SYNC_NEXT_MESSAGE, MAX_FRAME as MC_MAX_FRAME, PUSH_ADVERT, PUSH_CONTACT_DELETED,
    PUSH_MSG_WAITING, PUSH_NEW_ADVERT, PUSH_SEND_CONFIRMED, RESP_CHANNEL_MSG, RESP_CHANNEL_MSG_V3,
    RESP_CONTACT, RESP_CONTACTS_START, RESP_CONTACT_MSG, RESP_CONTACT_MSG_V3, RESP_DEVICE_INFO,
    RESP_END_OF_CONTACTS, RESP_ERR, RESP_NO_MORE_MESSAGES, RESP_OK, RESP_SELF_INFO, RESP_SENT,
    TXT_TYPE_CLI_DATA, TXT_TYPE_PLAIN, TXT_TYPE_SIGNED_PLAIN,
};
use intermesh_core::wire::meshtastic::{
    self, format_position, format_telemetry, parse_from_radio, parse_position, parse_telemetry, pb,
    to_radio_heartbeat, to_radio_text, to_radio_want_config, DecodedData, Deframer as MtDeframer,
    FromRadio, MeshPacket, BROADCAST, MAX_FRAME as MT_MAX_FRAME, PORT_POSITION_APP,
    PORT_TELEMETRY_APP, PORT_TEXT_MESSAGE_APP,
};
use intermesh_core::wire::nostr::{decode_npub, encode_npub, NostrDm};
use intermesh_core::Error;

#[test]
fn canonical_id_round_trips_and_rejects_invalid() {
    let mt = CanonicalId::Meshtastic(0xdead_beef);
    assert_eq!(mt.to_string(), "mt:!deadbeef");
    assert_eq!(CanonicalId::from_str("mt:!deadbeef").unwrap(), mt);
    assert_eq!(mt.network(), Network::Meshtastic);
    assert_eq!(mt.meshcore_prefix(), None);

    let full_key = [0xab; 32];
    let mc_full = CanonicalId::MeshCoreFull(full_key);
    let mc_full_str = format!("mc:{}", "ab".repeat(32));
    assert_eq!(mc_full.to_string(), mc_full_str);
    assert_eq!(CanonicalId::from_str(&mc_full_str).unwrap(), mc_full);
    assert_eq!(mc_full.meshcore_prefix(), Some([0xab; 6]));
    assert_eq!(mc_full.network(), Network::MeshCore);

    let prefix = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let mc_prefix = CanonicalId::MeshCorePrefix(prefix);
    assert_eq!(mc_prefix.to_string(), "mc:112233445566");
    assert_eq!(CanonicalId::from_str("mc:112233445566").unwrap(), mc_prefix);
    assert_eq!(mc_prefix.meshcore_prefix(), Some(prefix));

    let nostr_key = [0x42; 32];
    let npub = encode_npub(&nostr_key);
    let nostr_id = CanonicalId::Nostr(nostr_key);
    assert_eq!(nostr_id.to_string(), format!("nostr:{npub}"));
    assert_eq!(
        CanonicalId::from_str(&format!("nostr:{npub}")).unwrap(),
        nostr_id
    );
    assert_eq!(nostr_id.network(), Network::Nostr);

    // Reject uppercase hex, bad lengths, wrong HRPs, and invalid checksums.
    assert!(CanonicalId::from_str("mt:!DEADBEEF").is_err());
    assert!(CanonicalId::from_str("mt:!beef").is_err());
    assert!(CanonicalId::from_str(&format!("mc:{}", "AB".repeat(32))).is_err());
    assert!(CanonicalId::from_str("mc:112233").is_err());
    assert!(CanonicalId::from_str("unknown:1234").is_err());
    assert!(CanonicalId::from_str(&format!("nostr:{}", npub.to_uppercase())).is_err());
}

#[test]
fn npub_codec_enforces_nip19_rules() {
    let key = [0x7f; 32];
    let npub = encode_npub(&key);
    assert!(npub.starts_with("npub1"));
    assert_eq!(decode_npub(&npub).unwrap(), key);

    // Uppercase and mixed-case rejected.
    assert_eq!(decode_npub(&npub.to_uppercase()), Err(Error::InvalidBech32));
    let mut mixed = npub.clone();
    mixed.replace_range(0..1, "N");
    assert_eq!(decode_npub(&mixed), Err(Error::InvalidBech32));

    // Wrong HRP (nsec / note) rejected.
    let nsec =
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse_unchecked("nsec"), &key).unwrap();
    assert_eq!(decode_npub(&nsec), Err(Error::InvalidBech32));

    // Bech32m rejected (NIP-19 requires Bech32).
    let npub_m =
        bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse_unchecked("npub"), &key).unwrap();
    assert_eq!(decode_npub(&npub_m), Err(Error::InvalidBech32));

    // Wrong payload length rejected.
    let short_npub =
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse_unchecked("npub"), &[0x11; 16])
            .unwrap();
    assert_eq!(decode_npub(&short_npub), Err(Error::InvalidPubkey));

    // Corrupted checksum rejected.
    let mut corrupted = npub;
    let last = corrupted.pop().unwrap();
    corrupted.push(if last == 'q' { 'p' } else { 'q' });
    assert_eq!(decode_npub(&corrupted), Err(Error::InvalidBech32));
}

#[test]
fn chunk_text_handles_boundaries_multibyte_and_two_digit_counts() {
    assert_eq!(chunk_text("", 50, 5), Err(Error::TextEmpty));
    assert_eq!(
        chunk_text("hello", 5, 1).unwrap(),
        vec!["hello".to_string()]
    );

    // Multi-chunk with word boundary and strict byte cap.
    let msg = "alpha bravo charlie delta echo foxtrot golf hotel";
    let chunks = chunk_text(msg, 24, 10).unwrap();
    assert!(chunks.len() > 1);
    for (i, c) in chunks.iter().enumerate() {
        assert!(c.len() <= 24, "chunk {i} exceeded 24 bytes: {}", c.len());
        assert!(c.starts_with(&format!("[{}/{}]", i + 1, chunks.len())));
    }

    // Crossing from 9 to 10 chunks increases prefix width from 6 to 8 bytes.
    let long = "word ".repeat(12);
    let ten_plus = chunk_text(&long, 14, 15).unwrap();
    assert_eq!(ten_plus.len(), 12);
    for c in &ten_plus {
        assert!(c.len() <= 14, "chunk too long ({} > 14): {c:?}", c.len());
    }

    // Multi-byte UTF-8 emojis (4 bytes each) never split mid-codepoint.
    let emojis = "🦀".repeat(8);
    let emoji_chunks = chunk_text(&emojis, 15, 10).unwrap();
    assert!(emoji_chunks.len() >= 3);
    for c in &emoji_chunks {
        assert!(c.len() <= 15);
    }

    // Impossible byte limit for a 4-byte emoji + prefix.
    assert_eq!(
        chunk_text("🦀🦀🦀", 8, 5),
        Err(Error::ChunkMaxTooSmall { max_bytes: 8 })
    );
    // Chunk limit exceeded.
    assert!(matches!(
        chunk_text("abcdefghij", 8, 2),
        Err(Error::ChunkLimitExceeded { .. })
    ));
    assert_eq!(format_prefixed("[Alice] ", "hi"), "[Alice] hi");
}

#[test]
fn meshtastic_wire_golden_vectors_and_deframer() {
    // Golden vector: ToRadio { want_config_id: 42 } -> field 3 varint = 0x18 0x2a
    let want_cfg = to_radio_want_config(42);
    assert_eq!(want_cfg, vec![0x18, 0x2a]);
    assert_eq!(
        meshtastic::frame(&want_cfg).unwrap(),
        vec![0x94, 0xc3, 0x00, 0x02, 0x18, 0x2a]
    );

    // Golden vector: ToRadio { heartbeat: {} } -> field 7 len 0 = 0x3a 0x00
    assert_eq!(to_radio_heartbeat(), vec![0x3a, 0x00]);

    // Golden vector: ToRadio { packet: MeshPacket { to: 0x12345678, channel: 2, decoded: Data { portnum: 1, payload: "hi" }, id: 0xabcdef01, hop_limit: 3, want_ack: true } }
    let tx = to_radio_text(0x1234_5678, 2, "hi", 0xabcd_ef01, 3, true).unwrap();
    let expected_hex = concat!(
        "0a", // ToRadio.packet (field 1, wire 2)
        "18", // length 24
        "15", "78563412", // MeshPacket.to (field 2, fixed32)
        "18", "02", // MeshPacket.channel (field 3, varint 2)
        "22", "06", // MeshPacket.decoded (field 4, len 6)
        "08", "01", // Data.portnum = 1
        "12", "02", "6869", // Data.payload = "hi"
        "35", "01efcdab", // MeshPacket.id (field 6, fixed32)
        "48", "03", // MeshPacket.hop_limit (field 9, varint 3)
        "50", "01" // MeshPacket.want_ack (field 10, varint 1)
    );
    assert_eq!(hex_encode(&tx), expected_hex);

    // Stream deframer skips noise, handles trailing 0x94 split, and skips bogus length > MAX_FRAME.
    let f1 = meshtastic::frame(&want_cfg).unwrap();
    let f2 = meshtastic::frame(&tx).unwrap();
    let mut stream = Vec::new();
    stream.extend_from_slice(b"BOOT DEBUG\r\n");
    stream.extend_from_slice(&[0x94, 0xc3, 0x09, 0x00]); // bogus len 2304 > 512
    stream.extend_from_slice(&[0x94, 0xc3, 0x00, 0x00]); // bogus len 0
    stream.extend_from_slice(&f1);
    stream.extend_from_slice(&f2);

    let mut deframer = MtDeframer::default();
    let mut collected = Vec::new();
    // Feed byte-by-byte to exercise trailing 0x94 boundary.
    for byte in stream {
        collected.extend(deframer.push(&[byte]));
    }
    assert_eq!(collected, vec![want_cfg, tx]);
    assert!(meshtastic::frame(&[0u8; MT_MAX_FRAME + 1]).is_err());
}

#[test]
fn meshtastic_from_radio_parsing_and_malformed_inputs() {
    // FromRadio::MyNodeInfo { my_node_num: 0x11223344 }
    let mut my_info = Vec::new();
    pb::uint(&mut my_info, 1, 0x1122_3344);
    let mut fr_my = Vec::new();
    pb::bytes(&mut fr_my, 3, &my_info);
    assert_eq!(
        parse_from_radio(&fr_my).unwrap(),
        FromRadio::MyNodeInfo {
            my_node_num: 0x1122_3344
        }
    );

    // FromRadio::QueueStatus
    let mut qs = Vec::new();
    pb::uint(&mut qs, 1, 0);
    pb::uint(&mut qs, 2, 15);
    pb::uint(&mut qs, 3, 16);
    pb::uint(&mut qs, 4, 99);
    let mut fr_qs = Vec::new();
    pb::bytes(&mut fr_qs, 11, &qs);
    assert_eq!(
        parse_from_radio(&fr_qs).unwrap(),
        FromRadio::QueueStatus {
            res: 0,
            free: 15,
            maxlen: 16,
            packet_id: 99
        }
    );

    // FromRadio::Metadata
    let mut md = Vec::new();
    pb::bytes(&mut md, 1, b"2.7.26.abc");
    let mut fr_md = Vec::new();
    pb::bytes(&mut fr_md, 13, &md);
    assert_eq!(
        parse_from_radio(&fr_md).unwrap(),
        FromRadio::Metadata {
            firmware_version: "2.7.26.abc".into()
        }
    );

    // FromRadio::NodeInfo
    let mut user = Vec::new();
    pb::bytes(&mut user, 1, b"!11223344");
    pb::bytes(&mut user, 2, b"Relay Node");
    pb::bytes(&mut user, 3, b"RLY");
    let mut ni = Vec::new();
    pb::uint(&mut ni, 1, 0x1122_3344);
    pb::bytes(&mut ni, 2, &user);
    let mut fr_ni = Vec::new();
    pb::bytes(&mut fr_ni, 4, &ni);
    assert_eq!(
        parse_from_radio(&fr_ni).unwrap(),
        FromRadio::NodeInfo {
            num: 0x1122_3344,
            id: "!11223344".into(),
            long_name: "Relay Node".into(),
            short_name: "RLY".into(),
        }
    );

    // FromRadio::ConfigCompleteId and Rebooted
    let mut fr_cfg = Vec::new();
    pb::uint(&mut fr_cfg, 7, 42);
    assert_eq!(
        parse_from_radio(&fr_cfg).unwrap(),
        FromRadio::ConfigCompleteId(42)
    );
    let mut fr_reb = Vec::new();
    pb::uint(&mut fr_reb, 8, 1);
    assert_eq!(
        parse_from_radio(&fr_reb).unwrap(),
        FromRadio::Rebooted(true)
    );

    // Malformed: empty, truncated varint, varint overflow, group wire type 3.
    assert!(parse_from_radio(&[]).is_err());
    assert!(pb::fields(&[0x08, 0x80]).is_err());
    assert!(
        pb::fields(&[0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]).is_err()
    );
    assert!(pb::fields(&[0x0b]).is_err());
}

#[test]
fn meshcore_wire_golden_vectors_and_firmware_layouts() {
    assert_eq!(cmd_device_query(3), vec![CMD_DEVICE_QUERY, 0x03]);
    assert_eq!(
        cmd_app_start("intermesh").unwrap(),
        vec![
            CMD_APP_START,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            b'i',
            b'n',
            b't',
            b'e',
            b'r',
            b'm',
            b'e',
            b's',
            b'h'
        ]
    );
    assert_eq!(cmd_sync_next_message(), vec![CMD_SYNC_NEXT_MESSAGE]);
    assert_eq!(cmd_get_contacts(None), vec![CMD_GET_CONTACTS]);
    assert_eq!(
        cmd_get_contacts(Some(0x1122_3344)),
        vec![CMD_GET_CONTACTS, 0x44, 0x33, 0x22, 0x11]
    );

    // Golden vector: CMD_SEND_TXT_MSG
    let prefix = [0x96, 0xc8, 0x82, 0x39, 0xb1, 0xec];
    let dm_cmd = cmd_send_txt_msg(TXT_TYPE_PLAIN, 0, 1_700_000_000, prefix, "hi").unwrap();
    assert_eq!(
        dm_cmd,
        vec![
            CMD_SEND_TXT_MSG,
            0x00,
            0x00,
            0x00,
            0xf1,
            0x53,
            0x65, // 1_700_000_000 LE (0x6553f100)
            0x96,
            0xc8,
            0x82,
            0x39,
            0xb1,
            0xec,
            b'h',
            b'i',
        ]
    );
    let framed = meshcore::frame(&dm_cmd).unwrap();
    assert_eq!(&framed[..3], &[b'<', 15, 0]);

    // Golden vector: CMD_SEND_CHANNEL_TXT_MSG
    let ch_cmd = cmd_send_channel_txt_msg(1, 1_700_000_000, "yo").unwrap();
    assert_eq!(
        ch_cmd,
        vec![
            CMD_SEND_CHANNEL_TXT_MSG,
            0x00,
            0x01,
            0x00,
            0xf1,
            0x53,
            0x65,
            b'y',
            b'o',
        ]
    );

    // Validation rejections.
    assert!(matches!(
        cmd_send_txt_msg(TXT_TYPE_SIGNED_PLAIN, 0, 1, prefix, "x"),
        Err(Error::UnsupportedTxtType(TXT_TYPE_SIGNED_PLAIN))
    ));
    assert_eq!(
        cmd_send_txt_msg(TXT_TYPE_PLAIN, 0, 1, prefix, ""),
        Err(Error::TextEmpty)
    );
    assert!(meshcore::frame(&[0u8; MC_MAX_FRAME + 1]).is_err());

    // RESP_SENT (10 bytes per MyMesh.cpp)
    let sent = vec![RESP_SENT, 1, 0x11, 0x22, 0x33, 0x44, 0xe8, 0x03, 0x00, 0x00];
    assert_eq!(
        parse_response(&sent).unwrap(),
        Response::Sent {
            is_flood: true,
            expected_ack: 0x4433_2211,
            est_timeout_ms: 1000,
        }
    );

    // PUSH_SEND_CONFIRMED (9 bytes per MyMesh.cpp)
    let ack = vec![
        PUSH_SEND_CONFIRMED,
        0x11,
        0x22,
        0x33,
        0x44,
        0xfa,
        0x00,
        0x00,
        0x00,
    ];
    assert_eq!(
        parse_response(&ack).unwrap(),
        Response::SendConfirmed {
            ack_tag: 0x4433_2211,
            trip_time_ms: 250,
        }
    );

    // RESP_CONTACT (148 bytes per MyMesh.cpp writeContactRespFrame)
    let mut contact_frame = vec![RESP_CONTACT];
    contact_frame.extend_from_slice(&[0x55; 32]); // pubkey
    contact_frame.push(1); // type
    contact_frame.push(2); // flags
    contact_frame.push(0xff); // out_path_len
    contact_frame.extend_from_slice(&[0u8; 64]); // out_path
    let mut name = [0u8; 32];
    name[..5].copy_from_slice(b"Alice");
    contact_frame.extend_from_slice(&name);
    contact_frame.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    contact_frame.extend_from_slice(&51_500_000i32.to_le_bytes());
    contact_frame.extend_from_slice(&(-120_000i32).to_le_bytes());
    contact_frame.extend_from_slice(&1_700_000_100u32.to_le_bytes());
    assert_eq!(contact_frame.len(), 148);
    match parse_response(&contact_frame).unwrap() {
        Response::Contact(c) => {
            assert_eq!(c.pubkey, [0x55; 32]);
            assert_eq!(c.name, "Alice");
            assert_eq!(c.gps_lat, 51_500_000);
            assert_eq!(c.gps_lon, -120_000);
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // RESP_SELF_INFO
    let mut self_info = vec![RESP_SELF_INFO, 1, 20, 22];
    self_info.extend_from_slice(&[0x77; 32]);
    self_info.extend_from_slice(&0i32.to_le_bytes());
    self_info.extend_from_slice(&0i32.to_le_bytes());
    self_info.extend_from_slice(&[0, 0, 0x15, 0]);
    self_info.extend_from_slice(&869_618u32.to_le_bytes());
    self_info.extend_from_slice(&62_500u32.to_le_bytes());
    self_info.push(8);
    self_info.push(5);
    self_info.extend_from_slice(b"BridgeNode");
    match parse_response(&self_info).unwrap() {
        Response::SelfInfo(info) => {
            assert_eq!(info.pubkey, [0x77; 32]);
            assert_eq!(info.freq_khz, 869_618);
            assert_eq!(info.name, "BridgeNode");
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // RESP_DEVICE_INFO (v10 layout)
    let mut dev = vec![RESP_DEVICE_INFO, 13, 175, 40];
    dev.extend_from_slice(&0u32.to_le_bytes());
    dev.extend_from_slice(b"06-Jun-2026\0");
    let mut model = [0u8; 40];
    model[..9].copy_from_slice(b"Heltec V3");
    dev.extend_from_slice(&model);
    let mut ver = [0u8; 20];
    ver[..7].copy_from_slice(b"v1.17.1");
    dev.extend_from_slice(&ver);
    dev.push(0); // client_repeat
    dev.push(1); // path_hash_mode
    match parse_response(&dev).unwrap() {
        Response::DeviceInfo(di) => {
            assert_eq!(di.fw_ver, 13);
            assert_eq!(di.max_contacts, Some(350));
            assert_eq!(di.max_channels, Some(40));
            assert_eq!(di.model.as_deref(), Some("Heltec V3"));
            assert_eq!(di.version.as_deref(), Some("v1.17.1"));
            assert_eq!(di.client_repeat, Some(false));
            assert_eq!(di.path_hash_mode, Some(1));
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // RESP_CONTACT_MSG_V3 with signed plain (4-byte signature prefix)
    let mut cmsg_v3 = vec![RESP_CONTACT_MSG_V3, (-20i8) as u8, 0, 0];
    cmsg_v3.extend_from_slice(&prefix);
    cmsg_v3.push(0xff);
    cmsg_v3.push(TXT_TYPE_SIGNED_PLAIN);
    cmsg_v3.extend_from_slice(&1_700_000_050u32.to_le_bytes());
    cmsg_v3.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    cmsg_v3.extend_from_slice(b"signed hello");

    // RESP_CHANNEL_MSG
    let mut ch_msg = vec![RESP_CHANNEL_MSG, 2, 1, TXT_TYPE_PLAIN];
    ch_msg.extend_from_slice(&1_700_000_060u32.to_le_bytes());
    ch_msg.extend_from_slice(b"channel hi");

    // Exercise MeshCore Deframer across fragmented input + noise + simple codes.
    let mut wire_stream = Vec::new();
    wire_stream.extend_from_slice(b"noise");
    for payload in [
        vec![PUSH_MSG_WAITING],
        cmsg_v3,
        ch_msg,
        vec![RESP_NO_MORE_MESSAGES],
        vec![RESP_OK],
        vec![RESP_ERR, 0x03],
        vec![RESP_CONTACTS_START, 2, 0, 0, 0],
        vec![RESP_END_OF_CONTACTS, 10, 0, 0, 0],
    ] {
        wire_stream.push(b'>');
        wire_stream.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        wire_stream.extend_from_slice(&payload);
    }

    let mut mc_deframer = McDeframer::default();
    let mut frames = Vec::new();
    for chunk in wire_stream.chunks(3) {
        frames.extend(mc_deframer.push(chunk));
    }
    assert_eq!(frames.len(), 8);
    assert_eq!(parse_response(&frames[0]).unwrap(), Response::MsgWaiting);
    match parse_response(&frames[1]).unwrap() {
        Response::ContactMsg(m) => {
            assert_eq!(m.snr_quarter_db, Some(-20));
            assert_eq!(m.signature_prefix, Some([0xaa, 0xbb, 0xcc, 0xdd]));
            assert_eq!(m.text, "signed hello");
        }
        other => panic!("unexpected: {other:?}"),
    }
    match parse_response(&frames[2]).unwrap() {
        Response::ChannelMsg(m) => {
            assert_eq!(m.snr_quarter_db, None);
            assert_eq!(m.channel_idx, 2);
            assert_eq!(m.text, "channel hi");
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(
        parse_response(&frames[3]).unwrap(),
        Response::NoMoreMessages
    );
    assert_eq!(parse_response(&frames[4]).unwrap(), Response::Ok(None));
    assert_eq!(parse_response(&frames[5]).unwrap(), Response::Err(Some(3)));

    // Invalid UTF-8 in contact msg rejected.
    let mut bad_utf8 = vec![RESP_CONTACT_MSG];
    bad_utf8.extend_from_slice(&prefix);
    bad_utf8.extend_from_slice(&[0xff, TXT_TYPE_PLAIN, 1, 0, 0, 0, 0xff, 0xfe]);
    assert_eq!(parse_response(&bad_utf8), Err(Error::InvalidUtf8));

    // V3 channel message
    let mut ch_v3 = vec![RESP_CHANNEL_MSG_V3, 12, 0, 0, 1, 0xff, TXT_TYPE_PLAIN];
    ch_v3.extend_from_slice(&1_700_000_070u32.to_le_bytes());
    ch_v3.extend_from_slice(b"v3 chan");
    match parse_response(&ch_v3).unwrap() {
        Response::ChannelMsg(m) => {
            assert_eq!(m.snr_quarter_db, Some(12));
            assert_eq!(m.text, "v3 chan");
        }
        other => panic!("unexpected: {other:?}"),
    }

    // PUSH_ADVERT, PUSH_NEW_ADVERT, and PUSH_CONTACT_DELETED (companion-v1.19.0)
    let mut adv = vec![PUSH_ADVERT];
    adv.extend_from_slice(&[0x33; 32]);
    assert_eq!(parse_response(&adv).unwrap(), Response::Advert([0x33; 32]));
    assert!(parse_response(&[PUSH_ADVERT, 0x01]).is_err());

    let mut new_adv = contact_frame.clone();
    new_adv[0] = PUSH_NEW_ADVERT;
    match parse_response(&new_adv).unwrap() {
        Response::NewAdvert(c) => {
            assert_eq!(c.pubkey, [0x55; 32]);
            assert_eq!(c.name, "Alice");
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut del = vec![PUSH_CONTACT_DELETED];
    del.extend_from_slice(&[0x44; 32]);
    assert_eq!(
        parse_response(&del).unwrap(),
        Response::ContactDeleted([0x44; 32])
    );
    assert!(parse_response(&[PUSH_CONTACT_DELETED, 0x01]).is_err());
}

#[test]
fn pure_translators_enforce_filtering_loop_prevention_and_ids() {
    let self_mt = 0x1111_1111u32;
    let peer_mt = 0x2222_2222u32;
    let opts = MeshtasticTranslateOptions::default();

    // Direct DM to self -> Canonical DirectMessage.
    let dm_pkt = MeshPacket {
        from: peer_mt,
        to: self_mt,
        channel: 0,
        decoded: Some(DecodedData {
            portnum: PORT_TEXT_MESSAGE_APP,
            payload: b"hello bridge".to_vec(),
            want_response: false,
            reply_id: 0,
        }),
        id: 0x0a0b_0c0d,
        rx_time: 1_700_000_001,
        hop_limit: 3,
        want_ack: true,
        via_mqtt: false,
    };
    let msg = from_meshtastic_packet(&dm_pkt, self_mt, &opts)
        .unwrap()
        .unwrap();
    match &msg {
        Message::Direct(d) => {
            assert_eq!(d.from, CanonicalId::Meshtastic(peer_mt));
            assert_eq!(d.to, CanonicalId::Meshtastic(self_mt));
            assert_eq!(d.text, "hello bridge");
            assert_eq!(d.origin_msg_id, "0a0b0c0d");
        }
        other => panic!("expected Direct, got {other:?}"),
    }
    assert_eq!(msg.dedup_key(), (Network::Meshtastic, "0a0b0c0d"));

    // Broadcast channel text -> TextMessage.
    let mut bcast_pkt = dm_pkt.clone();
    bcast_pkt.to = BROADCAST;
    bcast_pkt.channel = 2;
    match from_meshtastic_packet(&bcast_pkt, self_mt, &opts)
        .unwrap()
        .unwrap()
    {
        Message::Text(t) => {
            assert_eq!(t.channel, ChannelKey::Index(2));
            assert_eq!(t.from, Some(CanonicalId::Meshtastic(peer_mt)));
        }
        other => panic!("expected Text, got {other:?}"),
    }

    // Filtered packets: via_mqtt, self-echo, wrong recipient, non-text port, encrypted (None).
    let mut mqtt_pkt = dm_pkt.clone();
    mqtt_pkt.via_mqtt = true;
    assert_eq!(
        from_meshtastic_packet(&mqtt_pkt, self_mt, &opts).unwrap(),
        None
    );
    assert!(from_meshtastic_packet(
        &mqtt_pkt,
        self_mt,
        &MeshtasticTranslateOptions {
            ignore_via_mqtt: false,
            ..MeshtasticTranslateOptions::default()
        }
    )
    .unwrap()
    .is_some());

    let mut echo_pkt = dm_pkt.clone();
    echo_pkt.from = self_mt;
    assert_eq!(
        from_meshtastic_packet(&echo_pkt, self_mt, &opts).unwrap(),
        None
    );

    let mut other_dm = dm_pkt.clone();
    other_dm.to = 0x3333_3333;
    assert_eq!(
        from_meshtastic_packet(&other_dm, self_mt, &opts).unwrap(),
        None
    );

    let mut pos_pkt = dm_pkt.clone();
    pos_pkt.decoded.as_mut().unwrap().portnum = PORT_POSITION_APP;
    assert_eq!(
        from_meshtastic_packet(&pos_pkt, self_mt, &opts).unwrap(),
        None
    );

    let mut encrypted_pkt = dm_pkt;
    encrypted_pkt.decoded = None;
    assert_eq!(
        from_meshtastic_packet(&encrypted_pkt, self_mt, &opts).unwrap(),
        None
    );

    // Invalid UTF-8 in TEXT_MESSAGE_APP errors cleanly.
    let bad_utf8_pkt = MeshPacket {
        from: peer_mt,
        to: self_mt,
        channel: 0,
        decoded: Some(DecodedData {
            portnum: PORT_TEXT_MESSAGE_APP,
            payload: vec![0xff, 0xfe],
            want_response: false,
            reply_id: 0,
        }),
        id: 1,
        rx_time: 1,
        hop_limit: 3,
        want_ack: false,
        via_mqtt: false,
    };
    assert_eq!(
        from_meshtastic_packet(&bad_utf8_pkt, self_mt, &opts),
        Err(Error::InvalidUtf8)
    );

    // MeshCore translations
    let self_mc = [0x11; 32];
    let peer_mc = [0x22; 32];
    let mut peer_prefix = [0u8; 6];
    peer_prefix.copy_from_slice(&peer_mc[..6]);

    let mc_dm = meshcore::ContactMessage {
        snr_quarter_db: Some(-8),
        pubkey_prefix: peer_prefix,
        path_len: 0xff,
        txt_type: TXT_TYPE_PLAIN,
        timestamp: 1_700_000_005,
        signature_prefix: None,
        text: "tea time".into(),
    };
    let translated_mc = from_meshcore_contact(&mc_dm, self_mc, Some(peer_mc))
        .unwrap()
        .unwrap();
    let translated_mc_prefix = from_meshcore_contact(&mc_dm, self_mc, None)
        .unwrap()
        .unwrap();
    match (&translated_mc, &translated_mc_prefix) {
        (Message::Direct(a), Message::Direct(b)) => {
            assert_eq!(a.from, CanonicalId::MeshCoreFull(peer_mc));
            assert_eq!(b.from, CanonicalId::MeshCorePrefix(peer_prefix));
            assert_eq!(a.origin_msg_id, b.origin_msg_id);
            assert_eq!(a.origin_msg_id.len(), 64);
        }
        _ => panic!("expected Direct messages"),
    }

    // Drop CLI_DATA and self-echo.
    let mut mc_cli = mc_dm.clone();
    mc_cli.txt_type = TXT_TYPE_CLI_DATA;
    assert_eq!(
        from_meshcore_contact(&mc_cli, self_mc, Some(peer_mc)).unwrap(),
        None
    );
    assert_eq!(
        from_meshcore_contact(&mc_dm, peer_mc, Some(peer_mc)).unwrap(),
        None
    );

    // MeshCore channel message has from: None.
    let mc_ch = meshcore::ChannelMessage {
        snr_quarter_db: None,
        channel_idx: 1,
        path_len: 0xff,
        txt_type: TXT_TYPE_PLAIN,
        timestamp: 1_700_000_009,
        text: "group hello".into(),
    };
    match from_meshcore_channel(&mc_ch).unwrap().unwrap() {
        Message::Text(t) => {
            assert_eq!(t.from, None);
            assert_eq!(t.channel, ChannelKey::Index(1));
            assert_eq!(t.origin_net, Network::MeshCore);
        }
        other => panic!("expected Text, got {other:?}"),
    }

    // Nostr translation
    let alice = [0x33; 32];
    let bob = [0x44; 32];
    let nostr_in = NostrDm {
        event_id: [0x99; 32],
        pubkey: alice,
        recipient: bob,
        created_at: 1_700_000_010,
        content: "hi from nostr".into(),
    };
    match from_nostr_dm(&nostr_in, bob).unwrap().unwrap() {
        Message::Direct(d) => {
            assert_eq!(d.from, CanonicalId::Nostr(alice));
            assert_eq!(d.to, CanonicalId::Nostr(bob));
            assert_eq!(d.origin_msg_id, "99".repeat(32));
        }
        other => panic!("expected Direct, got {other:?}"),
    }
    assert_eq!(from_nostr_dm(&nostr_in, alice).unwrap(), None);

    // Outbound prepare helpers
    assert_eq!(
        prepare_meshtastic_dm("[Alice] ", "ping", 4).unwrap(),
        vec!["[Alice] ping".to_string()]
    );
    assert_eq!(
        prepare_meshcore_dm("[Bob] ", "pong", 4).unwrap(),
        vec!["[Bob] pong".to_string()]
    );
    let ch_chunks = prepare_meshcore_channel("[Bob] ", &"a".repeat(200), 4).unwrap();
    assert!(ch_chunks.len() >= 2);
    for c in &ch_chunks {
        assert!(c.len() <= meshcore::RECOMMENDED_CHANNEL_TEXT_BYTES);
    }
    let outbound_nostr = prepare_nostr_dm(bob, alice, 1_700_000_020, "[MT] ", "ok").unwrap();
    assert_eq!(outbound_nostr.content, "[MT] ok");
}

#[test]
fn airtime_ledger_enforces_rolling_cap_and_clock_rollback() {
    use intermesh_core::airtime::{
        meshcore_charged_ms, meshtastic_charged_ms, meshtastic_longfast_us, AirtimeLedger,
        RateLimiter, DEFAULT_CAP_MS_PER_HOUR, WINDOW_MS,
    };

    // Match LongFast reference formula (184 bytes -> 1787904 us -> 1967 ms with +10% margin).
    assert_eq!(meshtastic_longfast_us(184), 1_787_904);
    assert_eq!(meshtastic_charged_ms(184), 1967);
    assert!(meshcore_charged_ms(160) > 100);

    let mut ledger = AirtimeLedger::default();
    assert!(ledger.reserve(1_000_000, 170_000, DEFAULT_CAP_MS_PER_HOUR));
    assert!(!ledger.reserve(1_001_000, 20_000, DEFAULT_CAP_MS_PER_HOUR));

    // Clock rollback must not clear existing reservations.
    assert!(!ledger.reserve(500, 20_000, DEFAULT_CAP_MS_PER_HOUR));

    // Advancing past WINDOW_MS expires the bucket.
    assert!(ledger.reserve(1_000_000 + WINDOW_MS + 1, 20_000, DEFAULT_CAP_MS_PER_HOUR));

    // Rate limiter enforces per-source and global caps.
    let mut rl = RateLimiter::new(2, 3);
    assert!(rl.allow("a", 10_000));
    assert!(rl.allow("a", 10_100));
    assert!(!rl.allow("a", 10_200)); // per-source hit
    assert!(rl.allow("b", 10_300)); // global now 3
    assert!(!rl.allow("c", 10_400)); // global hit
    assert!(rl.allow("a", 71_000)); // past 60s window
}

#[test]
fn dedup_cache_enforces_ttl_capacity_and_snapshot_restore() {
    use intermesh_core::dedup::DedupCache;

    let mut cache = DedupCache::new(60, 2);
    assert!(cache.check_and_insert(Network::Meshtastic, "msg1", 1000));
    assert!(!cache.check_and_insert(Network::Meshtastic, "msg1", 1010));
    assert!(cache.check_and_insert(Network::MeshCore, "msg2", 1020));
    // Inserting msg3 evicts oldest (msg1) due to max_entries=2.
    assert!(cache.check_and_insert(Network::Nostr, "msg3", 1030));
    assert!(!cache.contains(Network::Meshtastic, "msg1", 1030));

    let snap = cache.snapshot();
    // Restoring at clock rollback still honours high_water_secs and keeps msg2/msg3.
    let mut restored = DedupCache::from_snapshot(snap.clone(), 60, 2, 10);
    assert!(restored.contains(Network::MeshCore, "msg2", 10));
    assert!(!restored.check_and_insert(Network::Nostr, "msg3", 1040));

    // Restoring past TTL expires all entries.
    let mut expired = DedupCache::from_snapshot(snap, 60, 2, 2000);
    assert!(!expired.contains(Network::MeshCore, "msg2", 2000));
}

#[test]
fn router_handles_dual_mode_routes_direction_dedup_and_caps() {
    use intermesh_core::airtime::RateLimiter;
    use intermesh_core::dedup::DedupCache;
    use intermesh_core::model::{DirectMessage, TextMessage};
    use intermesh_core::router::{
        ChannelRoute, DirectRoute, Direction, DropReason, OutboundAction, RouteDecision, Router,
    };

    let alice_mt = 0x1111_2222u32;
    let alice_mc = [0x44u8; 32];
    let mut alice_mc_prefix = [0u8; 6];
    alice_mc_prefix.copy_from_slice(&alice_mc[..6]);
    let alice_nostr = [0x77u8; 32];

    let direct_routes = vec![DirectRoute {
        name: "alice".into(),
        meshtastic_node: Some(alice_mt),
        meshcore_pubkey: Some(alice_mc),
        meshcore_prefix: Some(alice_mc_prefix),
        nostr_pubkey: Some(alice_nostr),
        prefix: "[Alice] ".into(),
    }];

    let channel_routes = vec![
        ChannelRoute {
            name: "ops".into(),
            meshtastic_channel: 1,
            meshcore_channel: 2,
            direction: Direction::Both,
            prefix: "[Ops] ".into(),
        },
        ChannelRoute {
            name: "oneway".into(),
            meshtastic_channel: 3,
            meshcore_channel: 4,
            direction: Direction::MtToMc,
            prefix: "[1W] ".into(),
        },
    ];

    let mut router = Router::new(
        direct_routes,
        channel_routes,
        2,
        DedupCache::new(300, 128),
        RateLimiter::new(3, 10),
    );

    // 3-way DirectRoute from Meshtastic fans out to MeshCore and Nostr only (never back to Meshtastic).
    let dm = Message::Direct(DirectMessage {
        from: CanonicalId::Meshtastic(alice_mt),
        to: CanonicalId::Meshtastic(0x9999_9999),
        text: "hello".into(),
        origin_net: Network::Meshtastic,
        origin_msg_id: "pkt-1".into(),
        rx_time: 100,
    });
    match router.route(&dm, 100_000) {
        RouteDecision::Deliver(actions) => {
            assert_eq!(
                actions,
                vec![
                    OutboundAction::MeshCoreDm {
                        pubkey_prefix: alice_mc_prefix,
                        chunks: vec!["[Alice] hello".into()],
                    },
                    OutboundAction::NostrDm {
                        recipient: alice_nostr,
                        content: "[Alice] hello".into(),
                    },
                ]
            );
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Duplicate drops.
    assert_eq!(
        router.route(&dm, 100_500),
        RouteDecision::Dropped(DropReason::Duplicate)
    );

    // Unrouted sender returns NoRoute without consuming rate limit.
    let stranger = Message::Direct(DirectMessage {
        from: CanonicalId::Meshtastic(0xdead_0001),
        to: CanonicalId::Meshtastic(0x9999_9999),
        text: "stranger".into(),
        origin_net: Network::Meshtastic,
        origin_msg_id: "pkt-stranger".into(),
        rx_time: 101,
    });
    assert_eq!(
        router.route(&stranger, 101_000),
        RouteDecision::Dropped(DropReason::NoRoute)
    );

    // Unidirectional channel check (MtToMc allows MT->MC, drops MC->MT as LoopPrevented).
    let oneway_mc = Message::Text(TextMessage {
        from: None,
        channel: ChannelKey::Index(4),
        text: "blocked reverse".into(),
        origin_net: Network::MeshCore,
        origin_msg_id: "mc-4".into(),
        rx_time: 102,
    });
    assert_eq!(
        router.route(&oneway_mc, 102_000),
        RouteDecision::Dropped(DropReason::LoopPrevented)
    );

    // Oversize text exceeding max_chunks (2) returns FormatError.
    let too_long = Message::Text(TextMessage {
        from: Some(CanonicalId::Meshtastic(alice_mt)),
        channel: ChannelKey::Index(1),
        text: "x".repeat(400),
        origin_net: Network::Meshtastic,
        origin_msg_id: "pkt-long".into(),
        rx_time: 103,
    });
    assert!(matches!(
        router.route(&too_long, 103_000),
        RouteDecision::Dropped(DropReason::FormatError(Error::ChunkLimitExceeded { .. }))
    ));

    // Bidirectional channel forwarding + rate-limit enforcement.
    for i in 0..3 {
        let m = Message::Text(TextMessage {
            from: None,
            channel: ChannelKey::Index(2),
            text: format!("ch {i}"),
            origin_net: Network::MeshCore,
            origin_msg_id: format!("mc-ch-{i}"),
            rx_time: 104 + i,
        });
        assert!(matches!(
            router.route(&m, 104_000 + i),
            RouteDecision::Deliver(_)
        ));
    }
    let fourth = Message::Text(TextMessage {
        from: None,
        channel: ChannelKey::Index(2),
        text: "ch 3".into(),
        origin_net: Network::MeshCore,
        origin_msg_id: "mc-ch-3".into(),
        rx_time: 107,
    });
    assert_eq!(
        router.route(&fourth, 107_000),
        RouteDecision::Dropped(DropReason::RateLimited)
    );
}

#[test]
fn router_handles_kithmoot_room_routes_directions_and_dedup() {
    use intermesh_core::airtime::RateLimiter;
    use intermesh_core::dedup::DedupCache;
    use intermesh_core::model::{DirectMessage, TextMessage};
    use intermesh_core::router::{
        DropReason, KithMootDirection, KithMootRoute, OutboundAction, RouteDecision, Router,
    };

    let mut router = Router::new(
        Vec::new(),
        Vec::new(),
        3,
        DedupCache::new(60, 16),
        RateLimiter::new(10, 20),
    )
    .with_kithmoot_routes(vec![
        KithMootRoute {
            name: "room-ops".into(),
            room_channel: "chat".into(),
            meshtastic_channel: Some(1),
            meshtastic_node: None,
            meshcore_channel: Some(2),
            meshcore_prefix: None,
            direction: KithMootDirection::Both,
            prefix: "[Room] ".into(),
        },
        KithMootRoute {
            name: "radio-only".into(),
            room_channel: "agents".into(),
            meshtastic_channel: None,
            meshtastic_node: Some(0x2000_0002),
            meshcore_channel: None,
            meshcore_prefix: None,
            direction: KithMootDirection::ToKithMoot,
            prefix: "[Field] ".into(),
        },
    ]);

    let from_room = Message::Text(TextMessage {
        from: None,
        channel: ChannelKey::Named("chat".into()),
        text: "Alice: hello room".into(),
        origin_net: Network::KithMoot,
        origin_msg_id: "km-1".into(),
        rx_time: 200,
    });
    assert_eq!(
        router.route(&from_room, 200_000),
        RouteDecision::Deliver(vec![
            OutboundAction::MeshtasticChannel {
                channel: 1,
                chunks: vec!["[Room] Alice: hello room".into()],
            },
            OutboundAction::MeshCoreChannel {
                channel: 2,
                chunks: vec!["[Room] Alice: hello room".into()],
            },
        ])
    );

    assert_eq!(
        router.route(&from_room, 200_500),
        RouteDecision::Dropped(DropReason::Duplicate)
    );

    let from_mt = Message::Text(TextMessage {
        from: Some(CanonicalId::Meshtastic(0x2000_0002)),
        channel: ChannelKey::Index(1),
        text: "field check".into(),
        origin_net: Network::Meshtastic,
        origin_msg_id: "mt-km-1".into(),
        rx_time: 201,
    });
    assert_eq!(
        router.route(&from_mt, 201_000),
        RouteDecision::Deliver(vec![OutboundAction::KithMootSay {
            channel: None,
            text: "[Room] field check".into(),
        }])
    );

    let dm_to_agents = Message::Direct(DirectMessage {
        from: CanonicalId::Meshtastic(0x2000_0002),
        to: CanonicalId::Meshtastic(0x1000_0001),
        text: "status ping".into(),
        origin_net: Network::Meshtastic,
        origin_msg_id: "mt-dm-1".into(),
        rx_time: 202,
    });
    assert_eq!(
        router.route(&dm_to_agents, 202_000),
        RouteDecision::Deliver(vec![OutboundAction::KithMootSay {
            channel: Some("agents".into()),
            text: "[Field] status ping".into(),
        }])
    );

    let blocked = Message::Text(TextMessage {
        from: None,
        channel: ChannelKey::Named("agents".into()),
        text: "should stay in room".into(),
        origin_net: Network::KithMoot,
        origin_msg_id: "km-2".into(),
        rx_time: 203,
    });
    assert_eq!(
        router.route(&blocked, 203_000),
        RouteDecision::Dropped(DropReason::LoopPrevented)
    );
}

#[test]
fn meshtastic_position_and_telemetry_codecs_and_opt_in_translation() {
    // 1. Position decoding (including negative sfixed32 coords) and precision capping.
    let mut pos_buf = Vec::new();
    pb::fixed32(&mut pos_buf, 1, 515_073_509i32 as u32); // 51.5073509
    pb::fixed32(&mut pos_buf, 2, (-1_277_583i32) as u32); // -0.1277583
    pb::uint(&mut pos_buf, 3, 45);
    pb::fixed32(&mut pos_buf, 4, 1_700_000_123);
    pb::uint(&mut pos_buf, 19, 9);

    let pos = parse_position(&pos_buf).unwrap();
    assert_eq!(pos.latitude_i, 515_073_509);
    assert_eq!(pos.longitude_i, -1_277_583);
    assert_eq!(pos.altitude, Some(45));
    assert_eq!(pos.sats_in_view, 9);

    assert_eq!(
        format_position(&pos, 0).as_deref(),
        Some("[pos] 52,0 alt=45m")
    );
    assert_eq!(
        format_position(&pos, 2).as_deref(),
        Some("[pos] 51.51,-0.13 alt=45m")
    );
    assert_eq!(
        format_position(&pos, 9).as_deref(),
        Some("[pos] 51.507351,-0.127758 alt=45m")
    );

    // -0.0 normalization check.
    let mut neg_zero_buf = Vec::new();
    pb::fixed32(&mut neg_zero_buf, 1, (-10_000i32) as u32); // -0.001 -> rounds to 0.00
    pb::fixed32(&mut neg_zero_buf, 2, (-10_000i32) as u32);
    let nz = parse_position(&neg_zero_buf).unwrap();
    assert_eq!(format_position(&nz, 2).as_deref(), Some("[pos] 0.00,0.00"));

    // Unset (0,0) and out-of-range coordinates must yield None.
    assert_eq!(format_position(&parse_position(&[]).unwrap(), 2), None);
    let mut bad_pos = Vec::new();
    pb::fixed32(&mut bad_pos, 1, 950_000_000i32 as u32);
    pb::fixed32(&mut bad_pos, 2, 0);
    assert_eq!(format_position(&parse_position(&bad_pos).unwrap(), 2), None);

    // 2. Telemetry decoding: DeviceMetrics (including >100% USB PWR) + EnvironmentMetrics + NaN safety.
    let mut dm = Vec::new();
    pb::uint(&mut dm, 1, 87);
    pb::fixed32(&mut dm, 2, 4.18f32.to_bits());
    pb::fixed32(&mut dm, 3, 2.5f32.to_bits());
    pb::fixed32(&mut dm, 4, 0.8f32.to_bits());
    let mut tel_dev_buf = Vec::new();
    pb::fixed32(&mut tel_dev_buf, 1, 1_700_000_200);
    pb::bytes(&mut tel_dev_buf, 2, &dm);
    let tel_dev = parse_telemetry(&tel_dev_buf).unwrap();
    assert_eq!(
        format_telemetry(&tel_dev).as_deref(),
        Some("[tel] bat=87% 4.18V ch=2.5% air=0.8%")
    );

    let mut dm_pwr = Vec::new();
    pb::uint(&mut dm_pwr, 1, 101);
    pb::fixed32(&mut dm_pwr, 2, f32::NAN.to_bits());
    let mut tel_pwr_buf = Vec::new();
    pb::bytes(&mut tel_pwr_buf, 2, &dm_pwr);
    assert_eq!(
        format_telemetry(&parse_telemetry(&tel_pwr_buf).unwrap()).as_deref(),
        Some("[tel] bat=PWR")
    );

    let mut em = Vec::new();
    pb::fixed32(&mut em, 1, 21.4f32.to_bits());
    pb::fixed32(&mut em, 2, 54.0f32.to_bits());
    pb::fixed32(&mut em, 3, 1013.2f32.to_bits());
    let mut tel_env_buf = Vec::new();
    pb::bytes(&mut tel_env_buf, 3, &em);
    assert_eq!(
        format_telemetry(&parse_telemetry(&tel_env_buf).unwrap()).as_deref(),
        Some("[env] 21.4C 54% 1013.2hPa")
    );

    // 3. Default translate options drop position and telemetry; opt-in enables both.
    let pos_pkt = MeshPacket {
        from: 0x2000_0002,
        to: BROADCAST,
        channel: 1,
        decoded: Some(DecodedData {
            portnum: PORT_POSITION_APP,
            payload: pos_buf,
            want_response: false,
            reply_id: 0,
        }),
        id: 0x101,
        rx_time: 500,
        hop_limit: 3,
        want_ack: false,
        via_mqtt: false,
    };
    let tel_pkt = MeshPacket {
        from: 0x2000_0002,
        to: 0x1000_0001,
        channel: 0,
        decoded: Some(DecodedData {
            portnum: PORT_TELEMETRY_APP,
            payload: tel_dev_buf,
            want_response: false,
            reply_id: 0,
        }),
        id: 0x102,
        rx_time: 501,
        hop_limit: 3,
        want_ack: false,
        via_mqtt: false,
    };

    let defaults = MeshtasticTranslateOptions::default();
    assert!(!defaults.forward_position);
    assert!(!defaults.forward_telemetry);
    assert_eq!(defaults.position_precision_decimals, 2);
    assert_eq!(
        from_meshtastic_packet(&pos_pkt, 0x1000_0001, &defaults).unwrap(),
        None
    );
    assert_eq!(
        from_meshtastic_packet(&tel_pkt, 0x1000_0001, &defaults).unwrap(),
        None
    );

    let enabled = MeshtasticTranslateOptions {
        ignore_via_mqtt: true,
        forward_position: true,
        position_precision_decimals: 2,
        forward_telemetry: true,
    };
    match from_meshtastic_packet(&pos_pkt, 0x1000_0001, &enabled)
        .unwrap()
        .unwrap()
    {
        Message::Text(tm) => {
            assert_eq!(tm.channel, ChannelKey::Index(1));
            assert_eq!(tm.text, "[pos] 51.51,-0.13 alt=45m");
        }
        other => panic!("unexpected: {other:?}"),
    }
    match from_meshtastic_packet(&tel_pkt, 0x1000_0001, &enabled)
        .unwrap()
        .unwrap()
    {
        Message::Direct(dm) => {
            assert_eq!(dm.text, "[tel] bat=87% 4.18V ch=2.5% air=0.8%");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn router_handles_multi_contact_alias_addressing_and_auth() {
    use intermesh_core::airtime::RateLimiter;
    use intermesh_core::dedup::DedupCache;
    use intermesh_core::model::DirectMessage;
    use intermesh_core::router::{
        parse_alias_address, Contact, DirectRoute, DropReason, OutboundAction, RouteDecision,
        Router,
    };

    assert_eq!(
        parse_alias_address("@alice hello"),
        Some(("alice", "hello"))
    );
    assert_eq!(
        parse_alias_address("@Bob_2:   ping\nthere"),
        Some(("Bob_2", "ping\nthere"))
    );
    assert_eq!(parse_alias_address("@alice   "), None);
    assert_eq!(parse_alias_address("@alice"), None);
    assert_eq!(parse_alias_address("alice hello"), None);

    let alice_mc = [0x22u8; 6];
    let bob_nostr = [0x77u8; 32];
    let op_mt = 0x1000_0010u32;
    let bob_mt = 0x2000_0020u32;

    let mut router = Router::new(
        vec![DirectRoute {
            name: "fallback".into(),
            meshtastic_node: Some(op_mt),
            meshcore_pubkey: None,
            meshcore_prefix: Some([0x99; 6]),
            nostr_pubkey: None,
            prefix: "[Fallback] ".into(),
        }],
        Vec::new(),
        3,
        DedupCache::new(60, 16),
        RateLimiter::new(5, 20),
    )
    .with_contacts(vec![
        Contact {
            alias: "operator".into(),
            meshtastic_node: Some(op_mt),
            meshcore_pubkey: None,
            meshcore_prefix: None,
            nostr_pubkey: None,
            prefix: "[Op] ".into(),
        },
        Contact {
            alias: "alice".into(),
            meshtastic_node: None,
            meshcore_pubkey: None,
            meshcore_prefix: Some(alice_mc),
            nostr_pubkey: None,
            prefix: "[Alice] ".into(),
        },
        Contact {
            alias: "bob".into(),
            meshtastic_node: Some(bob_mt),
            meshcore_pubkey: None,
            meshcore_prefix: None,
            nostr_pubkey: Some(bob_nostr),
            prefix: "[Bob] ".into(),
        },
    ]);

    // Case-insensitive @ALICE: routing from Meshtastic operator -> MeshCore Alice.
    let op_to_alice = Message::Direct(DirectMessage {
        from: CanonicalId::Meshtastic(op_mt),
        to: CanonicalId::Meshtastic(0x1000_0001),
        text: "@ALICE: check battery".into(),
        origin_net: Network::Meshtastic,
        origin_msg_id: "alias-1".into(),
        rx_time: 100,
    });
    assert_eq!(
        router.route(&op_to_alice, 100_000),
        RouteDecision::Deliver(vec![OutboundAction::MeshCoreDm {
            pubkey_prefix: alice_mc,
            chunks: vec!["[Op] check battery".into()],
        }])
    );

    // @bob reply from Alice sends to Bob's Meshtastic AND Nostr endpoints.
    let alice_to_bob = Message::Direct(DirectMessage {
        from: CanonicalId::MeshCorePrefix(alice_mc),
        to: CanonicalId::MeshCorePrefix([0x11; 6]),
        text: "@bob on my way".into(),
        origin_net: Network::MeshCore,
        origin_msg_id: "alias-2".into(),
        rx_time: 101,
    });
    assert_eq!(
        router.route(&alice_to_bob, 101_000),
        RouteDecision::Deliver(vec![
            OutboundAction::MeshtasticDm {
                to: bob_mt,
                chunks: vec!["[Alice] on my way".into()],
            },
            OutboundAction::NostrDm {
                recipient: bob_nostr,
                content: "[Alice] on my way".into(),
            },
        ])
    );

    // Self-addressing single-endpoint contact drops with LoopPrevented (and leaves other endpoints if multi-endpoint).
    let self_dm = Message::Direct(DirectMessage {
        from: CanonicalId::MeshCorePrefix(alice_mc),
        to: CanonicalId::MeshCorePrefix([0x11; 6]),
        text: "@alice mirror test".into(),
        origin_net: Network::MeshCore,
        origin_msg_id: "alias-self".into(),
        rx_time: 102,
    });
    assert_eq!(
        router.route(&self_dm, 102_000),
        RouteDecision::Dropped(DropReason::LoopPrevented)
    );

    // Unknown @alias falls back to normal DirectRoute when sender matches one.
    let unknown_alias = Message::Direct(DirectMessage {
        from: CanonicalId::Meshtastic(op_mt),
        to: CanonicalId::Meshtastic(0x1000_0001),
        text: "@nobody hello".into(),
        origin_net: Network::Meshtastic,
        origin_msg_id: "alias-fallback".into(),
        rx_time: 103,
    });
    assert_eq!(
        router.route(&unknown_alias, 103_000),
        RouteDecision::Deliver(vec![OutboundAction::MeshCoreDm {
            pubkey_prefix: [0x99; 6],
            chunks: vec!["[Fallback] @nobody hello".into()],
        }])
    );

    // Unauthorised stranger attempting @alice is rejected with NoRoute.
    let stranger = Message::Direct(DirectMessage {
        from: CanonicalId::Meshtastic(0xdead_0099),
        to: CanonicalId::Meshtastic(0x1000_0001),
        text: "@alice spoof".into(),
        origin_net: Network::Meshtastic,
        origin_msg_id: "alias-stranger".into(),
        rx_time: 104,
    });
    assert_eq!(
        router.route(&stranger, 104_000),
        RouteDecision::Dropped(DropReason::NoRoute)
    );
}
