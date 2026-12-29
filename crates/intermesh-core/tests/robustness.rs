use intermesh_core::airtime::{meshcore_charged_ms, meshtastic_charged_ms, AirtimeLedger};
use intermesh_core::chunk::chunk_text;
use intermesh_core::dedup::DedupCache;
use intermesh_core::model::Network;
use intermesh_core::wire::meshcore::{self, parse_response, Deframer as McDeframer};
use intermesh_core::wire::meshtastic::{
    self, parse_from_radio, parse_position, parse_telemetry, Deframer as MtDeframer,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next() & 0xff) as u8);
        }
        out
    }
}

#[test]
fn robustness_wire_parsers_and_deframers_never_panic_on_fuzzed_inputs() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut mt_deframer = MtDeframer::default();
    let mut mc_deframer = McDeframer::default();

    for i in 0..1200 {
        let len = (rng.next() as usize) % 260;
        let sample = rng.bytes(len);

        // Direct packet parsers must only yield Ok or clean Err, never panic.
        let _ = parse_from_radio(&sample);
        let _ = parse_position(&sample);
        let _ = parse_telemetry(&sample);
        let _ = parse_response(&sample);

        // Feed arbitrary noise and partial headers through stream deframers.
        for frame in mt_deframer.push(&sample) {
            assert!(frame.len() <= meshtastic::MAX_FRAME);
            let _ = parse_from_radio(&frame);
        }
        for frame in mc_deframer.push(&sample) {
            assert!(frame.len() <= meshcore::MAX_FRAME);
            let _ = parse_response(&frame);
        }

        // Occasionally inject valid headers with random payloads.
        if i % 10 == 0 && len > 0 {
            let mut noisy_mt = vec![0x94, 0xc3, (len >> 8) as u8, (len & 0xff) as u8];
            noisy_mt.extend_from_slice(&sample);
            for frame in mt_deframer.push(&noisy_mt) {
                let _ = parse_from_radio(&frame);
            }

            let mut noisy_mc = vec![b'>', (len & 0xff) as u8, (len >> 8) as u8];
            noisy_mc.extend_from_slice(&sample);
            for frame in mc_deframer.push(&noisy_mc) {
                let _ = parse_response(&frame);
            }
        }
    }
}

#[test]
fn robustness_chunking_dedup_and_airtime_preserve_bounds() {
    let mut rng = Rng(0x517c_c1b7_2722_0a95);
    let palette = ["a", " ", "é", "🦀", "中", "\n"];

    for _ in 0..400 {
        let count = 1 + (rng.next() as usize % 40);
        let mut s = String::new();
        for _ in 0..count {
            s.push_str(palette[rng.next() as usize % palette.len()]);
        }
        let max_bytes = 6 + (rng.next() as usize % 80);
        let max_chunks = 1 + (rng.next() as usize % 10);
        if let Ok(chunks) = chunk_text(&s, max_bytes, max_chunks) {
            assert!(!chunks.is_empty());
            assert!(chunks.len() <= max_chunks);
            for c in chunks {
                assert!(c.len() <= max_bytes);
                assert!(!c.is_empty());
            }
        }
    }

    let mut dedup = DedupCache::new(60, 16);
    let mut ledger = AirtimeLedger::default();
    let mut ts_secs = 1_000_000u64;
    let mut ts_ms = 1_000_000_000u64;

    for i in 0..300 {
        if i % 3 == 0 {
            ts_secs = ts_secs.saturating_sub(5);
            ts_ms = ts_ms.saturating_sub(1_000);
        } else {
            ts_secs += 3;
            ts_ms += 4_000;
        }
        let net = match i % 4 {
            0 => Network::Meshtastic,
            1 => Network::MeshCore,
            2 => Network::Nostr,
            _ => Network::KithMoot,
        };
        let _ = dedup.check_and_insert(net, &format!("msg-{}", i % 32), ts_secs);
        assert!(dedup.len() <= 16);

        let ms = if i % 2 == 0 {
            meshtastic_charged_ms((rng.next() as usize) % 233)
        } else {
            meshcore_charged_ms((rng.next() as usize) % 160)
        };
        let _ = ledger.reserve(ts_ms, ms, 180_000);
        assert!(ledger.used_ms(ts_ms) <= 180_000);
    }
}
