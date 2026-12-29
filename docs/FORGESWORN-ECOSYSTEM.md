# ForgeSworn Ecosystem Integration

`intermesh` focuses on **LoRa radio bridging** (Meshtastic and MeshCore) and **sovereign Nostr DMs** (`NIP-17`, `NIP-44` v2, `NIP-65`, `NIP-78`). Rather than rebuilding private rooms, relay storage, deterministic key trees, or mobile BLE mesh inside one monolith, `intermesh` connects cleanly into existing ForgeSworn components.

---

## 1. KithMoot private rooms (`[kithmoot]` + `[[kithmoot_routes]]`)

[KithMoot](https://github.com/forgesworn/kithmoot) provides end-to-end encrypted Nostr rooms with chat, files, WebRTC calls, and headless `RoomAgent` participation (`kithmoot-agent --brain stdio`).

`intermesh` spawns `kithmoot-agent` directly as a structured JSON-lines child process (no shell invocation):

- Reads `type = "ready"` (`self_participant` echo suppression), `type = "chat"`, and `type = "channel"` events from `stdout`.
- Writes `{"op":"say","text":"..."}` (or with `"channel"`) to `stdin` with configurable `send_gap_ms` pacing.
- Sends `{"op":"leave"}` cleanly before flushing `state.json` on `SIGINT` / `SIGTERM`.
- Injects `KITHMOOT_LINK` from an owner-only (`0600`) file (`link_file`) or `link_env` so room invite links never appear inline in TOML.

See [examples/kithmoot-room-bridge.toml](../examples/kithmoot-room-bridge.toml) for a working configuration mapping `room_channel = "chat"` to Meshtastic or MeshCore targets.

### KithMoot Keeper `--nudge` alerts over LoRa

A KithMoot room keeper started with `--nudge` notifies away members via NIP-17 gift-wrapped DMs (`kind:1059`). If you configure `[nostr]` with the same derived persona you use in KithMoot (or point `intermesh` at that identity and relay list), room nudge alerts arrive directly on your handheld Meshtastic or MeshCore radio when you step away from your screen.

---

## 2. ForgeSworn `Wok` and `forgesworn-node` private relays (`allow_nip42_auth`)

[Wok](https://github.com/forgesworn/wok) (`forgesworn-node`) offers sheltered Nostr relay doors that require **NIP-42 `AUTH`** (`kind:22242`) on connect and reject unauthenticated subscriptions with `auth-required`.

Set `allow_nip42_auth = true` inside `[nostr]` **only** when connecting to private relays you control or trust (it remains `false` by default so untrusted public relays cannot probe your bridge identity). When enabled:

1. `intermesh check` verifies both WebSocket connectivity and NIP-42 authentication acceptance.
2. `intermesh run` responds to `["AUTH", challenge]`, logs `nostr_nip42_authenticated`, and immediately activates `intermesh-dm` (and optional NIP-65) subscriptions.

See [examples/wok-private-relay.toml](../examples/wok-private-relay.toml).

---

## 3. Deterministic persona keys (`nsec-tree`)

`intermesh` implements `nsec-tree` Protocol v1.2 parity (`v1.6.0` stable + `v1.7.0-alpha.2` frozen vectors) in [intermesh-nostr](../crates/intermesh-nostr/src/identity.rs) alongside the TypeScript ([nsec-tree](https://github.com/forgesworn/nsec-tree)), CLI ([nsec-tree-cli](https://github.com/forgesworn/nsec-tree-cli)), and Python ([nsec-tree-py](https://github.com/forgesworn/nsec-tree-py)) packages:

- Identical root secret + persona (`"intermesh"`) + index (`0`) yields the exact same `npub` and `nsec` across Rust, TypeScript, Python, and CLI tools.
- Optional NIP-78 (`kind:30078`) full linkage proofs let peers cryptographically verify that your unattended radio bridge belongs to your main identity while keeping the root key offline.

---

## 4. Relationship to `mesh-kit` and `mesh-nostr-kit`

| Project | Physical layer / runtime | Encryption / session | Primary role |
|---|---|---|---|
| `mesh-kit` + `capacitor-mesh-ble` | Phone BLE / LAN (`TypeScript`) | `Noise_XX_25519_ChaChaPoly_SHA256` | Encrypted offline peer-to-peer phone/app frames (`SimMesh` + store-and-forward) |
| `mesh-nostr-kit` | Nostr relays (`TypeScript`) | AES-256-GCM room sealing | Nostr relay transport adapter for opaque `mesh-kit` frames |
| `intermesh` | USB serial / TCP LoRa (`Rust`) | Meshtastic PKI / MeshCore keys / NIP-44 + NIP-17 | Hardware radio bridge connecting stock Meshtastic and MeshCore radios to Nostr and KithMoot |

Together they cover both halves of off-grid messaging without overlap: `mesh-kit` connects phones directly over BLE with zero extra hardware, while `intermesh` bridges dedicated sub-GHz LoRa radios, Nostr `npub` DMs, Wok sheltered relays, and KithMoot rooms.
