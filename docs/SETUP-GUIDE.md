# intermesh Setup Guide

This guide covers building `intermesh`, bridging a local Meshtastic and MeshCore pair on one host, and connecting two distant meshes over Nostr NIP-17 direct messages.

## 1. Build the static binary

Requires Rust 1.94 or later:

```sh
cargo build --release --locked
```

The compiled binary is written to `target/release/intermesh`.

## 2. Mode 1: Local Meshtastic and MeshCore bridge (no internet)

1. Flash or configure a dedicated Meshtastic radio (serial or TCP API) and a dedicated MeshCore companion radio (USB serial or Wi-Fi TCP).
2. Copy `examples/local-mt-mc.toml` to `/etc/intermesh/config.toml` (Linux) or `~/.config/intermesh/config.toml` (macOS).
3. Update the `serial` (or `host`) fields, your handheld's Meshtastic node ID (`!xxxxxxxx`), your MeshCore contact key/prefix, and any private channel indices (`0` to `max_channels - 1` on MeshCore, verified by `intermesh check`).
4. Run the built-in preflight check before starting the daemon:

```sh
intermesh check --config config.toml
```

This checks configuration syntax, state-file permissions, serial path access, radio handshakes, and firmware metadata. On Linux, if serial access fails, add your user to the `dialout` group (`sudo usermod -aG dialout "$USER"`).

5. Start the bridge:

```sh
intermesh run --config config.toml
```

## 3. Mode 2: Cross-country over Nostr (NIP-17 + nsec-tree)

Each side runs one host with its local radio and a Nostr relay connection. No MQTT broker or port forwarding is needed.

### Step A: Prepare a dedicated bridge sub-identity

Never place your root Nostr key directly on an always-on radio box. Derive a dedicated `intermesh` persona from your root `nsec` (or create a dedicated key):

```sh
# Optional: create a fresh key if you do not have one
intermesh keygen --out ~/.config/intermesh/root.nsec

# Derive the intermesh persona and print a signed kind-30078 linkage proof
intermesh derive \
  --persona intermesh \
  --nsec-file ~/.config/intermesh/root.nsec \
  --out ~/.config/intermesh/bridge.nsec \
  --print-proof
```

Keep key files owner-only (`chmod 600`). `intermesh` refuses key and state files that are readable by group or others.

### Step B: Configure both sides

- **Your host:** use `examples/cross-country-nostr.toml`, pointing `[nostr]` at your chosen `wss://` relays and listing your friend's `nostr_npub` alongside your local radio node/key.
- **Your friend's side (two options):**
  - **Nostr app only:** your friend opens any NIP-17 Nostr client (no `intermesh` binary needed) and sends a direct message to your bridge `npub`.
  - **Radio bridge:** your friend runs `intermesh` on a Linux box, Raspberry Pi, or Mac with their MeshCore (or Meshtastic) radio attached, listing your bridge `npub` in `[[direct_routes]]`.

If you supply the derived `bridge.nsec` directly in `nsec_file`, omit `derive_persona` so the key is not derived twice. If you supply a root `nsec` with `derive_persona = "intermesh"` and `publish_linkage_proof = true`, `intermesh` derives the child key in memory, zeroises the root secret, and publishes the kind `30078` proof on startup.

## 4. Running as a service

- **Linux (systemd):** install the binary to `/usr/local/bin/intermesh`, place your config at `/etc/intermesh/config.toml` (`chmod 600`), and install `deploy/intermesh.service`:

```sh
sudo cp deploy/intermesh.service /etc/systemd/system/intermesh.service
sudo systemctl daemon-reload
sudo systemctl enable --now intermesh
```

- **macOS (launchd):** copy `deploy/dev.forgesworn.intermesh.plist` to `~/Library/LaunchAgents/`, replace the placeholder config path, and load it with `launchctl load ~/Library/LaunchAgents/dev.forgesworn.intermesh.plist`.

## 5. Honest security and privacy boundaries

- **LoRa RF is broadcast:** anyone in radio range can detect transmissions and estimate rough direction. Native Meshtastic and MeshCore channel senders are not end-to-end cryptographically authenticated across the bridge.
- **Bridge host sees plaintext between transports:** the host running `intermesh` decrypts incoming NIP-17 wraps and passes text to the local radio (and vice versa).
- **Internet hop privacy:** Nostr traffic is NIP-44 encrypted inside NIP-17 gift wraps (`kind:1059`). Use relays you trust and rotate/revoke derived sub-identities if an always-on host is compromised.
- **Duty-cycle pacing:** default `airtime_cap_ms_per_hour` (`180000` ms) keeps bridge traffic under half of the EU 868 MHz 10% duty-cycle budget, and `state_file` persists reservations and deduplication IDs across restarts so power cuts do not replay loops.
