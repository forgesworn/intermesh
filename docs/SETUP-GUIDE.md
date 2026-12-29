# intermesh Operator Setup Guide

This guide covers building `intermesh`, preparing Meshtastic and MeshCore radios, running an offline single-host bridge, bridging across the internet via Nostr NIP-17 direct messages, deploying as a background service, and troubleshooting common hardware or configuration issues.

---

## 1. Before you start

### Requirements

- **Rust:** 1.94 or later (to build the static binary from source).
- **OS:** Linux or macOS (`stream.rs` uses Unix `termios` and `ioctl` for serial links).
- **USB cabling:** Use USB data cables, not charge-only leads.
- **Radios:** Dedicated USB-serial or Wi-Fi TCP bridge radios that remain attached to the bridge host.

### Why two radios are needed for Meshtastic <-> MeshCore

Meshtastic and MeshCore use incompatible LoRa radio parameters and packet formats. For example, in the UK and EU, Meshtastic defaults to `EU_868 LongFast` (`869.525 MHz`, `BW 250 kHz`, `SF11`), while MeshCore uses `EU/UK Narrow` (`869.618 MHz`, `BW 62.5 kHz`, `SF8`, `CR8`). A single stock radio cannot receive both modulations simultaneously, so local Meshtastic <-> MeshCore bridging attaches one dedicated Meshtastic radio and one dedicated MeshCore companion radio to the same host.

**Nostr is optional.** If both networks are in the same place and connected to one host, omit `[nostr]` completely and run offline over LoRa with no internet connection.

---

## 2. Install pre-built binaries, Docker, or build from source

### Pre-built tarballs & Debian packages (Linux & macOS)

Release tarballs for `x86_64` and `arm64`, plus native `.deb` packages (`amd64` and `arm64` for Debian, Ubuntu, and Raspberry Pi OS), include `SHA256SUMS.txt` and GitHub build provenance attestations (`scripts/install.sh` verifies the SHA-256 digest before installing into `~/.local/bin`):

```sh
curl -fsSL https://raw.githubusercontent.com/forgesworn/intermesh/main/scripts/install.sh | sh
# or on Debian / Ubuntu / Raspberry Pi OS (with attested release .deb):
sudo dpkg -i intermesh_<version>_arm64.deb
```

### Install from crates.io

```sh
cargo install intermesh --locked
intermesh --version
```

### Build from source

Requires Rust 1.94 or later:

```sh
cargo build --release --locked
./target/release/intermesh --version
```

The release binary is written to `target/release/intermesh`. Or build a container with the bundled `Dockerfile`.

---

## 3. Prepare the radios and serial ports

### Quick discovery and standalone radio probing

Inspect candidate serial ports without opening any device, or probe a single radio directly before writing a config:

```sh
intermesh ports
intermesh probe --meshtastic /dev/cu.usbserial-0001 --json
intermesh probe --meshcore /dev/cu.usbmodem101 --json
```

### Linux serial discovery and permissions

Add the user running `intermesh` to the `dialout` group (and log out and back in for group membership to apply):

```sh
sudo usermod -aG dialout "$USER"
```

Prefer persistent `/dev/serial/by-id/...` paths rather than `/dev/ttyUSB0` or `/dev/ttyACM0`, which can swap after reboots or USB replugs:

```sh
ls -l /dev/serial/by-id/
```

### macOS serial discovery and accessory approval

List connected USB serial devices using `/dev/cu.*` (never `/dev/tty.*`):

```sh
ls /dev/cu.usbserial-* /dev/cu.usbmodem* 2>/dev/null
```

Notes for macOS:

- Apple Silicon Macs prompt **"Allow accessory to connect"** on first insertion of a USB-serial device. Approve the prompt before running `intermesh check`.
- Close any other serial monitor, Python CLI, or web flasher holding the port open before running `intermesh`.
- `intermesh` opens serial ports at `115200` baud, clears `HUPCL`, and asserts `TIOCM_DTR` without toggling RTS so native ESP32-S3 USB-Serial/JTAG boards answer while CP2102 USB-UART bridges avoid resetting.

### Preparing the Meshtastic bridge radio

1. Flash stock Meshtastic firmware and configure the exact region and modem preset matching your handhelds (for example `EU_868` and `LongFast`).
2. Note each handheld's 8-hex-digit node ID (such as `!20000002`) for `[[direct_routes]]`, or configure matching private channel indices (`1..7`) and PSKs for `[[channel_routes]]`.
3. **Meshtastic v2.5+ PKI note:** If you reflash or factory-reset a Meshtastic peer so its public key changes, other Meshtastic nodes may keep the old cached key and fail to decrypt or ACK direct messages. On a peer with stale keys, clear the cached entry (`meshtastic --remove-node !<id>`) and re-exchange NodeInfo.

### Preparing the MeshCore companion radio

1. Flash stock MeshCore USB companion firmware (aligned with `companion-v1.19.0`).
2. Configure the exact regional preset matching your MeshCore handhelds. For **EU/UK (Narrow)**:
   - Frequency: `869.618 MHz` (`869618 kHz`)
   - Bandwidth: `62.5 kHz` (`62500 Hz`)
   - Spreading Factor: `SF8`, Coding Rate: `CR8` (`4/8`)
   - EU 10% duty cycle: `airtime_factor = 9.0`
3. **Heltec V4 external PA safety:** Heltec WiFi LoRa 32 V4 boards include an external FEM/PA. Keep MeshCore `tx_power` at or below `10` (roughly `+22 dBm` at the antenna); do not raise it above `10` unless you have verified regulatory limits and thermal/PA headroom.
4. **Reset after changing radio parameters:** Changing MeshCore LoRa parameters live over USB can leave radio RX timeouts (`ERR_EVENT_STARTRX_TIMEOUT`) until a real hardware reset or power-cycle completes (`esptool --after watchdog-reset` or physical reset/unplug).
5. **MeshCore contact-table requirement for 1:1 DMs:** MeshCore encrypts direct messages against stored peer public keys. Your peer's MeshCore contact must already exist in the companion radio's contact list (from an advert or manual import) before `intermesh` can transmit DMs to that `meshcore_pubkey`. `intermesh check` prints `contacts=N` so you can verify contacts are present.

---

## 4. Mode 1: Offline local bridge (Meshtastic <-> MeshCore, no Nostr)

Use this mode when both networks meet at one Mac, Raspberry Pi, or Linux server.

1. Generate an owner-only starter configuration (or copy `examples/local-mt-mc.toml`):

```sh
intermesh init --mode local --out ~/.config/intermesh/local.toml \
  --mt-serial /dev/cu.usbserial-0001 \
  --mc-serial /dev/cu.usbmodem101
```

(Or copy `examples/local-mt-mc.toml` manually with `chmod 600`.)

2. Edit `~/.config/intermesh/local.toml`:
   - Set `[meshtastic].serial` (or `host = "127.0.0.1:4403"` if using Wi-Fi TCP).
   - Set `[meshcore].serial` (or `host = "192.168.1.50:5000"`).
   - Set `[bridge].state_file` (use an absolute path if running under a system service).
   - Configure `[[direct_routes]]` (1:1 person mappings) and/or `[[channel_routes]]` (private channel mappings with `direction = "both"`, `"mt_to_mc"`, or `"mc_to_mt"`).

3. Run the preflight check:

```sh
./target/release/intermesh check --config ~/.config/intermesh/local.toml
```

Expected passing output looks like:

```text
[PASS] config: valid (/home/user/.config/intermesh/local.toml)
[PASS] state: ready (/var/lib/intermesh/state.json)
[PASS] meshtastic: node !10000001 fw=2.7.26
[PASS] meshcore: name='intermesh-mc' prefix=aabbccddeeff fw=Some(14) ver=v1.19.0-a292187 max_channels=40 contacts=1
```

Notice that `intermesh check` dynamically validates every `channel_routes.meshcore_channel` against `max_channels` reported by `RESP_DEVICE_INFO` (firmware builds vary between 1, 8, and 40 slots).

4. Start the bridge:

```sh
./target/release/intermesh run --config ~/.config/intermesh/local.toml
```

---

## 5. Mode 2: Solo radio <-> Nostr phone app (NIP-17)

Use this mode to reach one radio at home (Meshtastic or MeshCore) from any NIP-17 Nostr client using gift-wrapped direct messages (`kind:1059`).

### Step A: Generate and derive a dedicated sub-identity

Never store your personal root `nsec` on an always-on radio host. Derive a dedicated `intermesh` persona key using `nsec-tree`:

```sh
# 1. Create (or reuse) your root key stored securely offline
./target/release/intermesh keygen --out ~/.config/intermesh/root.nsec

# 2. Derive the bridge child key and optionally print its signed kind-30078 linkage proof
./target/release/intermesh derive \
  --persona intermesh \
  --nsec-file ~/.config/intermesh/root.nsec \
  --out ~/.config/intermesh/bridge.nsec \
  --print-proof
```

Both `keygen` and `derive --out` write files with `0600` permissions. `intermesh` refuses key and state files accessible to group or others.

If `bridge.nsec` is copied onto a separate Raspberry Pi or server, copy **only** `bridge.nsec` (`chmod 600`), not `root.nsec`.

### Step B: Configure the radio host

- Start from `examples/cross-country-nostr.toml` (for Meshtastic <-> Nostr) or `examples/meshcore-nostr.toml` (for MeshCore <-> Nostr).
- Set `nsec_file = "~/.config/intermesh/bridge.nsec"` (or `nsec_env = "INTERMESH_NSEC"`).
- **Important:** When using pre-derived `bridge.nsec`, do **not** set `derive_persona` in `[nostr]`, or `intermesh` will derive a second time and produce a different `npub`. Only set `derive_persona = "intermesh"` (and optionally `publish_linkage_proof = true`) if you supply `root.nsec` directly and want in-memory derivation on startup.
- Configure `relays = ["wss://..."]` explicitly (`intermesh` has zero default relays).
- List your own phone Nostr `nostr_npub` alongside your handheld `meshtastic_node` or `meshcore_pubkey` in `[[direct_routes]]`.

Run `intermesh check --config <file> [--verbose] [--json]` to confirm radio handshakes and WebSocket relay connections pass, run `intermesh run --config <file>`, and inspect rolling airtime or deduplication state read-only with `intermesh status --config <file>`.

---

## 6. Mode 3: Cross-country two-host bridge and KithMoot / Wok integration

Run `intermesh` on Host A (for example UK Meshtastic) and Host B (for example US MeshCore or Meshtastic). Each host needs its own derived bridge key (`bridge_a.nsec` -> `bridge_a_npub` on Host A, `bridge_b.nsec` -> `bridge_b_npub` on Host B):

| Host | Local radio | `[[direct_routes]]` local peer | `[[direct_routes]].nostr_npub` |
|---|---|---|---|
| Host A | Local radio A | Local handheld/contact on Mesh A | `bridge_b_npub` (Host B's bridge) |
| Host B | Local radio B | Local handheld/contact on Mesh B | `bridge_a_npub` (Host A's bridge) |

Requirements for two-host bridging:

- Host A and Host B must share at least one reachable `wss://` relay (or publish `kind:10002` NIP-65 relay lists with `use_nip65 = true`).
- `[[direct_routes]]` on Host A maps Host A's local sender to Host B's bridge `npub`, and Host B maps incoming Nostr DMs from `bridge_a_npub` out onto Mesh B.
- Keep `state_file` configured on both hosts so restarts do not replay recent NIP-59 randomized gift wraps.

---

## 7. Complete TOML configuration reference

All sections strictly reject unknown keys (`deny_unknown_fields`). Leading `~/` in `bridge.state_file` and `nostr.nsec_file` expands against `HOME` (use absolute paths when running under `systemd` or `launchd`).

### `[bridge]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `state_file` | path | `None` (in-memory) | Atomic `0600` JSON file for dedup cache, airtime ledger, and Nostr `last_nostr_since` |
| `max_chunks` | integer | `3` | Allowed range `1..=10`; long messages split with `[i/n] ` prefixes |
| `dedup_ttl_secs` | integer | `172800` | Deduplication TTL (48 hours) |
| `dedup_max_entries` | integer | `2048` | Bounded FIFO/LRU dedup capacity; must be `> 0` |
| `per_source_per_min` | integer | `6` | Sliding 1-minute per-sender limit; must be `> 0` |
| `global_per_min` | integer | `20` | Sliding 1-minute global limit; must be `> 0` |
| `log_format` | string | `"text"` | `"text"` or `"json"` |

### `[meshtastic]` (optional section)

Set **exactly one** of `serial` or `host`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `serial` | string | `None` | Serial device path (115200 baud raw Unix serial) |
| `host` | string | `None` | TCP endpoint such as `"127.0.0.1:4403"` |
| `hop_limit` | integer | `3` | Outbound LoRa hop limit |
| `want_ack` | bool | `true` | Request Meshtastic ACK on outbound packets |
| `ignore_via_mqtt` | bool | `true` | Drop inbound `via_mqtt = true` packets to avoid loops |
| `forward_position` | bool | `false` | Opt-in forwarding for `POSITION_APP` GPS fixes |
| `position_precision_decimals` | integer | `2` | Coordinate rounding (`0..=6`; default `2` ~ 1.1 km for OPSEC) |
| `forward_telemetry` | bool | `false` | Opt-in forwarding for `TELEMETRY_APP` battery, voltage, and environment readings |
| `send_gap_ms` | integer | `2500` | Minimum pacing gap between outbound Meshtastic packets |
| `airtime_cap_ms_per_hour` | integer | `180000` | Rolling 62-minute airtime cap (default 5% for bridge, leaving headroom inside EU 10%) |

### `[meshcore]` (optional section)

Set **exactly one** of `serial` or `host`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `serial` | string | `None` | Serial device path (115200 baud raw Unix serial) |
| `host` | string | `None` | Companion Wi-Fi TCP endpoint such as `"192.168.1.50:5000"` |
| `send_gap_ms` | integer | `1500` | Minimum pacing gap between outbound MeshCore transmissions |
| `airtime_cap_ms_per_hour` | integer | `180000` | Rolling 62-minute EU 868 airtime cap (SF8 / BW 62.5 / CR 4:8) |
| `app_name` | string | `"intermesh"` | Non-empty application name sent in `CMD_APP_START` |

### `[nostr]` (optional section)

Set **exactly one** of `nsec_file` or `nsec_env`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `nsec_env` | string | `None` | Environment variable name holding `nsec1...` |
| `nsec_file` | path | `None` | Owner-only (`0600`) file holding `nsec1...` |
| `relays` | array | `[]` | Must contain at least one `wss://` relay (or `ws://` if `allow_insecure_ws = true`) |
| `allow_insecure_ws` | bool | `false` | Permit plain `ws://` (use only for local/test relays) |
| `derive_persona` | string | `None` | Optional `nsec-tree` persona name if supplying root `nsec` directly |
| `publish_linkage_proof` | bool | `false` | Publish kind `30078` full proof on startup (requires `derive_persona`) |
| `use_nip65` | bool | `true` | Subscribe to `kind:10002` relay lists for routed `nostr_npub` peers |
| `publish_retries` | integer | `3` | Retry count when publishing NIP-17 gift wraps (`>= 1`) |
| `since_lookback_secs` | integer | `300` | Minimum lookback floor is 48 hours (`172800` s) to cover NIP-59 wrap jitter |

### `[[contacts]]`, `[[direct_routes]]`, and `[[channel_routes]]`

At least one route entry across `[[direct_routes]]`, `[[channel_routes]]`, `[[kithmoot_routes]]`, or two `[[contacts]]` entries is required.

- `[[contacts]]`: multi-contact `@alias` addressing across endpoints (`alias` matching `[A-Za-z0-9_-]{1,32}`, plus one or more of `meshtastic_node`, `meshcore_pubkey`, `nostr_npub`, and optional sender `prefix`). Any authorised peer messaging `@<alias> <text>` or `@<alias>: <text>` routes directly to that contact without broadcasting to unrelated peers. See [examples/multi-contact-aliases.toml](../examples/multi-contact-aliases.toml).
- `[[direct_routes]]`: `name` (required), plus **at least two** of `meshtastic_node` (`"!deadbeef"`), `meshcore_pubkey` (12 or 64 lowercase hex chars), and `nostr_npub` (`"npub1..."`), plus optional `prefix` (defaults to `"[<name>] "`).
- `[[channel_routes]]`: `name`, `meshtastic_channel` (`u32`), `meshcore_channel` (`u8`, checked `< max_channels` by `intermesh check`), optional `direction` (`"both"`, `"mt_to_mc"`, or `"mc_to_mt"`), and optional `prefix`. Requires both `[meshtastic]` and `[meshcore]`.

---

## 8. Running as a background service

Service managers often run without a user shell `HOME`, so configure absolute paths in both `state_file` and `nsec_file`.

### Linux (`systemd`)

```sh
sudo install -m 0755 target/release/intermesh /usr/local/bin/intermesh
sudo useradd --system --user-group --groups dialout --no-create-home intermesh
sudo mkdir -p /etc/intermesh /var/lib/intermesh
sudo cp examples/local-mt-mc.toml /etc/intermesh/config.toml
sudo chown -R intermesh:intermesh /etc/intermesh /var/lib/intermesh
sudo chmod 0700 /etc/intermesh /var/lib/intermesh
sudo chmod 0600 /etc/intermesh/config.toml
sudo cp deploy/intermesh.service /etc/systemd/system/intermesh.service
sudo systemctl daemon-reload
sudo systemctl enable --now intermesh
journalctl -u intermesh -f
```

### macOS (`launchd`)

1. Edit `deploy/dev.forgesworn.intermesh.plist` so `/usr/local/bin/intermesh` and `/usr/local/etc/intermesh/config.toml` point to your installed binary and config with absolute paths.
2. Copy to `~/Library/LaunchAgents/dev.forgesworn.intermesh.plist`, set `chmod 600` on your config, key, and state paths, and start it:

```sh
cp deploy/dev.forgesworn.intermesh.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/dev.forgesworn.intermesh.plist
tail -f /tmp/intermesh.out.log /tmp/intermesh.err.log
```

---

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `check` fails: serial permission denied (Linux) | User missing `dialout` group or udev lock | `sudo usermod -aG dialout "$USER"` and log back in; check `dialout` in `systemd` unit |
| `check` fails: serial timeout on ESP32-S3 / Heltec V4 | Board awaiting DTR or stale USB-CDC state, or another tool holds port | Close other serial apps; on macOS approve USB accessory popup; hardware-reset board (`esptool --after watchdog-reset`) |
| `meshcore` logs `ERR_EVENT_STARTRX_TIMEOUT` or misses RX after setting radio preset | Radio params changed without full MCU reset | Hardware-reset or power-cycle the MeshCore board after radio preset changes |
| `check` fails: `too open; run chmod 600` | `nsec_file` or `state_file` readable by group/others | Run `chmod 600 <file>` |
| Service fails to find `~/.config/...` | `HOME` unset in `systemd`/`launchd` environment | Use absolute paths in `config.toml` for service deployments |
| `check` fails: `meshcore_channel X ... max_channels=Y` | Configured MeshCore slot exceeds firmware `MAX_GROUP_CHANNELS` | Use a channel index `< max_channels` or flash matching slot capacity |
| `meshcore_dm_error` or `NoRoute` on outbound MC DM | Target prefix missing from companion contact table or wrong prefix | Exchange adverts so `intermesh check` sees `contacts>=1`, matching 12-hex prefix |
| Meshtastic peer drops or fails to ACK DMs | Peer radio flashed/reset and sender holds stale PKI pubkey | Run `meshtastic --remove-node !<id>` on sender and broadcast NodeInfo |
| Nostr `nostr_publish_failed` | Relay rejects `kind:1059`, offline, or TLS/URL invalid | Verify relay supports NIP-17/NIP-59 (`wss://`), check `intermesh check` relay output |
| `meshtastic_airtime_cap` or `meshcore_airtime_cap` | Rolling 62-minute EU 868 cap (`180000` ms default) reached | Wait for rolling window expiry or adjust `airtime_cap_ms_per_hour` within legal limits |

---

## 10. Security, privacy, and verification boundaries

- **LoRa RF is broadcast:** Any receiver in range can observe transmissions and estimate transmitter direction. Native MeshCore channel messages (`RESP_CHANNEL_MSG*`) also carry no authenticated sender key on the wire (`from: None`).
- **Plaintext boundary on the bridge host:** The host running `intermesh` decrypts incoming NIP-17 gift wraps and writes text to local radio streams (and vice versa). Protect the bridge host accordingly.
- **Nostr hop privacy and NIP-42:** Internet hops use NIP-44 v2 encryption inside NIP-17 gift wraps (`kind:1059`). Only enable `allow_nip42_auth = true` for private relays you trust (such as your own **Wok** relay). For ForgeSworn KithMoot room bridging, see [docs/FORGESWORN-ECOSYSTEM.md](FORGESWORN-ECOSYSTEM.md).
- **TOML `[nostr]` `allow_nip42_auth` and `[kithmoot]` / `[[kithmoot_routes]]`:** See [examples/wok-private-relay.toml](../examples/wok-private-relay.toml), [examples/kithmoot-room-bridge.toml](../examples/kithmoot-room-bridge.toml), and `llms-full.txt` for all fields.
- **Verification scope (`v0.3.1`):** Automated unit, vector, doc-test, robustness (`robustness.rs`), and E2E suites cover codecs (including clean-room `Position` and `Telemetry` decoders), multi-contact `@alias` routing, airtime/dedup state, `SIGTERM`, `Wok` NIP-42 `AUTH`, `KithMoot` `stdio` bridging, and mock-radio/NIP-01 sessions across Linux and macOS. Physical hardware bench runs verified live 4-radio offline Mode 1 bidirectional LoRa bridging (`EU_868 LongFast` + MeshCore `Heltec V4 OLED` `v1.19.0` `EU/UK Narrow`) including `[[contacts]]` `@alias` bidirectional routing, `PORT_TELEMETRY_APP`, synthetic 2-decimal `PORT_POSITION_APP`, `intermesh check` contact warnings, `status --json` dedup/airtime, and clean `SIGTERM` state flush, as well as cross-host NIP-17/44 bridging with restart deduplication. Linux `.deb` packages and release tarballs target `glibc 2.36` and are container-tested with `dpkg -i` on Debian 12 Bookworm and Debian 13 Trixie (`amd64` and `arm64`).
