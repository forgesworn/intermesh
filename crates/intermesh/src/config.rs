#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Deserialize;
use zeroize::Zeroizing;

use intermesh_core::airtime::DEFAULT_CAP_MS_PER_HOUR;
use intermesh_core::model::CanonicalId;
use intermesh_core::router::{
    ChannelRoute, Contact, DirectRoute, Direction, KithMootDirection, KithMootRoute,
};
use intermesh_core::wire::nostr::{decode_npub, encode_npub};
use intermesh_nostr::event::{is_allowed_relay_url, sign_event, NostrEvent};
use intermesh_nostr::identity::{
    create_full_proof, decode_nsec, pubkey_from_secret, to_nip78_unsigned_event, NsecTreeRoot,
};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub bridge: BridgeConfig,
    pub meshtastic: Option<MeshtasticConfig>,
    pub meshcore: Option<MeshcoreConfig>,
    pub nostr: Option<NostrConfig>,
    pub kithmoot: Option<KithMootConfig>,
    pub contacts: Vec<ContactConfig>,
    pub direct_routes: Vec<DirectRouteConfig>,
    pub channel_routes: Vec<ChannelRouteConfig>,
    pub kithmoot_routes: Vec<KithMootRouteConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BridgeConfig {
    pub state_file: Option<PathBuf>,
    pub max_chunks: usize,
    pub dedup_ttl_secs: u64,
    pub dedup_max_entries: usize,
    pub per_source_per_min: usize,
    pub global_per_min: usize,
    pub log_format: LogFormat,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            state_file: None,
            max_chunks: 3,
            dedup_ttl_secs: 172_800,
            dedup_max_entries: 2048,
            per_source_per_min: 6,
            global_per_min: 20,
            log_format: LogFormat::Text,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MeshtasticConfig {
    pub serial: Option<String>,
    pub host: Option<String>,
    pub hop_limit: u32,
    pub want_ack: bool,
    pub ignore_via_mqtt: bool,
    pub send_gap_ms: u64,
    pub airtime_cap_ms_per_hour: u64,
    pub forward_position: bool,
    pub position_precision_decimals: u8,
    pub forward_telemetry: bool,
}

impl Default for MeshtasticConfig {
    fn default() -> Self {
        Self {
            serial: None,
            host: None,
            hop_limit: 3,
            want_ack: true,
            ignore_via_mqtt: true,
            send_gap_ms: 2500,
            airtime_cap_ms_per_hour: DEFAULT_CAP_MS_PER_HOUR,
            forward_position: false,
            position_precision_decimals: 2,
            forward_telemetry: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MeshcoreConfig {
    pub serial: Option<String>,
    pub host: Option<String>,
    pub send_gap_ms: u64,
    pub airtime_cap_ms_per_hour: u64,
    pub app_name: String,
}

impl Default for MeshcoreConfig {
    fn default() -> Self {
        Self {
            serial: None,
            host: None,
            send_gap_ms: 1500,
            airtime_cap_ms_per_hour: DEFAULT_CAP_MS_PER_HOUR,
            app_name: "intermesh".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NostrConfig {
    pub nsec_env: Option<String>,
    pub nsec_file: Option<PathBuf>,
    pub relays: Vec<String>,
    pub allow_insecure_ws: bool,
    pub allow_nip42_auth: bool,
    pub derive_persona: Option<String>,
    pub publish_linkage_proof: bool,
    pub use_nip65: bool,
    pub publish_retries: usize,
    pub since_lookback_secs: u64,
}

impl Default for NostrConfig {
    fn default() -> Self {
        Self {
            nsec_env: None,
            nsec_file: None,
            relays: Vec::new(),
            allow_insecure_ws: false,
            allow_nip42_auth: false,
            derive_persona: None,
            publish_linkage_proof: false,
            use_nip65: true,
            publish_retries: 3,
            since_lookback_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KithMootConfig {
    pub command: Vec<String>,
    pub link_env: Option<String>,
    pub link_file: Option<PathBuf>,
    pub workdir: Option<PathBuf>,
    pub send_gap_ms: u64,
}

impl Default for KithMootConfig {
    fn default() -> Self {
        Self {
            command: Vec::new(),
            link_env: None,
            link_file: None,
            workdir: None,
            send_gap_ms: 500,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KithMootDirectionConfig {
    #[default]
    Both,
    ToKithmoot,
    FromKithmoot,
}

impl From<KithMootDirectionConfig> for KithMootDirection {
    fn from(d: KithMootDirectionConfig) -> Self {
        match d {
            KithMootDirectionConfig::Both => KithMootDirection::Both,
            KithMootDirectionConfig::ToKithmoot => KithMootDirection::ToKithMoot,
            KithMootDirectionConfig::FromKithmoot => KithMootDirection::FromKithMoot,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KithMootRouteConfig {
    pub name: String,
    #[serde(default = "default_kithmoot_channel")]
    pub room_channel: String,
    pub meshtastic_channel: Option<u32>,
    pub meshtastic_node: Option<String>,
    pub meshcore_channel: Option<u8>,
    pub meshcore_pubkey: Option<String>,
    #[serde(default)]
    pub direction: KithMootDirectionConfig,
    pub prefix: Option<String>,
}

fn default_kithmoot_channel() -> String {
    "chat".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactConfig {
    pub alias: String,
    pub meshtastic_node: Option<String>,
    pub meshcore_pubkey: Option<String>,
    pub nostr_npub: Option<String>,
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectRouteConfig {
    pub name: String,
    pub meshtastic_node: Option<String>,
    pub meshcore_pubkey: Option<String>,
    pub nostr_npub: Option<String>,
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DirectionConfig {
    #[default]
    Both,
    MtToMc,
    McToMt,
}

impl From<DirectionConfig> for Direction {
    fn from(d: DirectionConfig) -> Self {
        match d {
            DirectionConfig::Both => Direction::Both,
            DirectionConfig::MtToMc => Direction::MtToMc,
            DirectionConfig::McToMt => Direction::McToMt,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelRouteConfig {
    pub name: String,
    pub meshtastic_channel: u32,
    pub meshcore_channel: u8,
    #[serde(default)]
    pub direction: DirectionConfig,
    pub prefix: Option<String>,
}

/// Loaded Nostr signing material and optional NIP-78 linkage proof.
pub struct LoadedNostrIdentity {
    pub secret_key: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
    pub npub: String,
    pub linkage_proof_event: Option<NostrEvent>,
}

impl Config {
    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        let mut cfg: Self = toml::from_str(s).map_err(|e| format!("invalid TOML config: {e}"))?;
        cfg.normalize_paths();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn normalize_paths(&mut self) {
        if let Some(ref mut path) = self.bridge.state_file {
            *path = expand_tilde(path);
        }
        if let Some(ref mut nostr) = self.nostr {
            if let Some(ref mut path) = nostr.nsec_file {
                *path = expand_tilde(path);
            }
        }
        if let Some(ref mut km) = self.kithmoot {
            if let Some(ref mut path) = km.link_file {
                *path = expand_tilde(path);
            }
            if let Some(ref mut path) = km.workdir {
                *path = expand_tilde(path);
            }
        }
    }

    pub fn load_file(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        Self::from_toml_str(&text)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.meshtastic.is_none()
            && self.meshcore.is_none()
            && self.nostr.is_none()
            && self.kithmoot.is_none()
        {
            return Err(
                "at least one transport ([meshtastic], [meshcore], [nostr], or [kithmoot]) must be configured"
                    .into(),
            );
        }
        if self.bridge.max_chunks == 0 || self.bridge.max_chunks > 10 {
            return Err("bridge.max_chunks must be between 1 and 10".into());
        }
        if self.bridge.dedup_max_entries == 0 {
            return Err("bridge.dedup_max_entries must be greater than 0".into());
        }
        if self.bridge.per_source_per_min == 0 || self.bridge.global_per_min == 0 {
            return Err("bridge rate limits must be greater than 0".into());
        }

        if let Some(mt) = &self.meshtastic {
            validate_link_endpoint("meshtastic", mt.serial.as_deref(), mt.host.as_deref())?;
            if mt.airtime_cap_ms_per_hour == 0 {
                return Err("meshtastic.airtime_cap_ms_per_hour must be greater than 0".into());
            }
            if mt.position_precision_decimals > 6 {
                return Err(
                    "meshtastic.position_precision_decimals must be between 0 and 6".into(),
                );
            }
        }
        if let Some(mc) = &self.meshcore {
            validate_link_endpoint("meshcore", mc.serial.as_deref(), mc.host.as_deref())?;
            if mc.airtime_cap_ms_per_hour == 0 {
                return Err("meshcore.airtime_cap_ms_per_hour must be greater than 0".into());
            }
            if mc.app_name.trim().is_empty() {
                return Err("meshcore.app_name must not be empty".into());
            }
        }
        if let Some(nostr) = &self.nostr {
            if nostr.relays.is_empty() {
                return Err(
                    "nostr.relays must list at least one relay URL (no default relays)".into(),
                );
            }
            for relay in &nostr.relays {
                if !is_allowed_relay_url(relay, nostr.allow_insecure_ws) {
                    return Err(format!(
                        "nostr relay '{relay}' rejected (expected wss://, or ws:// with allow_insecure_ws = true)"
                    ));
                }
            }
            match (&nostr.nsec_env, &nostr.nsec_file) {
                (Some(var), None) => {
                    if var.trim().is_empty() {
                        return Err("nostr.nsec_env must not be empty".into());
                    }
                }
                (None, Some(path)) => {
                    check_owner_only_file(path, "nostr.nsec_file")?;
                }
                _ => {
                    return Err("nostr requires exactly one of nsec_env or nsec_file".into());
                }
            }
            if nostr.publish_linkage_proof && nostr.derive_persona.is_none() {
                return Err(
                    "nostr.publish_linkage_proof requires nostr.derive_persona to be set".into(),
                );
            }
            if nostr.publish_retries == 0 {
                return Err("nostr.publish_retries must be at least 1".into());
            }
        }

        if let Some(km) = &self.kithmoot {
            if km.command.is_empty() || km.command[0].trim().is_empty() {
                return Err("kithmoot.command must list an executable and arguments".into());
            }
            match (&km.link_env, &km.link_file) {
                (Some(var), None) if var.trim().is_empty() => {
                    return Err("kithmoot.link_env must not be empty".into());
                }
                (None, Some(path)) => {
                    check_owner_only_file(path, "kithmoot.link_file")?;
                }
                (Some(_), Some(_)) => {
                    return Err("kithmoot accepts at most one of link_env or link_file".into());
                }
                _ => {}
            }
        }

        let contacts = self.build_contacts()?;
        if self.direct_routes.is_empty()
            && self.channel_routes.is_empty()
            && self.kithmoot_routes.is_empty()
            && contacts.len() < 2
        {
            return Err(
                "at least one route ([[direct_routes]], [[channel_routes]], [[kithmoot_routes]]) or two [[contacts]] entries are required"
                    .into(),
            );
        }

        let _ = self.build_routes()?;
        let _ = self.build_kithmoot_routes()?;
        Ok(())
    }

    pub fn build_contacts(&self) -> Result<Vec<Contact>, String> {
        let mut seen = HashSet::with_capacity(self.contacts.len());
        let mut contacts = Vec::with_capacity(self.contacts.len());
        for c in &self.contacts {
            let alias_bytes = c.alias.as_bytes();
            if c.alias.is_empty()
                || alias_bytes.len() > 32
                || !alias_bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            {
                return Err(format!(
                    "contact alias '{}' must be 1..=32 ASCII characters matching [A-Za-z0-9_-]",
                    c.alias
                ));
            }
            if !seen.insert(c.alias.to_ascii_lowercase()) {
                return Err(format!("duplicate contact alias '{}'", c.alias));
            }
            let mt_node = match &c.meshtastic_node {
                Some(raw) => {
                    if self.meshtastic.is_none() {
                        return Err(format!(
                            "contact '{}' names meshtastic_node without [meshtastic]",
                            c.alias
                        ));
                    }
                    Some(parse_meshtastic_node(raw)?)
                }
                None => None,
            };
            let (mc_full, mc_prefix) = match &c.meshcore_pubkey {
                Some(raw) => {
                    if self.meshcore.is_none() {
                        return Err(format!(
                            "contact '{}' names meshcore_pubkey without [meshcore]",
                            c.alias
                        ));
                    }
                    parse_meshcore_key(raw)?
                }
                None => (None, None),
            };
            let nostr_pk = match &c.nostr_npub {
                Some(raw) => {
                    if self.nostr.is_none() {
                        return Err(format!(
                            "contact '{}' names nostr_npub without [nostr]",
                            c.alias
                        ));
                    }
                    Some(parse_nostr_npub(raw)?)
                }
                None => None,
            };
            if mt_node.is_none() && mc_full.is_none() && mc_prefix.is_none() && nostr_pk.is_none() {
                return Err(format!(
                    "contact '{}' must configure at least one endpoint",
                    c.alias
                ));
            }
            let prefix = c
                .prefix
                .clone()
                .unwrap_or_else(|| format!("[{}] ", c.alias));
            contacts.push(Contact {
                alias: c.alias.clone(),
                meshtastic_node: mt_node,
                meshcore_pubkey: mc_full,
                meshcore_prefix: mc_prefix,
                nostr_pubkey: nostr_pk,
                prefix,
            });
        }
        Ok(contacts)
    }

    pub fn build_routes(&self) -> Result<(Vec<DirectRoute>, Vec<ChannelRoute>), String> {
        let mut direct = Vec::with_capacity(self.direct_routes.len());
        for r in &self.direct_routes {
            if r.name.trim().is_empty() {
                return Err("direct_routes.name must not be empty".into());
            }
            let mt_node = match &r.meshtastic_node {
                Some(raw) => {
                    if self.meshtastic.is_none() {
                        return Err(format!(
                            "direct route '{}' names meshtastic_node without [meshtastic]",
                            r.name
                        ));
                    }
                    Some(parse_meshtastic_node(raw)?)
                }
                None => None,
            };
            let (mc_full, mc_prefix) = match &r.meshcore_pubkey {
                Some(raw) => {
                    if self.meshcore.is_none() {
                        return Err(format!(
                            "direct route '{}' names meshcore_pubkey without [meshcore]",
                            r.name
                        ));
                    }
                    parse_meshcore_key(raw)?
                }
                None => (None, None),
            };
            let nostr_pk = match &r.nostr_npub {
                Some(raw) => {
                    if self.nostr.is_none() {
                        return Err(format!(
                            "direct route '{}' names nostr_npub without [nostr]",
                            r.name
                        ));
                    }
                    Some(parse_nostr_npub(raw)?)
                }
                None => None,
            };

            let endpoint_count = usize::from(mt_node.is_some())
                + usize::from(mc_full.is_some() || mc_prefix.is_some())
                + usize::from(nostr_pk.is_some());
            if endpoint_count < 2 {
                return Err(format!(
                    "direct route '{}' must configure at least two networks to bridge",
                    r.name
                ));
            }

            let prefix = r.prefix.clone().unwrap_or_else(|| format!("[{}] ", r.name));
            direct.push(DirectRoute {
                name: r.name.clone(),
                meshtastic_node: mt_node,
                meshcore_pubkey: mc_full,
                meshcore_prefix: mc_prefix,
                nostr_pubkey: nostr_pk,
                prefix,
            });
        }

        let mut channels = Vec::with_capacity(self.channel_routes.len());
        for c in &self.channel_routes {
            if c.name.trim().is_empty() {
                return Err("channel_routes.name must not be empty".into());
            }
            if self.meshtastic.is_none() || self.meshcore.is_none() {
                return Err(format!(
                    "channel route '{}' requires both [meshtastic] and [meshcore]",
                    c.name
                ));
            }
            // Valid MeshCore channel indices are `0 .. max_channels - 1`, where
            // `max_channels` depends on firmware `MAX_GROUP_CHANNELS` (1, 8, or 40)
            // and is checked against `RESP_DEVICE_INFO` during `intermesh check`.
            let prefix = c.prefix.clone().unwrap_or_else(|| format!("[{}] ", c.name));
            channels.push(ChannelRoute {
                name: c.name.clone(),
                meshtastic_channel: c.meshtastic_channel,
                meshcore_channel: c.meshcore_channel,
                direction: c.direction.into(),
                prefix,
            });
        }

        Ok((direct, channels))
    }

    pub fn build_kithmoot_routes(&self) -> Result<Vec<KithMootRoute>, String> {
        let mut out = Vec::with_capacity(self.kithmoot_routes.len());
        for kr in &self.kithmoot_routes {
            if kr.name.trim().is_empty() {
                return Err("kithmoot_routes.name must not be empty".into());
            }
            if kr.room_channel.trim().is_empty() {
                return Err(format!(
                    "kithmoot route '{}' room_channel must not be empty",
                    kr.name
                ));
            }
            if self.kithmoot.is_none() {
                return Err(format!(
                    "kithmoot route '{}' requires [kithmoot] section",
                    kr.name
                ));
            }
            if kr.meshtastic_channel.is_some() && self.meshtastic.is_none() {
                return Err(format!(
                    "kithmoot route '{}' names meshtastic_channel without [meshtastic]",
                    kr.name
                ));
            }
            let mt_node = match &kr.meshtastic_node {
                Some(raw) => {
                    if self.meshtastic.is_none() {
                        return Err(format!(
                            "kithmoot route '{}' names meshtastic_node without [meshtastic]",
                            kr.name
                        ));
                    }
                    Some(parse_meshtastic_node(raw)?)
                }
                None => None,
            };
            if kr.meshcore_channel.is_some() && self.meshcore.is_none() {
                return Err(format!(
                    "kithmoot route '{}' names meshcore_channel without [meshcore]",
                    kr.name
                ));
            }
            let mc_prefix = match &kr.meshcore_pubkey {
                Some(raw) => {
                    if self.meshcore.is_none() {
                        return Err(format!(
                            "kithmoot route '{}' names meshcore_pubkey without [meshcore]",
                            kr.name
                        ));
                    }
                    let (_, prefix) = parse_meshcore_key(raw)?;
                    prefix
                }
                None => None,
            };
            if kr.meshtastic_channel.is_none()
                && mt_node.is_none()
                && kr.meshcore_channel.is_none()
                && mc_prefix.is_none()
            {
                return Err(format!(
                    "kithmoot route '{}' must configure at least one Meshtastic or MeshCore target",
                    kr.name
                ));
            }
            let prefix = kr
                .prefix
                .clone()
                .unwrap_or_else(|| format!("[{}] ", kr.name));
            out.push(KithMootRoute {
                name: kr.name.clone(),
                room_channel: kr.room_channel.clone(),
                meshtastic_channel: kr.meshtastic_channel,
                meshtastic_node: mt_node,
                meshcore_channel: kr.meshcore_channel,
                meshcore_prefix: mc_prefix,
                direction: kr.direction.into(),
                prefix,
            });
        }
        Ok(out)
    }
}

/// Loads Nostr signing material from env/file, deriving the `nsec-tree` persona when configured.
pub fn load_nostr_identity(
    cfg: &NostrConfig,
    now_secs: u64,
) -> Result<LoadedNostrIdentity, String> {
    let raw_nsec: Zeroizing<String> = match (&cfg.nsec_env, &cfg.nsec_file) {
        (Some(var), None) => {
            let val = std::env::var(var)
                .map_err(|_| format!("environment variable '{var}' is not set"))?;
            Zeroizing::new(val.trim().to_string())
        }
        (None, Some(path)) => {
            check_owner_only_file(path, "nostr.nsec_file")?;
            let content = fs::read_to_string(path)
                .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
            Zeroizing::new(content.trim().to_string())
        }
        _ => return Err("nostr requires exactly one of nsec_env or nsec_file".into()),
    };

    if let Some(persona) = &cfg.derive_persona {
        let root =
            NsecTreeRoot::from_nsec(&raw_nsec).map_err(|e| format!("invalid root nsec: {e}"))?;
        let child = root
            .derive_persona(persona, Some(0))
            .map_err(|e| format!("failed to derive persona '{persona}': {e}"))?;

        let linkage_proof_event = if cfg.publish_linkage_proof {
            let proof = create_full_proof(&root, &child)
                .map_err(|e| format!("failed to create linkage proof: {e}"))?;
            let unsigned = to_nip78_unsigned_event(&proof, now_secs)
                .map_err(|e| format!("failed to build NIP-78 event: {e}"))?;
            let signed = sign_event(
                root.master_secret(),
                unsigned.created_at,
                unsigned.kind,
                unsigned.tags,
                unsigned.content,
            )
            .map_err(|e| format!("failed to sign NIP-78 linkage proof: {e}"))?;
            Some(signed)
        } else {
            None
        };

        let secret_key = Zeroizing::new(*child.secret_key());
        let public_key = child.public_key;
        let npub = child.npub.clone();
        Ok(LoadedNostrIdentity {
            secret_key,
            public_key,
            npub,
            linkage_proof_event,
        })
    } else {
        let secret_key = decode_nsec(&raw_nsec).map_err(|e| format!("invalid direct nsec: {e}"))?;
        let public_key =
            pubkey_from_secret(&secret_key).map_err(|e| format!("invalid secret key: {e}"))?;
        let npub = encode_npub(&public_key);
        Ok(LoadedNostrIdentity {
            secret_key,
            public_key,
            npub,
            linkage_proof_event: None,
        })
    }
}

/// Checks on Unix that `path` is a regular file with no group/other permissions (`mode & 0o077 == 0`).
pub fn check_owner_only_file(path: &Path, label: &str) -> Result<(), String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("{label} '{}' cannot be accessed: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{label} '{}' must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{label} '{}' permissions {:04o} are too open; run chmod 600",
                path.display(),
                mode & 0o777
            ));
        }
    }
    Ok(())
}

fn validate_link_endpoint(
    name: &str,
    serial: Option<&str>,
    host: Option<&str>,
) -> Result<(), String> {
    match (serial, host) {
        (Some(s), None) if !s.trim().is_empty() => Ok(()),
        (None, Some(h)) if !h.trim().is_empty() => Ok(()),
        _ => Err(format!(
            "[{name}] must set exactly one non-empty 'serial' or 'host'"
        )),
    }
}

fn parse_meshtastic_node(raw: &str) -> Result<u32, String> {
    let normalized = if raw.starts_with("mt:!") {
        raw.to_string()
    } else if raw.starts_with('!') {
        format!("mt:{raw}")
    } else {
        format!("mt:!{raw}")
    };
    match CanonicalId::from_str(&normalized) {
        Ok(CanonicalId::Meshtastic(n)) => Ok(n),
        _ => Err(format!(
            "invalid meshtastic node id '{raw}' (expected !deadbeef)"
        )),
    }
}

type ParsedMeshcoreKey = (Option<[u8; 32]>, Option<[u8; 6]>);

fn parse_meshcore_key(raw: &str) -> Result<ParsedMeshcoreKey, String> {
    let normalized = if raw.starts_with("mc:") {
        raw.to_string()
    } else {
        format!("mc:{raw}")
    };
    match CanonicalId::from_str(&normalized) {
        Ok(CanonicalId::MeshCoreFull(full)) => {
            let mut prefix = [0u8; 6];
            prefix.copy_from_slice(&full[..6]);
            Ok((Some(full), Some(prefix)))
        }
        Ok(CanonicalId::MeshCorePrefix(prefix)) => Ok((None, Some(prefix))),
        _ => Err(format!(
            "invalid meshcore pubkey '{raw}' (expected 12 or 64 lowercase hex chars)"
        )),
    }
}

fn parse_nostr_npub(raw: &str) -> Result<[u8; 32], String> {
    let stripped = raw.strip_prefix("nostr:").unwrap_or(raw);
    decode_npub(stripped).map_err(|_| format!("invalid nostr npub '{raw}'"))
}

fn expand_tilde(path: &Path) -> PathBuf {
    expand_tilde_with_home(path, std::env::var_os("HOME").as_deref())
}

fn expand_tilde_with_home(path: &Path, home: Option<&OsStr>) -> PathBuf {
    let Some(home) = home.filter(|h| !h.is_empty()) else {
        return path.to_path_buf();
    };
    if path == Path::new("~") {
        return PathBuf::from(home);
    }
    if let Ok(rest) = path.strip_prefix("~") {
        return PathBuf::from(home).join(rest);
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_tilde_handles_home_prefix_only() {
        let home = Some(OsStr::new("/var/tmp/intermesh-home"));
        assert_eq!(
            expand_tilde_with_home(Path::new("~"), home),
            PathBuf::from("/var/tmp/intermesh-home")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("~/.config/intermesh/bridge.nsec"), home),
            PathBuf::from("/var/tmp/intermesh-home/.config/intermesh/bridge.nsec")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("/etc/intermesh/state.json"), home),
            PathBuf::from("/etc/intermesh/state.json")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("relative/state.json"), home),
            PathBuf::from("relative/state.json")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("~other/file"), home),
            PathBuf::from("~other/file")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("~/.config/intermesh/bridge.nsec"), None),
            PathBuf::from("~/.config/intermesh/bridge.nsec")
        );
        assert_eq!(
            expand_tilde_with_home(
                Path::new("~/.config/intermesh/bridge.nsec"),
                Some(OsStr::new(""))
            ),
            PathBuf::from("~/.config/intermesh/bridge.nsec")
        );
    }
}
