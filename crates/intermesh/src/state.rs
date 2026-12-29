#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use intermesh_core::airtime::AirtimeLedger;
use intermesh_core::dedup::{DedupCache, DedupSnapshot};

use crate::config::check_owner_only_file;

pub const STATE_VERSION: u32 = 1;

/// Durable JSON state persisted atomically across daemon restarts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedState {
    pub version: u32,
    pub dedup: DedupSnapshot,
    pub meshtastic_airtime: AirtimeLedger,
    pub meshcore_airtime: AirtimeLedger,
    pub last_nostr_since: Option<u64>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            dedup: DedupSnapshot::default(),
            meshtastic_airtime: AirtimeLedger::default(),
            meshcore_airtime: AirtimeLedger::default(),
            last_nostr_since: None,
        }
    }
}

/// Manages loading and atomic owner-only persistence of `PersistedState`.
#[derive(Debug)]
pub struct StateStore {
    path: Option<PathBuf>,
    state: PersistedState,
}

impl StateStore {
    /// Opens or initialises a `StateStore`. Refuses corrupt or unsupported state files rather
    /// than silently discarding deduplication or airtime history.
    pub fn open(path: Option<PathBuf>) -> Result<Self, String> {
        let Some(p) = path else {
            return Ok(Self {
                path: None,
                state: PersistedState::default(),
            });
        };

        if !p.exists() {
            return Ok(Self {
                path: Some(p),
                state: PersistedState::default(),
            });
        }

        check_owner_only_file(&p, "bridge.state_file")?;
        let text = fs::read_to_string(&p)
            .map_err(|e| format!("failed to read state file '{}': {e}", p.display()))?;
        let state: PersistedState = serde_json::from_str(&text)
            .map_err(|e| format!("corrupt state file '{}': {e}", p.display()))?;
        if state.version != STATE_VERSION {
            return Err(format!(
                "unsupported state version {} in '{}' (expected {STATE_VERSION})",
                state.version,
                p.display()
            ));
        }

        Ok(Self {
            path: Some(p),
            state,
        })
    }

    #[must_use]
    pub fn state(&self) -> &PersistedState {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut PersistedState {
        &mut self.state
    }

    #[must_use]
    pub fn restore_dedup(&self, ttl_secs: u64, max_entries: usize, now_secs: u64) -> DedupCache {
        DedupCache::from_snapshot(self.state.dedup.clone(), ttl_secs, max_entries, now_secs)
    }

    /// Writes current state atomically via a temporary file with owner-only permissions.
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        write_atomic_owner_only(path, &self.state)
    }
}

fn write_atomic_owner_only(path: &Path, state: &PersistedState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create state dir '{}': {e}", parent.display()))?;
        }
    }

    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("intermesh-state"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let encoded =
        serde_json::to_vec_pretty(state).map_err(|e| format!("state encode error: {e}"))?;

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to open temp state '{}': {e}", tmp_path.display()))?;
    file.write_all(&encoded)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("failed to write temp state '{}': {e}", tmp_path.display()))?;

    fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to commit state file '{}': {e}", path.display()))
}
