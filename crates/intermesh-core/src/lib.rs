#![forbid(unsafe_code)]
//! Hardware-free canonical model, clean-room wire codecs, airtime/dedup, and pure translators for `intermesh`.
//!
//! ```
//! use std::str::FromStr;
//! use intermesh_core::{CanonicalId, Network};
//!
//! let id = CanonicalId::from_str("mt:!20000002").unwrap();
//! assert_eq!(id.network(), Network::Meshtastic);
//! assert_eq!(id.to_string(), "mt:!20000002");
//! ```

pub mod airtime;
pub mod chunk;
pub mod dedup;
pub mod error;
pub mod model;
pub mod router;
pub mod translate;
pub mod wire;

pub use airtime::{AirtimeBucket, AirtimeLedger, RateLimiter, DEFAULT_CAP_MS_PER_HOUR, WINDOW_MS};
pub use dedup::{DedupCache, DedupEntry, DedupSnapshot};
pub use error::Error;
pub use model::{CanonicalId, ChannelKey, DirectMessage, Message, Network, TextMessage};
pub use router::{
    parse_alias_address, ChannelRoute, Contact, DirectRoute, Direction, DropReason,
    KithMootDirection, KithMootRoute, OutboundAction, RouteDecision, Router,
};
pub use wire::meshtastic::{
    format_position, format_telemetry, parse_position, parse_telemetry, DeviceMetrics,
    EnvironmentMetrics, MeshtasticPosition, MeshtasticTelemetry, PORT_TELEMETRY_APP,
};
