#![forbid(unsafe_code)]
#![doc = "Hardware-free canonical model, clean-room wire codecs, and pure translators for intermesh."]

pub mod chunk;
pub mod error;
pub mod model;
pub mod translate;
pub mod wire;

pub use error::Error;
pub use model::{CanonicalId, ChannelKey, DirectMessage, Message, Network, TextMessage};
