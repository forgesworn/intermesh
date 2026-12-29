use crate::chunk::{chunk_text, format_prefixed};
use crate::error::Error;
use crate::model::{CanonicalId, ChannelKey, DirectMessage, Message, Network, TextMessage};
use crate::wire::meshtastic::{MeshPacket, BROADCAST, MAX_PAYLOAD, PORT_TEXT_MESSAGE_APP};

/// Options controlling inbound Meshtastic translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshtasticTranslateOptions {
    /// Drop packets that arrived via an MQTT gateway (`via_mqtt == true`) to prevent echo loops.
    pub ignore_via_mqtt: bool,
}

impl Default for MeshtasticTranslateOptions {
    fn default() -> Self {
        Self {
            ignore_via_mqtt: true,
        }
    }
}

/// Converts a decoded Meshtastic `MeshPacket` into a canonical `Message` when applicable.
pub fn from_meshtastic_packet(
    packet: &MeshPacket,
    self_node_num: u32,
    opts: &MeshtasticTranslateOptions,
) -> Result<Option<Message>, Error> {
    if opts.ignore_via_mqtt && packet.via_mqtt {
        return Ok(None);
    }
    if packet.from == self_node_num {
        return Ok(None);
    }
    let Some(data) = &packet.decoded else {
        return Ok(None);
    };
    if data.portnum != PORT_TEXT_MESSAGE_APP {
        return Ok(None);
    }
    let text = std::str::from_utf8(&data.payload).map_err(|_| Error::InvalidUtf8)?;
    if text.is_empty() {
        return Ok(None);
    }

    let origin_msg_id = format!("{:08x}", packet.id);
    let from = CanonicalId::Meshtastic(packet.from);
    let rx_time = u64::from(packet.rx_time);

    if packet.to == BROADCAST {
        Ok(Some(Message::Text(TextMessage {
            from: Some(from),
            channel: ChannelKey::Index(packet.channel),
            text: text.to_string(),
            origin_net: Network::Meshtastic,
            origin_msg_id,
            rx_time,
        })))
    } else if packet.to == self_node_num {
        Ok(Some(Message::Direct(DirectMessage {
            from,
            to: CanonicalId::Meshtastic(self_node_num),
            text: text.to_string(),
            origin_net: Network::Meshtastic,
            origin_msg_id,
            rx_time,
        })))
    } else {
        Ok(None)
    }
}

/// Formats and chunks an outbound Meshtastic text message within `MAX_PAYLOAD` (233 bytes).
pub fn prepare_meshtastic_dm(
    prefix: &str,
    text: &str,
    max_chunks: usize,
) -> Result<Vec<String>, Error> {
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    let formatted = format_prefixed(prefix, text);
    chunk_text(&formatted, MAX_PAYLOAD, max_chunks)
}
