use crate::chunk::{chunk_text, format_prefixed};
use crate::error::Error;
use crate::model::{CanonicalId, ChannelKey, DirectMessage, Message, Network, TextMessage};
use crate::wire::meshtastic::{
    format_position, format_telemetry, parse_position, parse_telemetry, MeshPacket, BROADCAST,
    MAX_PAYLOAD, PORT_POSITION_APP, PORT_TELEMETRY_APP, PORT_TEXT_MESSAGE_APP,
};

/// Options controlling inbound Meshtastic translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshtasticTranslateOptions {
    /// Drop packets that arrived via an MQTT gateway (`via_mqtt == true`) to prevent echo loops.
    pub ignore_via_mqtt: bool,
    /// Opt-in forwarding for `PORT_POSITION_APP` packets (off by default for OPSEC).
    pub forward_position: bool,
    /// Coordinate rounding precision (`0..=6`, default `2` decimal places ~ 1.1 km).
    pub position_precision_decimals: u8,
    /// Opt-in forwarding for `PORT_TELEMETRY_APP` packets (off by default).
    pub forward_telemetry: bool,
}

impl Default for MeshtasticTranslateOptions {
    fn default() -> Self {
        Self {
            ignore_via_mqtt: true,
            forward_position: false,
            position_precision_decimals: 2,
            forward_telemetry: false,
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
    let text = match data.portnum {
        PORT_TEXT_MESSAGE_APP => {
            let s = std::str::from_utf8(&data.payload).map_err(|_| Error::InvalidUtf8)?;
            if s.is_empty() {
                return Ok(None);
            }
            s.to_string()
        }
        PORT_POSITION_APP if opts.forward_position => {
            let Ok(pos) = parse_position(&data.payload) else {
                return Ok(None);
            };
            let Some(formatted) = format_position(&pos, opts.position_precision_decimals) else {
                return Ok(None);
            };
            formatted
        }
        PORT_TELEMETRY_APP if opts.forward_telemetry => {
            let Ok(tel) = parse_telemetry(&data.payload) else {
                return Ok(None);
            };
            let Some(formatted) = format_telemetry(&tel) else {
                return Ok(None);
            };
            formatted
        }
        _ => return Ok(None),
    };

    let origin_msg_id = format!("{:08x}", packet.id);
    let from = CanonicalId::Meshtastic(packet.from);
    let rx_time = u64::from(packet.rx_time);

    if packet.to == BROADCAST {
        Ok(Some(Message::Text(TextMessage {
            from: Some(from),
            channel: ChannelKey::Index(packet.channel),
            text,
            origin_net: Network::Meshtastic,
            origin_msg_id,
            rx_time,
        })))
    } else if packet.to == self_node_num {
        Ok(Some(Message::Direct(DirectMessage {
            from,
            to: CanonicalId::Meshtastic(self_node_num),
            text,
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
