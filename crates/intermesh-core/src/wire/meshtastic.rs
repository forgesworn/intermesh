//! Clean-room Meshtastic serial/TCP stream framing and protobuf wire codecs.
//!
//! Only the wire field numbers needed by `intermesh` are encoded and decoded
//! directly; no `.proto` files or GPL-3.0 code are copied or generated from.

use crate::error::Error;

/// Stream preamble bytes (`0x94 0xC3`).
pub const START: [u8; 2] = [0x94, 0xC3];
/// Maximum stream frame payload size accepted by the Meshtastic stream API.
pub const MAX_FRAME: usize = 512;
/// Maximum `Data.payload` byte length.
pub const MAX_PAYLOAD: usize = 233;
/// Broadcast node destination.
pub const BROADCAST: u32 = 0xFFFF_FFFF;

pub const PORT_TEXT_MESSAGE_APP: u32 = 1;
pub const PORT_POSITION_APP: u32 = 3;
pub const PORT_NODEINFO_APP: u32 = 4;
pub const PORT_ROUTING_APP: u32 = 5;
pub const PORT_TELEMETRY_APP: u32 = 67;
pub const PORT_PRIVATE_APP: u32 = 256;

/// Minimal protobuf wire encoder/decoder.
pub mod pb {
    use crate::error::Error;

    /// Appends a base-128 varint.
    pub fn varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn key(out: &mut Vec<u8>, field: u32, wire: u8) {
        varint(out, ((field as u64) << 3) | (wire as u64));
    }

    /// Appends a `uint32`/`uint64`/enum/bool varint field.
    pub fn uint(out: &mut Vec<u8>, field: u32, v: u64) {
        key(out, field, 0);
        varint(out, v);
    }

    /// Appends a little-endian `fixed32` field.
    pub fn fixed32(out: &mut Vec<u8>, field: u32, v: u32) {
        key(out, field, 5);
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a length-delimited `bytes`/`string`/nested message field.
    pub fn bytes(out: &mut Vec<u8>, field: u32, v: &[u8]) {
        key(out, field, 2);
        varint(out, v.len() as u64);
        out.extend_from_slice(v);
    }

    /// A decoded protobuf wire field.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Value<'a> {
        Int(u64),
        Bytes(&'a [u8]),
    }

    fn read_varint(buf: &[u8], at: &mut usize) -> Result<u64, Error> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *buf
                .get(*at)
                .ok_or(Error::MalformedFrame("truncated varint"))?;
            *at += 1;
            if shift == 63 && b > 0x01 {
                return Err(Error::MalformedFrame("varint overflow"));
            }
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Ok(v);
            }
        }
        Err(Error::MalformedFrame("unterminated varint"))
    }

    /// Decodes all fields in a protobuf message. Groups (wire types 3 and 4) are refused.
    pub fn fields(buf: &[u8]) -> Result<Vec<(u32, Value<'_>)>, Error> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < buf.len() {
            let k = read_varint(buf, &mut at)?;
            let field = u32::try_from(k >> 3)
                .map_err(|_| Error::MalformedFrame("protobuf field number overflow"))?;
            if field == 0 {
                return Err(Error::MalformedFrame("zero protobuf field number"));
            }
            let wire = (k & 7) as u8;
            let value = match wire {
                0 => Value::Int(read_varint(buf, &mut at)?),
                1 => {
                    let b = buf
                        .get(at..at + 8)
                        .ok_or(Error::MalformedFrame("truncated fixed64"))?;
                    at += 8;
                    let raw: [u8; 8] = b
                        .try_into()
                        .map_err(|_| Error::MalformedFrame("fixed64 length"))?;
                    Value::Int(u64::from_le_bytes(raw))
                }
                2 => {
                    let len = usize::try_from(read_varint(buf, &mut at)?)
                        .map_err(|_| Error::MalformedFrame("length overflow"))?;
                    let end = at
                        .checked_add(len)
                        .ok_or(Error::MalformedFrame("length arithmetic overflow"))?;
                    let b = buf
                        .get(at..end)
                        .ok_or(Error::MalformedFrame("truncated length-delimited field"))?;
                    at = end;
                    Value::Bytes(b)
                }
                5 => {
                    let b = buf
                        .get(at..at + 4)
                        .ok_or(Error::MalformedFrame("truncated fixed32"))?;
                    at += 4;
                    let raw: [u8; 4] = b
                        .try_into()
                        .map_err(|_| Error::MalformedFrame("fixed32 length"))?;
                    Value::Int(u32::from_le_bytes(raw) as u64)
                }
                _ => return Err(Error::MalformedFrame("unsupported protobuf wire type")),
            };
            out.push((field, value));
        }
        Ok(out)
    }
}

/// Wraps a `ToRadio` protobuf message in a `0x94 0xC3` stream frame.
pub fn frame(msg: &[u8]) -> Result<Vec<u8>, Error> {
    if msg.is_empty() {
        return Err(Error::MalformedFrame("empty Meshtastic stream payload"));
    }
    if msg.len() > MAX_FRAME {
        return Err(Error::FrameTooLarge {
            len: msg.len(),
            max: MAX_FRAME,
        });
    }
    let mut out = Vec::with_capacity(4 + msg.len());
    out.extend_from_slice(&START);
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    Ok(out)
}

/// Incremental Meshtastic stream deframer, skipping interleaved serial debug text.
#[derive(Debug, Default)]
pub struct Deframer {
    buf: Vec<u8>,
}

impl Deframer {
    /// Pushes bytes read from serial/TCP and returns any complete framed payloads.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            let Some(start) = self.buf.windows(2).position(|w| w == START) else {
                // Keep a single trailing 0x94 in case 0xC3 arrives on the next read.
                let keep = usize::from(self.buf.last() == Some(&START[0]));
                self.buf.drain(..self.buf.len() - keep);
                return out;
            };
            self.buf.drain(..start);
            if self.buf.len() < 4 {
                return out;
            }
            let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
            if len == 0 || len > MAX_FRAME {
                // False sync inside debug output: advance past the first byte and rescan.
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < 4 + len {
                return out;
            }
            out.push(self.buf[4..4 + len].to_vec());
            self.buf.drain(..4 + len);
        }
    }
}

/// Encodes `ToRadio { want_config_id }`.
#[must_use]
pub fn to_radio_want_config(id: u32) -> Vec<u8> {
    let mut out = Vec::new();
    pb::uint(&mut out, 3, u64::from(id));
    out
}

/// Encodes `ToRadio { heartbeat: {} }`.
#[must_use]
pub fn to_radio_heartbeat() -> Vec<u8> {
    let mut out = Vec::new();
    pb::bytes(&mut out, 7, &[]);
    out
}

/// Encodes `ToRadio { packet: MeshPacket { to, channel, decoded: Data(TEXT_MESSAGE_APP), id, hop_limit, want_ack } }`.
pub fn to_radio_text(
    to: u32,
    channel: u32,
    text: &str,
    packet_id: u32,
    hop_limit: u32,
    want_ack: bool,
) -> Result<Vec<u8>, Error> {
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    if text.len() > MAX_PAYLOAD {
        return Err(Error::FrameTooLarge {
            len: text.len(),
            max: MAX_PAYLOAD,
        });
    }

    let mut data = Vec::new();
    pb::uint(&mut data, 1, u64::from(PORT_TEXT_MESSAGE_APP));
    pb::bytes(&mut data, 2, text.as_bytes());

    let mut packet = Vec::new();
    pb::fixed32(&mut packet, 2, to);
    if channel != 0 {
        pb::uint(&mut packet, 3, u64::from(channel));
    }
    pb::bytes(&mut packet, 4, &data);
    pb::fixed32(&mut packet, 6, packet_id);
    pb::uint(&mut packet, 9, u64::from(hop_limit));
    if want_ack {
        pb::uint(&mut packet, 10, 1);
    }

    let mut out = Vec::new();
    pb::bytes(&mut out, 1, &packet);
    Ok(out)
}

/// Decoded `Data` payload inside a `MeshPacket`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedData {
    pub portnum: u32,
    pub payload: Vec<u8>,
    pub want_response: bool,
    pub reply_id: u32,
}

/// Decoded `MeshPacket`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshPacket {
    pub from: u32,
    pub to: u32,
    pub channel: u32,
    pub decoded: Option<DecodedData>,
    pub id: u32,
    pub rx_time: u32,
    pub hop_limit: u32,
    pub want_ack: bool,
    pub via_mqtt: bool,
}

/// Subset of `FromRadio` variants handled by `intermesh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromRadio {
    Packet(MeshPacket),
    MyNodeInfo {
        my_node_num: u32,
    },
    NodeInfo {
        num: u32,
        id: String,
        long_name: String,
        short_name: String,
    },
    ConfigCompleteId(u32),
    Rebooted(bool),
    QueueStatus {
        res: i32,
        free: u32,
        maxlen: u32,
        packet_id: u32,
    },
    Metadata {
        firmware_version: String,
    },
    Other {
        field: u32,
    },
}

/// Parses a `FromRadio` protobuf payload.
pub fn parse_from_radio(msg: &[u8]) -> Result<FromRadio, Error> {
    if msg.is_empty() {
        return Err(Error::MalformedFrame("empty FromRadio message"));
    }
    let fields = pb::fields(msg)?;
    let Some((field, val)) = fields.into_iter().next() else {
        return Err(Error::MalformedFrame("FromRadio contained no fields"));
    };
    match (field, val) {
        (2, pb::Value::Bytes(pkt_bytes)) => Ok(FromRadio::Packet(parse_mesh_packet(pkt_bytes)?)),
        (3, pb::Value::Bytes(info_bytes)) => {
            let mut my_node_num = None;
            for (f, v) in pb::fields(info_bytes)? {
                if let (1, pb::Value::Int(n)) = (f, v) {
                    my_node_num = Some(n as u32);
                }
            }
            let my_node_num =
                my_node_num.ok_or(Error::MalformedFrame("MyNodeInfo missing my_node_num"))?;
            Ok(FromRadio::MyNodeInfo { my_node_num })
        }
        (4, pb::Value::Bytes(ni_bytes)) => {
            let mut num = 0u32;
            let mut id = String::new();
            let mut long_name = String::new();
            let mut short_name = String::new();
            for (f, v) in pb::fields(ni_bytes)? {
                match (f, v) {
                    (1, pb::Value::Int(n)) => num = n as u32,
                    (2, pb::Value::Bytes(user_bytes)) => {
                        for (uf, uv) in pb::fields(user_bytes)? {
                            match (uf, uv) {
                                (1, pb::Value::Bytes(s)) => id = utf8_str(s)?.to_string(),
                                (2, pb::Value::Bytes(s)) => {
                                    long_name = utf8_str(s)?.to_string();
                                }
                                (3, pb::Value::Bytes(s)) => {
                                    short_name = utf8_str(s)?.to_string();
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(FromRadio::NodeInfo {
                num,
                id,
                long_name,
                short_name,
            })
        }
        (7, pb::Value::Int(id)) => Ok(FromRadio::ConfigCompleteId(id as u32)),
        (8, pb::Value::Int(b)) => Ok(FromRadio::Rebooted(b != 0)),
        (11, pb::Value::Bytes(qs_bytes)) => {
            let (mut res, mut free, mut maxlen, mut packet_id) = (0i32, 0u32, 0u32, 0u32);
            for (f, v) in pb::fields(qs_bytes)? {
                match (f, v) {
                    (1, pb::Value::Int(n)) => res = n as i32,
                    (2, pb::Value::Int(n)) => free = n as u32,
                    (3, pb::Value::Int(n)) => maxlen = n as u32,
                    (4, pb::Value::Int(n)) => packet_id = n as u32,
                    _ => {}
                }
            }
            Ok(FromRadio::QueueStatus {
                res,
                free,
                maxlen,
                packet_id,
            })
        }
        (13, pb::Value::Bytes(md_bytes)) => {
            let mut firmware_version = String::new();
            for (f, v) in pb::fields(md_bytes)? {
                if let (1, pb::Value::Bytes(s)) = (f, v) {
                    firmware_version = utf8_str(s)?.to_string();
                }
            }
            Ok(FromRadio::Metadata { firmware_version })
        }
        (other, _) => Ok(FromRadio::Other { field: other }),
    }
}

fn parse_mesh_packet(buf: &[u8]) -> Result<MeshPacket, Error> {
    let mut pkt = MeshPacket {
        from: 0,
        to: 0,
        channel: 0,
        decoded: None,
        id: 0,
        rx_time: 0,
        hop_limit: 0,
        want_ack: false,
        via_mqtt: false,
    };

    for (f, v) in pb::fields(buf)? {
        match (f, v) {
            (1, pb::Value::Int(n)) => pkt.from = n as u32,
            (2, pb::Value::Int(n)) => pkt.to = n as u32,
            (3, pb::Value::Int(n)) => pkt.channel = n as u32,
            (4, pb::Value::Bytes(d)) => pkt.decoded = Some(parse_data(d)?),
            (6, pb::Value::Int(n)) => pkt.id = n as u32,
            (7, pb::Value::Int(n)) => pkt.rx_time = n as u32,
            (9, pb::Value::Int(n)) => pkt.hop_limit = n as u32,
            (10, pb::Value::Int(n)) => pkt.want_ack = n != 0,
            (14, pb::Value::Int(n)) => pkt.via_mqtt = n != 0,
            _ => {}
        }
    }

    Ok(pkt)
}

fn parse_data(buf: &[u8]) -> Result<DecodedData, Error> {
    let mut data = DecodedData {
        portnum: 0,
        payload: Vec::new(),
        want_response: false,
        reply_id: 0,
    };

    for (f, v) in pb::fields(buf)? {
        match (f, v) {
            (1, pb::Value::Int(n)) => data.portnum = n as u32,
            (2, pb::Value::Bytes(p)) => data.payload = p.to_vec(),
            (3, pb::Value::Int(n)) => data.want_response = n != 0,
            (7, pb::Value::Int(n)) => data.reply_id = n as u32,
            _ => {}
        }
    }

    Ok(data)
}

fn utf8_str(bytes: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)
}

/// Decoded subset of a Meshtastic `Position` (`PORT_POSITION_APP = 3`) payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshtasticPosition {
    pub latitude_i: i32,
    pub longitude_i: i32,
    pub altitude: Option<i32>,
    pub time: u32,
    pub sats_in_view: u32,
}

/// Decoded subset of Meshtastic `DeviceMetrics` (`TELEMETRY_APP` field `2`).
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceMetrics {
    pub battery_level: Option<u32>,
    pub voltage: Option<f32>,
    pub channel_utilization: Option<f32>,
    pub air_util_tx: Option<f32>,
    pub uptime_seconds: Option<u32>,
}

/// Decoded subset of Meshtastic `EnvironmentMetrics` (`TELEMETRY_APP` field `3`).
#[derive(Debug, Clone, PartialEq)]
pub struct EnvironmentMetrics {
    pub temperature: Option<f32>,
    pub relative_humidity: Option<f32>,
    pub barometric_pressure: Option<f32>,
}

/// Decoded subset of Meshtastic `Telemetry` (`PORT_TELEMETRY_APP = 67`).
#[derive(Debug, Clone, PartialEq)]
pub struct MeshtasticTelemetry {
    pub time: u32,
    pub device_metrics: Option<DeviceMetrics>,
    pub environment_metrics: Option<EnvironmentMetrics>,
}

/// Decodes a clean-room Meshtastic `Position` protobuf payload.
pub fn parse_position(buf: &[u8]) -> Result<MeshtasticPosition, Error> {
    let mut pos = MeshtasticPosition {
        latitude_i: 0,
        longitude_i: 0,
        altitude: None,
        time: 0,
        sats_in_view: 0,
    };
    for (f, v) in pb::fields(buf)? {
        match (f, v) {
            (1, pb::Value::Int(n)) => pos.latitude_i = (n as u32) as i32,
            (2, pb::Value::Int(n)) => pos.longitude_i = (n as u32) as i32,
            (3, pb::Value::Int(n)) => pos.altitude = Some((n as u32) as i32),
            (4, pb::Value::Int(n)) => pos.time = n as u32,
            (19, pb::Value::Int(n)) => pos.sats_in_view = n as u32,
            _ => {}
        }
    }
    Ok(pos)
}

/// Formats a `MeshtasticPosition` rounded to `precision_decimals` (`0..=6`), rejecting unset `(0, 0)` fixes.
#[must_use]
pub fn format_position(pos: &MeshtasticPosition, precision_decimals: u8) -> Option<String> {
    if pos.latitude_i == 0 && pos.longitude_i == 0 {
        return None;
    }
    let raw_lat = f64::from(pos.latitude_i) / 1e7;
    let raw_lon = f64::from(pos.longitude_i) / 1e7;
    if !(-90.0..=90.0).contains(&raw_lat) || !(-180.0..=180.0).contains(&raw_lon) {
        return None;
    }
    let prec = u32::from(precision_decimals.min(6));
    let factor = 10f64.powi(prec as i32);
    let mut lat = (raw_lat * factor).round() / factor;
    let mut lon = (raw_lon * factor).round() / factor;
    if lat == 0.0 {
        lat = 0.0;
    }
    if lon == 0.0 {
        lon = 0.0;
    }
    let prec_usize = prec as usize;
    let mut out = format!("[pos] {lat:.prec_usize$},{lon:.prec_usize$}");
    if let Some(alt) = pos.altitude.filter(|&a| a != 0) {
        out.push_str(&format!(" alt={alt}m"));
    }
    Some(out)
}

/// Decodes a clean-room Meshtastic `Telemetry` protobuf payload.
pub fn parse_telemetry(buf: &[u8]) -> Result<MeshtasticTelemetry, Error> {
    let mut tel = MeshtasticTelemetry {
        time: 0,
        device_metrics: None,
        environment_metrics: None,
    };
    for (f, v) in pb::fields(buf)? {
        match (f, v) {
            (1, pb::Value::Int(n)) => tel.time = n as u32,
            (2, pb::Value::Bytes(dm_bytes)) => {
                let mut dm = DeviceMetrics {
                    battery_level: None,
                    voltage: None,
                    channel_utilization: None,
                    air_util_tx: None,
                    uptime_seconds: None,
                };
                for (df, dv) in pb::fields(dm_bytes)? {
                    if let pb::Value::Int(n) = dv {
                        match df {
                            1 => dm.battery_level = Some(n as u32),
                            2 => dm.voltage = Some(f32::from_bits(n as u32)),
                            3 => dm.channel_utilization = Some(f32::from_bits(n as u32)),
                            4 => dm.air_util_tx = Some(f32::from_bits(n as u32)),
                            5 => dm.uptime_seconds = Some(n as u32),
                            _ => {}
                        }
                    }
                }
                tel.device_metrics = Some(dm);
            }
            (3, pb::Value::Bytes(em_bytes)) => {
                let mut em = EnvironmentMetrics {
                    temperature: None,
                    relative_humidity: None,
                    barometric_pressure: None,
                };
                for (ef, ev) in pb::fields(em_bytes)? {
                    if let pb::Value::Int(n) = ev {
                        match ef {
                            1 => em.temperature = Some(f32::from_bits(n as u32)),
                            2 => em.relative_humidity = Some(f32::from_bits(n as u32)),
                            3 => em.barometric_pressure = Some(f32::from_bits(n as u32)),
                            _ => {}
                        }
                    }
                }
                tel.environment_metrics = Some(em);
            }
            _ => {}
        }
    }
    Ok(tel)
}

/// Formats compact device or environment metrics from a `MeshtasticTelemetry` packet.
#[must_use]
pub fn format_telemetry(tel: &MeshtasticTelemetry) -> Option<String> {
    if let Some(dm) = &tel.device_metrics {
        let mut parts = Vec::new();
        if let Some(b) = dm.battery_level {
            if b > 100 {
                parts.push("bat=PWR".to_string());
            } else if b > 0 {
                parts.push(format!("bat={b}%"));
            }
        }
        if let Some(v) = dm.voltage.filter(|v| v.is_finite() && *v > 0.0) {
            parts.push(format!("{v:.2}V"));
        }
        if let Some(c) = dm.channel_utilization.filter(|c| c.is_finite() && *c > 0.0) {
            parts.push(format!("ch={c:.1}%"));
        }
        if let Some(a) = dm.air_util_tx.filter(|a| a.is_finite() && *a > 0.0) {
            parts.push(format!("air={a:.1}%"));
        }
        if !parts.is_empty() {
            return Some(format!("[tel] {}", parts.join(" ")));
        }
    }
    if let Some(em) = &tel.environment_metrics {
        let mut parts = Vec::new();
        if let Some(t) = em.temperature.filter(|t| t.is_finite()) {
            parts.push(format!("{t:.1}C"));
        }
        if let Some(h) = em
            .relative_humidity
            .filter(|h| h.is_finite() && (0.0..=100.0).contains(h))
        {
            parts.push(format!("{h:.0}%"));
        }
        if let Some(p) = em.barometric_pressure.filter(|p| p.is_finite() && *p > 0.0) {
            parts.push(format!("{p:.1}hPa"));
        }
        if !parts.is_empty() {
            return Some(format!("[env] {}", parts.join(" ")));
        }
    }
    None
}
