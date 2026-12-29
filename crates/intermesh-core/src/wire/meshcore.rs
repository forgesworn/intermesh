//! MeshCore companion protocol stream framing and wire codecs.
//!
//! Layouts match `examples/companion_radio/MyMesh.cpp` (MeshCore `companion-v1.19.0`, MIT),
//! notably `CMD_SEND_CHANNEL_TXT_MSG` returning `RESP_OK` (`0x00`) and
//! `PUSH_SEND_CONFIRMED` (`0x82`) carrying 9 bytes total (`tag: u32, trip_ms: u32`).

use crate::error::Error;

pub const TO_DEVICE: u8 = b'<';
pub const FROM_DEVICE: u8 = b'>';
/// Maximum companion frame payload size in bytes (`MAX_FRAME_SIZE`).
pub const MAX_FRAME: usize = 176;
/// Maximum plain DM text bytes supported by MeshCore (`10 * CIPHER_BLOCK_SIZE`).
pub const MAX_TEXT_BYTES: usize = 160;
/// Recommended maximum channel text bytes per MeshCore companion docs.
pub const RECOMMENDED_CHANNEL_TEXT_BYTES: usize = 133;

pub const CMD_APP_START: u8 = 0x01;
pub const CMD_SEND_TXT_MSG: u8 = 0x02;
pub const CMD_SEND_CHANNEL_TXT_MSG: u8 = 0x03;
pub const CMD_GET_CONTACTS: u8 = 0x04;
pub const CMD_SYNC_NEXT_MESSAGE: u8 = 0x0A;
pub const CMD_DEVICE_QUERY: u8 = 0x16;

pub const TXT_TYPE_PLAIN: u8 = 0;
pub const TXT_TYPE_CLI_DATA: u8 = 1;
pub const TXT_TYPE_SIGNED_PLAIN: u8 = 2;

pub const RESP_OK: u8 = 0x00;
pub const RESP_ERR: u8 = 0x01;
pub const RESP_CONTACTS_START: u8 = 0x02;
pub const RESP_CONTACT: u8 = 0x03;
pub const RESP_END_OF_CONTACTS: u8 = 0x04;
pub const RESP_SELF_INFO: u8 = 0x05;
pub const RESP_SENT: u8 = 0x06;
pub const RESP_CONTACT_MSG: u8 = 0x07;
pub const RESP_CHANNEL_MSG: u8 = 0x08;
pub const RESP_NO_MORE_MESSAGES: u8 = 0x0A;
pub const RESP_DEVICE_INFO: u8 = 0x0D;
pub const RESP_CONTACT_MSG_V3: u8 = 0x10;
pub const RESP_CHANNEL_MSG_V3: u8 = 0x11;
pub const PUSH_ADVERT: u8 = 0x80;
pub const PUSH_SEND_CONFIRMED: u8 = 0x82;
pub const PUSH_MSG_WAITING: u8 = 0x83;
pub const PUSH_NEW_ADVERT: u8 = 0x8A;
pub const PUSH_CONTACT_DELETED: u8 = 0x8F;

/// Wraps a companion command payload in `<` + little-endian `u16` length.
pub fn frame(data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.is_empty() {
        return Err(Error::MalformedFrame("empty MeshCore frame"));
    }
    if data.len() > MAX_FRAME {
        return Err(Error::FrameTooLarge {
            len: data.len(),
            max: MAX_FRAME,
        });
    }
    let mut out = Vec::with_capacity(3 + data.len());
    out.push(TO_DEVICE);
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

/// Incremental MeshCore companion stream deframer (`>` + little-endian `u16` length).
#[derive(Debug, Default)]
pub struct Deframer {
    buf: Vec<u8>,
}

impl Deframer {
    /// Pushes received bytes and returns all complete frames.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            let Some(start) = self.buf.iter().position(|&b| b == FROM_DEVICE) else {
                self.buf.clear();
                return out;
            };
            self.buf.drain(..start);
            if self.buf.len() < 3 {
                return out;
            }
            let len = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize;
            if len == 0 || len > MAX_FRAME {
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < 3 + len {
                return out;
            }
            out.push(self.buf[3..3 + len].to_vec());
            self.buf.drain(..3 + len);
        }
    }
}

/// Encodes `CMD_DEVICE_QUERY` (`0x16`).
#[must_use]
pub fn cmd_device_query(app_target_ver: u8) -> Vec<u8> {
    vec![CMD_DEVICE_QUERY, app_target_ver]
}

/// Encodes `CMD_APP_START` (`0x01`).
pub fn cmd_app_start(app_name: &str) -> Result<Vec<u8>, Error> {
    let total = 8 + app_name.len();
    if total > MAX_FRAME {
        return Err(Error::FrameTooLarge {
            len: total,
            max: MAX_FRAME,
        });
    }
    let mut out = vec![CMD_APP_START, 0, 0, 0, 0, 0, 0, 0];
    out.extend_from_slice(app_name.as_bytes());
    Ok(out)
}

/// Encodes `CMD_SYNC_NEXT_MESSAGE` (`0x0A`).
#[must_use]
pub fn cmd_sync_next_message() -> Vec<u8> {
    vec![CMD_SYNC_NEXT_MESSAGE]
}

/// Encodes `CMD_GET_CONTACTS` (`0x04`), with optional `since` timestamp filter.
#[must_use]
pub fn cmd_get_contacts(since: Option<u32>) -> Vec<u8> {
    match since {
        Some(ts) => {
            let mut out = Vec::with_capacity(5);
            out.push(CMD_GET_CONTACTS);
            out.extend_from_slice(&ts.to_le_bytes());
            out
        }
        None => vec![CMD_GET_CONTACTS],
    }
}

/// Encodes `CMD_SEND_TXT_MSG` (`0x02`) addressed to a 6-byte recipient key prefix.
pub fn cmd_send_txt_msg(
    txt_type: u8,
    attempt: u8,
    timestamp: u32,
    pubkey_prefix: [u8; 6],
    text: &str,
) -> Result<Vec<u8>, Error> {
    if txt_type != TXT_TYPE_PLAIN && txt_type != TXT_TYPE_CLI_DATA {
        return Err(Error::UnsupportedTxtType(txt_type));
    }
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(Error::FrameTooLarge {
            len: text.len(),
            max: MAX_TEXT_BYTES,
        });
    }
    let total = 13 + text.len();
    if total > MAX_FRAME {
        return Err(Error::FrameTooLarge {
            len: total,
            max: MAX_FRAME,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.push(CMD_SEND_TXT_MSG);
    out.push(txt_type);
    out.push(attempt);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(&pubkey_prefix);
    out.extend_from_slice(text.as_bytes());
    Ok(out)
}

/// Encodes `CMD_SEND_CHANNEL_TXT_MSG` (`0x03`).
pub fn cmd_send_channel_txt_msg(
    channel_idx: u8,
    timestamp: u32,
    text: &str,
) -> Result<Vec<u8>, Error> {
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(Error::FrameTooLarge {
            len: text.len(),
            max: MAX_TEXT_BYTES,
        });
    }
    let total = 7 + text.len();
    if total > MAX_FRAME {
        return Err(Error::FrameTooLarge {
            len: total,
            max: MAX_FRAME,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.push(CMD_SEND_CHANNEL_TXT_MSG);
    out.push(TXT_TYPE_PLAIN);
    out.push(channel_idx);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(out)
}

/// Decoded contact record from `RESP_CONTACT` (`0x03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub pubkey: [u8; 32],
    pub contact_type: u8,
    pub flags: u8,
    pub out_path_len: u8,
    pub out_path: [u8; 64],
    pub name: String,
    pub last_advert_timestamp: u32,
    pub gps_lat: i32,
    pub gps_lon: i32,
    pub lastmod: u32,
}

/// Decoded node self-info from `RESP_SELF_INFO` (`0x05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfInfo {
    pub adv_type: u8,
    pub tx_power: u8,
    pub max_tx_power: u8,
    pub pubkey: [u8; 32],
    pub lat: i32,
    pub lon: i32,
    pub multi_acks: u8,
    pub adv_loc_policy: u8,
    pub telemetry_mode: u8,
    pub manual_add_contacts: bool,
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    pub name: String,
}

/// Decoded firmware metadata from `RESP_DEVICE_INFO` (`0x0D`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub fw_ver: u8,
    pub max_contacts: Option<u16>,
    pub max_channels: Option<u8>,
    pub ble_pin: Option<u32>,
    pub fw_build: Option<String>,
    pub model: Option<String>,
    pub version: Option<String>,
    pub client_repeat: Option<bool>,
    pub path_hash_mode: Option<u8>,
}

/// Decoded DM contact message (`0x07` or `0x10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactMessage {
    pub snr_quarter_db: Option<i8>,
    pub pubkey_prefix: [u8; 6],
    pub path_len: u8,
    pub txt_type: u8,
    pub timestamp: u32,
    pub signature_prefix: Option<[u8; 4]>,
    pub text: String,
}

/// Decoded channel text message (`0x08` or `0x11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelMessage {
    pub snr_quarter_db: Option<i8>,
    pub channel_idx: u8,
    pub path_len: u8,
    pub txt_type: u8,
    pub timestamp: u32,
    pub text: String,
}

/// Decoded MeshCore response or push notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Ok(Option<u32>),
    Err(Option<u8>),
    ContactsStart {
        total_count: u32,
    },
    Contact(Contact),
    EndOfContacts {
        most_recent_lastmod: Option<u32>,
    },
    SelfInfo(SelfInfo),
    Sent {
        is_flood: bool,
        expected_ack: u32,
        est_timeout_ms: u32,
    },
    ContactMsg(ContactMessage),
    ChannelMsg(ChannelMessage),
    NoMoreMessages,
    DeviceInfo(DeviceInfo),
    SendConfirmed {
        ack_tag: u32,
        trip_time_ms: u32,
    },
    MsgWaiting,
    Advert([u8; 32]),
    NewAdvert(Contact),
    ContactDeleted([u8; 32]),
    Other {
        code: u8,
        payload: Vec<u8>,
    },
}

/// Parses a single MeshCore response or push frame.
pub fn parse_response(frame: &[u8]) -> Result<Response, Error> {
    let &code = frame
        .first()
        .ok_or(Error::MalformedFrame("empty MeshCore response"))?;
    match code {
        RESP_OK => {
            let val = if frame.len() >= 5 {
                Some(le_u32(&frame[1..5])?)
            } else {
                None
            };
            Ok(Response::Ok(val))
        }
        RESP_ERR => Ok(Response::Err(frame.get(1).copied())),
        RESP_CONTACTS_START => {
            if frame.len() < 5 {
                return Err(Error::MalformedFrame("truncated RESP_CONTACTS_START"));
            }
            Ok(Response::ContactsStart {
                total_count: le_u32(&frame[1..5])?,
            })
        }
        RESP_CONTACT => Ok(Response::Contact(parse_contact(frame)?)),
        RESP_END_OF_CONTACTS => {
            let lastmod = if frame.len() >= 5 {
                Some(le_u32(&frame[1..5])?)
            } else {
                None
            };
            Ok(Response::EndOfContacts {
                most_recent_lastmod: lastmod,
            })
        }
        RESP_SELF_INFO => Ok(Response::SelfInfo(parse_self_info(frame)?)),
        RESP_SENT => {
            if frame.len() < 10 {
                return Err(Error::MalformedFrame("truncated RESP_SENT"));
            }
            Ok(Response::Sent {
                is_flood: frame[1] != 0,
                expected_ack: le_u32(&frame[2..6])?,
                est_timeout_ms: le_u32(&frame[6..10])?,
            })
        }
        RESP_CONTACT_MSG => Ok(Response::ContactMsg(parse_contact_msg(frame, false)?)),
        RESP_CONTACT_MSG_V3 => Ok(Response::ContactMsg(parse_contact_msg(frame, true)?)),
        RESP_CHANNEL_MSG => Ok(Response::ChannelMsg(parse_channel_msg(frame, false)?)),
        RESP_CHANNEL_MSG_V3 => Ok(Response::ChannelMsg(parse_channel_msg(frame, true)?)),
        RESP_NO_MORE_MESSAGES => Ok(Response::NoMoreMessages),
        RESP_DEVICE_INFO => Ok(Response::DeviceInfo(parse_device_info(frame)?)),
        PUSH_SEND_CONFIRMED => {
            if frame.len() < 9 {
                return Err(Error::MalformedFrame("truncated PUSH_SEND_CONFIRMED"));
            }
            Ok(Response::SendConfirmed {
                ack_tag: le_u32(&frame[1..5])?,
                trip_time_ms: le_u32(&frame[5..9])?,
            })
        }
        PUSH_MSG_WAITING => Ok(Response::MsgWaiting),
        PUSH_ADVERT => {
            if frame.len() < 33 {
                return Err(Error::MalformedFrame("truncated PUSH_ADVERT"));
            }
            let pubkey: [u8; 32] = frame[1..33]
                .try_into()
                .map_err(|_| Error::MalformedFrame("advert pubkey slice"))?;
            Ok(Response::Advert(pubkey))
        }
        PUSH_NEW_ADVERT => Ok(Response::NewAdvert(parse_contact(frame)?)),
        PUSH_CONTACT_DELETED => {
            if frame.len() < 33 {
                return Err(Error::MalformedFrame("truncated PUSH_CONTACT_DELETED"));
            }
            let pubkey: [u8; 32] = frame[1..33]
                .try_into()
                .map_err(|_| Error::MalformedFrame("deleted contact pubkey slice"))?;
            Ok(Response::ContactDeleted(pubkey))
        }
        other => Ok(Response::Other {
            code: other,
            payload: frame[1..].to_vec(),
        }),
    }
}

fn parse_contact(frame: &[u8]) -> Result<Contact, Error> {
    if frame.len() < 148 {
        return Err(Error::MalformedFrame("truncated RESP_CONTACT"));
    }
    let pubkey: [u8; 32] = frame[1..33]
        .try_into()
        .map_err(|_| Error::MalformedFrame("contact pubkey slice"))?;
    let contact_type = frame[33];
    let flags = frame[34];
    let out_path_len = frame[35];
    let out_path: [u8; 64] = frame[36..100]
        .try_into()
        .map_err(|_| Error::MalformedFrame("contact path slice"))?;
    let name = nul_trimmed_utf8(&frame[100..132])?;
    let last_advert_timestamp = le_u32(&frame[132..136])?;
    let gps_lat = le_i32(&frame[136..140])?;
    let gps_lon = le_i32(&frame[140..144])?;
    let lastmod = le_u32(&frame[144..148])?;
    Ok(Contact {
        pubkey,
        contact_type,
        flags,
        out_path_len,
        out_path,
        name,
        last_advert_timestamp,
        gps_lat,
        gps_lon,
        lastmod,
    })
}

fn parse_self_info(frame: &[u8]) -> Result<SelfInfo, Error> {
    if frame.len() < 58 {
        return Err(Error::MalformedFrame("truncated RESP_SELF_INFO"));
    }
    let pubkey: [u8; 32] = frame[4..36]
        .try_into()
        .map_err(|_| Error::MalformedFrame("self pubkey slice"))?;
    let name = std::str::from_utf8(&frame[58..])
        .map_err(|_| Error::InvalidUtf8)?
        .trim_end_matches('\0')
        .to_string();
    Ok(SelfInfo {
        adv_type: frame[1],
        tx_power: frame[2],
        max_tx_power: frame[3],
        pubkey,
        lat: le_i32(&frame[36..40])?,
        lon: le_i32(&frame[40..44])?,
        multi_acks: frame[44],
        adv_loc_policy: frame[45],
        telemetry_mode: frame[46],
        manual_add_contacts: frame[47] != 0,
        freq_khz: le_u32(&frame[48..52])?,
        bw_hz: le_u32(&frame[52..56])?,
        sf: frame[56],
        cr: frame[57],
        name,
    })
}

fn parse_device_info(frame: &[u8]) -> Result<DeviceInfo, Error> {
    if frame.len() < 2 {
        return Err(Error::MalformedFrame("truncated RESP_DEVICE_INFO"));
    }
    let fw_ver = frame[1];
    if fw_ver >= 3 && frame.len() >= 80 {
        Ok(DeviceInfo {
            fw_ver,
            max_contacts: Some(u16::from(frame[2]) * 2),
            max_channels: Some(frame[3]),
            ble_pin: Some(le_u32(&frame[4..8])?),
            fw_build: Some(nul_trimmed_utf8(&frame[8..20])?),
            model: Some(nul_trimmed_utf8(&frame[20..60])?),
            version: Some(nul_trimmed_utf8(&frame[60..80])?),
            client_repeat: frame.get(80).map(|&b| b != 0),
            path_hash_mode: frame.get(81).copied(),
        })
    } else {
        Ok(DeviceInfo {
            fw_ver,
            max_contacts: None,
            max_channels: None,
            ble_pin: None,
            fw_build: None,
            model: None,
            version: None,
            client_repeat: None,
            path_hash_mode: None,
        })
    }
}

fn parse_contact_msg(frame: &[u8], v3: bool) -> Result<ContactMessage, Error> {
    let (snr_quarter_db, mut at) = if v3 {
        if frame.len() < 4 {
            return Err(Error::MalformedFrame("truncated V3 contact message"));
        }
        (Some(frame[1] as i8), 4)
    } else {
        (None, 1)
    };

    if frame.len() < at + 12 {
        return Err(Error::MalformedFrame("truncated contact message header"));
    }
    let pubkey_prefix: [u8; 6] = frame[at..at + 6]
        .try_into()
        .map_err(|_| Error::MalformedFrame("contact prefix slice"))?;
    at += 6;
    let path_len = frame[at];
    let txt_type = frame[at + 1];
    at += 2;
    let timestamp = le_u32(&frame[at..at + 4])?;
    at += 4;

    let signature_prefix = if txt_type == TXT_TYPE_SIGNED_PLAIN {
        if frame.len() < at + 4 {
            return Err(Error::MalformedFrame("truncated signed contact signature"));
        }
        let sig: [u8; 4] = frame[at..at + 4]
            .try_into()
            .map_err(|_| Error::MalformedFrame("signature prefix slice"))?;
        at += 4;
        Some(sig)
    } else {
        None
    };

    let text = std::str::from_utf8(&frame[at..])
        .map_err(|_| Error::InvalidUtf8)?
        .to_string();

    Ok(ContactMessage {
        snr_quarter_db,
        pubkey_prefix,
        path_len,
        txt_type,
        timestamp,
        signature_prefix,
        text,
    })
}

fn parse_channel_msg(frame: &[u8], v3: bool) -> Result<ChannelMessage, Error> {
    let (snr_quarter_db, mut at) = if v3 {
        if frame.len() < 4 {
            return Err(Error::MalformedFrame("truncated V3 channel message"));
        }
        (Some(frame[1] as i8), 4)
    } else {
        (None, 1)
    };

    if frame.len() < at + 7 {
        return Err(Error::MalformedFrame("truncated channel message header"));
    }
    let channel_idx = frame[at];
    let path_len = frame[at + 1];
    let txt_type = frame[at + 2];
    at += 3;
    let timestamp = le_u32(&frame[at..at + 4])?;
    at += 4;

    let text = std::str::from_utf8(&frame[at..])
        .map_err(|_| Error::InvalidUtf8)?
        .to_string();

    Ok(ChannelMessage {
        snr_quarter_db,
        channel_idx,
        path_len,
        txt_type,
        timestamp,
        text,
    })
}

fn le_u32(slice: &[u8]) -> Result<u32, Error> {
    let raw: [u8; 4] = slice
        .try_into()
        .map_err(|_| Error::MalformedFrame("u32 slice length"))?;
    Ok(u32::from_le_bytes(raw))
}

fn le_i32(slice: &[u8]) -> Result<i32, Error> {
    let raw: [u8; 4] = slice
        .try_into()
        .map_err(|_| Error::MalformedFrame("i32 slice length"))?;
    Ok(i32::from_le_bytes(raw))
}

fn nul_trimmed_utf8(slice: &[u8]) -> Result<String, Error> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = std::str::from_utf8(&slice[..end]).map_err(|_| Error::InvalidUtf8)?;
    Ok(s.trim_end().to_string())
}
