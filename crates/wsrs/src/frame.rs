//! Frame headers and masking (RFC 6455 Section 5).

/// What a frame carries (RFC 6455 Section 5.2). A header holds no other
/// value: the reserved opcodes are refused while parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum OpCode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl OpCode {
    fn from_bits(bits: u8) -> Option<Self> {
        Some(match bits {
            0x0 => Self::Continuation,
            0x1 => Self::Text,
            0x2 => Self::Binary,
            0x8 => Self::Close,
            0x9 => Self::Ping,
            0xA => Self::Pong,
            _ => return None,
        })
    }

    pub(crate) fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

pub(crate) const FIN: u8 = 0x80;
pub(crate) const RSV1: u8 = 0x40;

/// The longest payload of a control frame (RFC 6455 Section 5.5).
pub(crate) const MAX_CONTROL_PAYLOAD: usize = 125;

/// Close codes with a meaning to the protocol (RFC 6455 Section 7.4.1).
pub(crate) mod close_code {
    pub(crate) const PROTOCOL_ERROR: u16 = 1002;
    /// Stands for a Close frame without a code; never sent.
    pub(crate) const NO_STATUS: u16 = 1005;
    /// Stands for a connection that ended without a Close frame; never sent.
    pub(crate) const ABNORMAL: u16 = 1006;
    pub(crate) const INVALID_DATA: u16 = 1007;
    pub(crate) const TOO_BIG: u16 = 1009;
}

/// Why a connection is failed: the close code to send and a short reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) code: u16,
    pub(crate) reason: &'static str,
}

impl Failure {
    /// The peer broke a rule of the protocol.
    pub(crate) const fn protocol(reason: &'static str) -> Self {
        let code = close_code::PROTOCOL_ERROR;
        Self { code, reason }
    }

    /// The peer sent data that does not match its type.
    pub(crate) const fn invalid_data(reason: &'static str) -> Self {
        let code = close_code::INVALID_DATA;
        Self { code, reason }
    }

    /// The peer sent more than this endpoint accepts.
    pub(crate) const fn too_big(reason: &'static str) -> Self {
        let code = close_code::TOO_BIG;
        Self { code, reason }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) fin: bool,
    pub(crate) rsv1: bool,
    pub(crate) opcode: OpCode,
    pub(crate) mask: Option<[u8; 4]>,
    /// Payload length, below 2^63.
    pub(crate) len: u64,
    /// How many bytes the header itself takes.
    pub(crate) size: usize,
}

/// Parses the header at the start of `data`, or returns `None` until all of
/// it has arrived. Only the rules that need no connection state are checked
/// here, each as soon as the bytes that decide it are present.
pub(crate) fn parse_header(data: &[u8]) -> Result<Option<Header>, Failure> {
    let [first, second, rest @ ..] = data else {
        return Ok(None);
    };
    let protocol_error = |reason| Err(Failure::protocol(reason));
    // RSV1 depends on the negotiated extension, which the connection knows.
    if first & 0x30 != 0 {
        return protocol_error("reserved bits set");
    }
    let fin = first & FIN != 0;
    let Some(opcode) = OpCode::from_bits(first & 0x0F) else {
        return protocol_error("unknown opcode");
    };
    let short_len = second & 0x7F;
    if opcode.is_control() {
        if !fin {
            return protocol_error("fragmented control frame");
        }
        if usize::from(short_len) > MAX_CONTROL_PAYLOAD {
            return protocol_error("control frame too long");
        }
    }
    // Section 5.2 asks the sender for the shortest length encoding; a longer
    // one still names a single length, so it is read.
    let (len, extended) = match short_len {
        126 => {
            let Some(bytes) = rest.first_chunk::<2>() else {
                return Ok(None);
            };
            (u64::from(u16::from_be_bytes(*bytes)), 2)
        }
        127 => {
            let Some(bytes) = rest.first_chunk::<8>() else {
                return Ok(None);
            };
            let len = u64::from_be_bytes(*bytes);
            // Section 5.2: the most significant bit must be 0.
            if len >> 63 != 0 {
                return protocol_error("payload length above 2^63");
            }
            (len, 8)
        }
        len => (u64::from(len), 0),
    };
    let (mask, mask_size) = if second & 0x80 != 0 {
        let Some(key) = rest[extended..].first_chunk::<4>() else {
            return Ok(None);
        };
        (Some(*key), 4)
    } else {
        (None, 0)
    };
    Ok(Some(Header {
        fin,
        rsv1: first & RSV1 != 0,
        opcode,
        mask,
        len,
        size: 2 + extended + mask_size,
    }))
}

/// Appends one frame to `out`. `flags` are the `FIN` and `RSV1` bits.
pub(crate) fn write_frame(
    out: &mut Vec<u8>,
    flags: u8,
    opcode: OpCode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
) {
    let masked = if mask.is_some() { 0x80 } else { 0 };
    out.reserve(14 + payload.len());
    out.push(flags | opcode as u8);
    match payload.len() {
        len @ 0..=125 => out.push(masked | len as u8),
        len @ 126..=0xFFFF => {
            out.push(masked | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(masked | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            extend_masked(out, payload, key);
        }
        None => out.extend_from_slice(payload),
    }
}

/// The key repeated to eight bytes, to mask a word at a time.
fn widen(key: [u8; 4]) -> u64 {
    u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ])
}

/// Appends `data` XORed with the repeating `key`, starting at the key's first
/// byte, eight bytes at a time.
fn extend_masked(out: &mut Vec<u8>, data: &[u8], key: [u8; 4]) {
    let wide = widen(key);
    let (words, rest) = data.as_chunks::<8>();
    out.extend(
        words
            .iter()
            .flat_map(|word| (u64::from_ne_bytes(*word) ^ wide).to_ne_bytes()),
    );
    out.extend(
        rest.iter()
            .zip(key.into_iter().cycle())
            .map(|(byte, key)| byte ^ key),
    );
}

/// XORs `data` in place with the repeating `key`, starting at the key's first
/// byte, eight bytes at a time.
pub(crate) fn apply_mask(data: &mut [u8], key: [u8; 4]) {
    let wide = widen(key);
    let (words, rest) = data.as_chunks_mut::<8>();
    for word in words {
        *word = (u64::from_ne_bytes(*word) ^ wide).to_ne_bytes();
    }
    for (byte, key) in rest.iter_mut().zip(key.into_iter().cycle()) {
        *byte ^= key;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(data: &[u8]) -> Header {
        parse_header(data).unwrap().unwrap()
    }

    #[test]
    fn mask_matches_bytewise_xor_at_every_length() {
        let key = [0x37, 0xFA, 0x21, 0x3D];
        for len in 0..70 {
            let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut masked = plain.clone();
            apply_mask(&mut masked, key);
            let expected: Vec<u8> = plain
                .iter()
                .zip(key.iter().cycle())
                .map(|(b, k)| b ^ k)
                .collect();
            assert_eq!(masked, expected, "len {len}");
        }
    }

    #[test]
    fn a_masked_frame_carries_the_payload_xored_with_the_key() {
        let key = [0x37, 0xFA, 0x21, 0x3D];
        for len in (0..70).chain([65535, 65536 + 13]) {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut out = Vec::new();

            write_frame(&mut out, FIN, OpCode::Binary, &payload, Some(key));

            let header = parsed(&out);
            assert_eq!(header.mask, Some(key));
            let expected: Vec<u8> = payload
                .iter()
                .zip(key.iter().cycle())
                .map(|(byte, key)| byte ^ key)
                .collect();
            assert_eq!(out[header.size..], expected, "len {len}");
        }
    }

    #[test]
    fn rfc_examples_round_trip() {
        // RFC 6455 Section 5.7: a masked "Hello".
        let wire = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        let header = parsed(&wire);
        assert_eq!(
            (header.fin, header.opcode, header.len, header.size),
            (true, OpCode::Text, 5, 6)
        );
        let mut out = Vec::new();
        write_frame(&mut out, FIN, OpCode::Text, b"Hello", header.mask);
        assert_eq!(out, wire);
    }

    #[test]
    fn lengths_are_written_minimally_and_read_in_any_encoding() {
        for len in [0, 125, 126, 65535, 65536] {
            let mut out = Vec::new();
            write_frame(&mut out, FIN, OpCode::Binary, &vec![0; len], None);
            let header = parsed(&out);
            assert_eq!(header.len, len as u64);
            assert_eq!(out.len(), header.size + len);
        }
        assert_eq!(parsed(&[0x82, 126, 0, 125]).len, 125);
        assert_eq!(
            parsed(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]).len,
            65535
        );
        assert_eq!(
            parse_header(&[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0])
                .unwrap_err()
                .code,
            1002
        );
    }

    #[test]
    fn incomplete_headers_wait_and_bad_ones_fail_early() {
        assert_eq!(parse_header(&[0x82]), Ok(None));
        assert_eq!(parse_header(&[0x82, 126, 1]), Ok(None));
        assert_eq!(parse_header(&[0x82, 0x85, 1, 2, 3]), Ok(None));
        for bad in [
            [0x83, 0],
            [0x8B, 0],
            [0xA2, 0],
            [0x92, 0],
            [0x09, 0],
            [0x89, 126],
        ] {
            assert_eq!(parse_header(&bad).unwrap_err().code, 1002, "{bad:x?}");
        }
    }
}
