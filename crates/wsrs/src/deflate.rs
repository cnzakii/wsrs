//! permessage-deflate (RFC 7692): the configuration, its negotiation, and the
//! compressor and decompressor the agreed parameters configure.

use crate::LocalProtocolError;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use std::fmt::Write;

/// The extension token registered by RFC 7692.
pub(crate) const NAME: &[u8] = b"permessage-deflate";

/// The empty stored block that ends a sync flush. A sender removes it from the
/// end of each message and a receiver puts it back (RFC 7692 Section 7.2).
const TAIL: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];

fn check_level(level: u32) -> Result<u8, LocalProtocolError> {
    match u8::try_from(level) {
        Ok(level @ 0..=9) => Ok(level),
        _ => Err(LocalProtocolError("level must be between 0 and 9")),
    }
}

/// A window limit to offer: none, or 9 to 15.
fn check_limit(bits: Option<u8>) -> Result<Option<u8>, LocalProtocolError> {
    match bits {
        None | Some(9..=15) => Ok(bits),
        Some(_) => Err(LocalProtocolError(
            "max_window_bits must be between 9 and 15",
        )),
    }
}

/// An agreed window, 8 to 15.
fn check_bits(bits: u8) -> Result<u8, LocalProtocolError> {
    match bits {
        8..=15 => Ok(bits),
        _ => Err(LocalProtocolError(
            "max_window_bits must be between 8 and 15",
        )),
    }
}

/// What an endpoint is willing to negotiate for permessage-deflate. It holds
/// no per-connection state, so one value serves every handshake.
///
/// The parameter names are those of RFC 7692 Section 7.1. A client sends its
/// settings as the offer. A server applies its settings on top of whatever
/// the client offered. Start from [`Deflate::default`] and change settings
/// with the `with_*` methods:
///
/// ```
/// let deflate = wsrs::Deflate::default()
///     .with_client_max_window_bits(Some(12))?
///     .with_level(9)?;
/// # Ok::<(), wsrs::LocalProtocolError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deflate {
    server_max_window_bits: Option<u8>,
    client_max_window_bits: Option<u8>,
    server_no_context_takeover: bool,
    client_no_context_takeover: bool,
    level: u8,
}

impl Default for Deflate {
    /// No limit on either window, context takeover on both sides, level 6.
    fn default() -> Self {
        Self {
            server_max_window_bits: None,
            client_max_window_bits: None,
            server_no_context_takeover: false,
            client_no_context_takeover: false,
            level: 6,
        }
    }
}

impl Deflate {
    /// Limits the server's LZ77 window to `2^bits` bytes; `None`, the
    /// default, leaves it unlimited.
    ///
    /// # Errors
    ///
    /// `bits` is not between 9 and 15: zlib cannot compress with the 256-byte
    /// window that 8 stands for, so wsrs never asks for it.
    pub fn with_server_max_window_bits(
        mut self,
        bits: Option<u8>,
    ) -> Result<Self, LocalProtocolError> {
        self.server_max_window_bits = check_limit(bits)?;
        Ok(self)
    }

    /// Limits the client's LZ77 window to `2^bits` bytes; `None`, the
    /// default, leaves it unlimited.
    ///
    /// # Errors
    ///
    /// `bits` is not between 9 and 15.
    pub fn with_client_max_window_bits(
        mut self,
        bits: Option<u8>,
    ) -> Result<Self, LocalProtocolError> {
        self.client_max_window_bits = check_limit(bits)?;
        Ok(self)
    }

    /// Whether the server must compress each message with a fresh window.
    #[must_use]
    pub fn with_server_no_context_takeover(mut self, enabled: bool) -> Self {
        self.server_no_context_takeover = enabled;
        self
    }

    /// Whether the client must compress each message with a fresh window.
    #[must_use]
    pub fn with_client_no_context_takeover(mut self, enabled: bool) -> Self {
        self.client_no_context_takeover = enabled;
        self
    }

    /// Sets the zlib level this endpoint compresses with, 6 by default.
    ///
    /// # Errors
    ///
    /// `level` is above 9.
    pub fn with_level(mut self, level: u32) -> Result<Self, LocalProtocolError> {
        self.level = check_level(level)?;
        Ok(self)
    }

    /// The client's offer, the value of an extension list element.
    ///
    /// `client_max_window_bits` is always present: wsrs supports the
    /// parameter, and a server may only send it to a client that says so.
    pub(crate) fn offer(&self) -> String {
        element(
            self.server_no_context_takeover,
            self.client_no_context_takeover,
            self.server_max_window_bits,
            Some(self.client_max_window_bits),
        )
    }

    /// The server's answer to one offer: the response element and the agreed
    /// parameters, or `None` to decline the offer (RFC 7692 Section 7.1
    /// lists the reasons: an unknown or repeated parameter, an invalid value,
    /// or a combination the server does not support).
    pub(crate) fn accept<'a>(
        &self,
        parameters: impl Iterator<Item = &'a [u8]>,
    ) -> Option<(String, DeflateParams)> {
        let offer = Parameters::parse(parameters)?;
        let server_bits = offer
            .server_max_window_bits
            .unwrap_or(15)
            .min(self.server_max_window_bits.unwrap_or(15));
        if server_bits < 9 {
            return None;
        }
        // The server may limit the client's window only when the offer
        // carries the parameter (Section 7.1.2.2).
        let client_bits = offer.client_max_window_bits.and_then(|offered| {
            let bits = offered
                .unwrap_or(15)
                .min(self.client_max_window_bits.unwrap_or(15));
            (offered.is_some() || self.client_max_window_bits.is_some()).then_some(bits)
        });
        let params = DeflateParams {
            server_max_window_bits: server_bits,
            client_max_window_bits: client_bits.unwrap_or(15),
            server_no_context_takeover: offer.server_no_context_takeover
                || self.server_no_context_takeover,
            client_no_context_takeover: offer.client_no_context_takeover
                || self.client_no_context_takeover,
            level: self.level,
        };
        let response = element(
            params.server_no_context_takeover,
            params.client_no_context_takeover,
            (server_bits < 15 || offer.server_max_window_bits.is_some()).then_some(server_bits),
            client_bits.map(Some),
        );
        Some((response, params))
    }

    /// The parameters agreed by the server's response to this offer, or why
    /// the response does not match the offer.
    pub(crate) fn confirm<'a>(
        &self,
        parameters: impl Iterator<Item = &'a [u8]>,
    ) -> Result<DeflateParams, &'static str> {
        let response =
            Parameters::parse(parameters).ok_or("invalid permessage-deflate parameters")?;
        if self.server_no_context_takeover && !response.server_no_context_takeover {
            return Err("server ignored server_no_context_takeover");
        }
        if let Some(limit) = self.server_max_window_bits
            && response
                .server_max_window_bits
                .is_none_or(|bits| bits > limit)
        {
            return Err("server ignored server_max_window_bits");
        }
        let client_bits = match response.client_max_window_bits {
            // Only an offer may carry the parameter without a value.
            Some(None) => return Err("client_max_window_bits without a value"),
            Some(Some(bits)) if bits > self.client_max_window_bits.unwrap_or(15) => {
                return Err("server raised client_max_window_bits");
            }
            Some(bits) => bits,
            None => self.client_max_window_bits,
        };
        Ok(DeflateParams {
            server_max_window_bits: response.server_max_window_bits.unwrap_or(15),
            client_max_window_bits: client_bits.unwrap_or(15),
            server_no_context_takeover: response.server_no_context_takeover,
            client_no_context_takeover: self.client_no_context_takeover
                || response.client_no_context_takeover,
            level: self.level,
        })
    }
}

/// The permessage-deflate parameters two endpoints agreed on, which configure
/// one connection. The opening handshake produces them; the `with_*` methods
/// are for a caller that negotiates elsewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeflateParams {
    server_max_window_bits: u8,
    client_max_window_bits: u8,
    server_no_context_takeover: bool,
    client_no_context_takeover: bool,
    level: u8,
}

impl Default for DeflateParams {
    /// 32 KiB windows, context takeover on both sides, level 6.
    fn default() -> Self {
        Self {
            server_max_window_bits: 15,
            client_max_window_bits: 15,
            server_no_context_takeover: false,
            client_no_context_takeover: false,
            level: 6,
        }
    }
}

impl DeflateParams {
    /// Sets the server's window to `2^bits` bytes.
    ///
    /// # Errors
    ///
    /// `bits` is not between 8 and 15.
    pub fn with_server_max_window_bits(mut self, bits: u8) -> Result<Self, LocalProtocolError> {
        self.server_max_window_bits = check_bits(bits)?;
        Ok(self)
    }

    /// Sets the client's window to `2^bits` bytes.
    ///
    /// # Errors
    ///
    /// `bits` is not between 8 and 15.
    pub fn with_client_max_window_bits(mut self, bits: u8) -> Result<Self, LocalProtocolError> {
        self.client_max_window_bits = check_bits(bits)?;
        Ok(self)
    }

    /// Whether the server compresses each message with a fresh window.
    #[must_use]
    pub fn with_server_no_context_takeover(mut self, enabled: bool) -> Self {
        self.server_no_context_takeover = enabled;
        self
    }

    /// Whether the client compresses each message with a fresh window.
    #[must_use]
    pub fn with_client_no_context_takeover(mut self, enabled: bool) -> Self {
        self.client_no_context_takeover = enabled;
        self
    }

    /// Sets the zlib level this endpoint compresses with.
    ///
    /// # Errors
    ///
    /// `level` is above 9.
    pub fn with_level(mut self, level: u32) -> Result<Self, LocalProtocolError> {
        self.level = check_level(level)?;
        Ok(self)
    }

    /// Base-2 logarithm of the server's largest LZ77 window.
    pub fn server_max_window_bits(&self) -> u8 {
        self.server_max_window_bits
    }

    /// Base-2 logarithm of the client's largest LZ77 window.
    pub fn client_max_window_bits(&self) -> u8 {
        self.client_max_window_bits
    }

    /// Whether the server compresses each message with a fresh window.
    pub fn server_no_context_takeover(&self) -> bool {
        self.server_no_context_takeover
    }

    /// Whether the client compresses each message with a fresh window.
    pub fn client_no_context_takeover(&self) -> bool {
        self.client_no_context_takeover
    }

    /// The zlib level this endpoint compresses with.
    pub fn level(&self) -> u8 {
        self.level
    }

    pub(crate) fn deflater(&self, server: bool) -> Deflater {
        let (bits, no_context_takeover) = if server {
            (self.server_max_window_bits, self.server_no_context_takeover)
        } else {
            (self.client_max_window_bits, self.client_no_context_takeover)
        };
        // zlib cannot compress with a 256-byte window (madler/zlib#171).
        // Level 0 emits stored blocks only, which never refer back into the
        // window and are therefore valid under any limit.
        let (bits, level) = if bits == 8 {
            (9, 0)
        } else {
            (bits, self.level)
        };
        Deflater {
            inner: Compress::new_with_window_bits(Compression::new(level.into()), false, bits),
            no_context_takeover,
        }
    }

    pub(crate) fn inflater(&self, server: bool) -> Inflater {
        let bits = if server {
            self.client_max_window_bits
        } else {
            self.server_max_window_bits
        };
        // A larger window decodes whatever a smaller one produced.
        Inflater::new(bits.max(9))
    }
}

/// The parameters of one `permessage-deflate` list element.
#[derive(Default)]
struct Parameters {
    server_no_context_takeover: bool,
    client_no_context_takeover: bool,
    server_max_window_bits: Option<u8>,
    /// `Some(None)` is the parameter without a value.
    client_max_window_bits: Option<Option<u8>>,
}

impl Parameters {
    /// Parses the `;`-separated parts that follow the extension name, or
    /// returns `None` for an unknown or repeated name or an invalid value.
    fn parse<'a>(parameters: impl Iterator<Item = &'a [u8]>) -> Option<Self> {
        let mut parsed = Self::default();
        for parameter in parameters {
            let (name, value) = match parameter.iter().position(|byte| *byte == b'=') {
                Some(at) => (&parameter[..at], Some(&parameter[at + 1..])),
                None => (parameter, None),
            };
            let value = value.map(|value| {
                let value = value.trim_ascii();
                // A quoted value is the same token (RFC 6455 Section 9.1).
                value
                    .strip_prefix(b"\"")
                    .and_then(|value| value.strip_suffix(b"\""))
                    .unwrap_or(value)
            });
            match (name.trim_ascii(), value) {
                (b"server_no_context_takeover", None) if !parsed.server_no_context_takeover => {
                    parsed.server_no_context_takeover = true;
                }
                (b"client_no_context_takeover", None) if !parsed.client_no_context_takeover => {
                    parsed.client_no_context_takeover = true;
                }
                (b"server_max_window_bits", Some(value))
                    if parsed.server_max_window_bits.is_none() =>
                {
                    parsed.server_max_window_bits = Some(window_bits(value)?);
                }
                (b"client_max_window_bits", value) if parsed.client_max_window_bits.is_none() => {
                    parsed.client_max_window_bits = Some(match value {
                        Some(value) => Some(window_bits(value)?),
                        None => None,
                    });
                }
                _ => return None,
            }
        }
        Some(parsed)
    }
}

/// A decimal integer from 8 to 15 without leading zeros (RFC 7692 Section 7.1.2).
fn window_bits(value: &[u8]) -> Option<u8> {
    match value {
        [digit @ b'8'..=b'9'] => Some(digit - b'0'),
        [b'1', digit @ b'0'..=b'5'] => Some(10 + digit - b'0'),
        _ => None,
    }
}

fn element(
    server_no_context_takeover: bool,
    client_no_context_takeover: bool,
    server_max_window_bits: Option<u8>,
    client_max_window_bits: Option<Option<u8>>,
) -> String {
    let mut element = String::from("permessage-deflate");
    if server_no_context_takeover {
        element.push_str("; server_no_context_takeover");
    }
    if client_no_context_takeover {
        element.push_str("; client_no_context_takeover");
    }
    // Writing to a `String` cannot fail.
    if let Some(bits) = server_max_window_bits {
        let _ = write!(element, "; server_max_window_bits={bits}");
    }
    match client_max_window_bits {
        Some(Some(bits)) => {
            let _ = write!(element, "; client_max_window_bits={bits}");
        }
        Some(None) => element.push_str("; client_max_window_bits"),
        None => {}
    }
    element
}

/// The compressor of one connection.
#[derive(Debug)]
pub(crate) struct Deflater {
    inner: Compress,
    no_context_takeover: bool,
}

impl Deflater {
    /// Appends the compressed form of one frame's payload to `out`, which
    /// must be empty. Every frame ends with a sync flush, so it can be sent
    /// at once; the last frame of a message drops the flush's tail.
    pub(crate) fn deflate(&mut self, mut input: &[u8], out: &mut Vec<u8>, fin: bool) {
        loop {
            out.reserve(input.len() / 2 + 64);
            let before = self.inner.total_in();
            self.inner
                .compress_vec(input, out, FlushCompress::Sync)
                .expect("a raw deflate stream that is never finished accepts input");
            input = &input[(self.inner.total_in() - before) as usize..];
            // Spare room after a call means the flush is complete.
            if input.is_empty() && out.len() < out.capacity() {
                break;
            }
        }
        if fin {
            if out.ends_with(&TAIL) {
                out.truncate(out.len() - TAIL.len());
            } else {
                // An empty last frame right after a flush: zlib has nothing
                // to add. The receiver will append the tail all the same,
                // so send the header of the empty stored block it completes
                // (three zero bits, padded to a byte).
                out.push(0x00);
            }
            if self.no_context_takeover {
                self.inner.reset();
            }
        }
    }
}

pub(crate) enum InflateError {
    /// The output would exceed the budget.
    TooBig,
    /// The input is not a DEFLATE stream.
    Corrupt,
}

/// The decompressor of one connection. It keeps its window between messages
/// whatever was negotiated: a peer that resets its own simply never refers
/// back, so there is nothing to reset here.
#[derive(Debug)]
pub(crate) struct Inflater {
    inner: Decompress,
    /// Whether a block with BFINAL set ended the stream and no input
    /// followed it yet.
    ended: bool,
}

impl Inflater {
    fn new(window_bits: u8) -> Self {
        Self {
            inner: Decompress::new_with_window_bits(false, window_bits),
            ended: false,
        }
    }

    /// Appends the decompressed `input` to `out`, failing as soon as that
    /// takes more than `budget` bytes. `fin` ends the message.
    pub(crate) fn inflate(
        &mut self,
        input: &[u8],
        out: &mut Vec<u8>,
        budget: usize,
        fin: bool,
    ) -> Result<(), InflateError> {
        let start = out.len();
        self.run(input, out, start, budget, false)?;
        // The tail completes a sync flush. After a BFINAL block there is
        // none to complete: RFC 7692 Section 7.2.3.4 has the sender add an
        // empty block for the tail to finish, and websockets and wsproto
        // read a message that leaves it out.
        if fin && !self.ended {
            self.run(&TAIL, out, start, budget, true)?;
        }
        Ok(())
    }

    /// Runs `input` through the decompressor. A BFINAL block ends the
    /// stream; message bytes after it start a new one, while the rest of
    /// our own `tail` is dropped.
    fn run(
        &mut self,
        mut input: &[u8],
        out: &mut Vec<u8>,
        start: usize,
        budget: usize,
        tail: bool,
    ) -> Result<(), InflateError> {
        loop {
            if !input.is_empty() {
                self.ended = false;
            }
            // Room for one byte past the budget, to tell "exactly the budget"
            // from "more". Output lands in the spare capacity only, so a
            // bomb costs at most the buffer's own growth step.
            let room = (budget - (out.len() - start)).saturating_add(1);
            out.reserve(room.min(input.len().saturating_mul(4).clamp(1 << 10, 1 << 16)));
            let (consumed, produced) = (self.inner.total_in(), out.len());
            let result = self.inner.decompress_vec(input, out, FlushDecompress::Sync);
            // Output that crossed the budget came before the corrupt input
            // that stopped the decompressor, so it is the failure to report.
            if out.len() - start > budget {
                return Err(InflateError::TooBig);
            }
            let status = result.map_err(|_| InflateError::Corrupt)?;
            let consumed = (self.inner.total_in() - consumed) as usize;
            input = &input[consumed..];
            if matches!(status, Status::StreamEnd) {
                self.inner.reset(false);
                self.ended = true;
                if tail {
                    return Ok(());
                }
            }
            let progressed = consumed > 0 || out.len() > produced;
            if input.is_empty() && (out.len() < out.capacity() || !progressed) {
                return Ok(());
            }
            if !progressed {
                return Err(InflateError::Corrupt);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(element: &str) -> impl Iterator<Item = &[u8]> {
        element.as_bytes().split(|byte| *byte == b';').skip(1)
    }

    fn round_trip(params: &DeflateParams, messages: &[&[u8]]) {
        let mut deflater = params.deflater(true);
        let mut inflater = params.inflater(false);
        for message in messages {
            let (mut wire, mut plain) = (Vec::new(), Vec::new());
            deflater.deflate(message, &mut wire, true);
            assert!(
                inflater
                    .inflate(&wire, &mut plain, message.len(), true)
                    .is_ok()
            );
            assert_eq!(&plain, message);
        }
    }

    #[test]
    fn rfc_7692_examples() {
        let params = DeflateParams::default();
        let mut wire = Vec::new();
        params.deflater(true).deflate(b"Hello", &mut wire, true);
        assert_eq!(wire, [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]);

        // Section 7.2.3.2: context takeover shortens the second message.
        let mut deflater = params.deflater(true);
        let (mut first, mut second) = (Vec::new(), Vec::new());
        deflater.deflate(b"Hello", &mut first, true);
        deflater.deflate(b"Hello", &mut second, true);
        assert_eq!(second, [0xf2, 0x00, 0x11, 0x00, 0x00]);

        // Section 7.2.3.3 (stored block) and 7.2.3.4 (BFINAL set).
        for wire in [
            &[
                0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00,
            ][..],
            &[0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00][..],
        ] {
            let mut inflater = params.inflater(true);
            for _ in 0..2 {
                let mut plain = Vec::new();
                assert!(inflater.inflate(wire, &mut plain, 5, true).is_ok());
                assert_eq!(plain, b"Hello");
            }
        }
    }

    #[test]
    fn round_trips_under_every_setting() {
        let big: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
            .collect();
        let messages: [&[u8]; 5] = [b"", b"a", b"hello hello hello", &big, b""];
        for bits in 8..=15 {
            for no_context_takeover in [false, true] {
                let params = DeflateParams::default()
                    .with_server_no_context_takeover(no_context_takeover)
                    .with_client_no_context_takeover(no_context_takeover)
                    .with_server_max_window_bits(bits)
                    .and_then(|value| value.with_client_max_window_bits(bits))
                    .unwrap();
                round_trip(&params, &messages);
            }
        }
    }

    #[test]
    fn fragments_and_an_empty_last_frame_decode() {
        let params = DeflateParams::default();
        let (mut deflater, mut inflater) = (params.deflater(true), params.inflater(false));
        // Whatever follows an empty last frame must still decode.
        for last in [&b"world"[..], b"", b"again", b""] {
            let (mut first, mut second, mut plain) = (Vec::new(), Vec::new(), Vec::new());
            deflater.deflate(b"hello ", &mut first, false);
            deflater.deflate(last, &mut second, true);
            assert!(inflater.inflate(&first, &mut plain, 64, false).is_ok());
            assert!(inflater.inflate(&second, &mut plain, 64, true).is_ok());
            assert_eq!(plain, [b"hello ", last].concat());
        }
    }

    #[test]
    fn inflating_stops_at_the_budget() {
        let params = DeflateParams::default();
        let mut wire = Vec::new();
        params
            .deflater(true)
            .deflate(&vec![0; 10 << 20], &mut wire, true);
        assert!(wire.len() < 20_000);
        let mut plain = Vec::new();
        assert!(matches!(
            params
                .inflater(false)
                .inflate(&wire, &mut plain, 1000, true),
            Err(InflateError::TooBig)
        ));
        assert!(plain.capacity() < 1 << 20);
        assert!(matches!(
            params
                .inflater(false)
                .inflate(&[0xFF; 16], &mut Vec::new(), 1000, true),
            Err(InflateError::Corrupt)
        ));
    }

    #[test]
    fn server_applies_its_settings_to_the_offer() {
        let accept = |config: &Deflate, offer: &str| config.accept(parts(offer));
        let default = Deflate::default();

        let (response, params) = accept(&default, "permessage-deflate").unwrap();
        assert_eq!(response, "permessage-deflate");
        assert_eq!(params, DeflateParams::default());

        let offer = "permessage-deflate; client_max_window_bits; server_max_window_bits=10; \
                     client_no_context_takeover";
        let (response, params) = accept(&default, offer).unwrap();
        assert_eq!(
            response,
            "permessage-deflate; client_no_context_takeover; server_max_window_bits=10"
        );
        assert_eq!(
            params,
            DeflateParams::default()
                .with_client_no_context_takeover(true)
                .with_server_max_window_bits(10)
                .unwrap()
        );

        let strict = Deflate::default()
            .with_server_no_context_takeover(true)
            .with_client_no_context_takeover(true)
            .with_server_max_window_bits(Some(12))
            .and_then(|value| value.with_client_max_window_bits(Some(11)))
            .and_then(|value| value.with_level(1))
            .unwrap();
        let (response, params) =
            accept(&strict, "permessage-deflate; client_max_window_bits=\"9\"").unwrap();
        assert_eq!(
            response,
            "permessage-deflate; server_no_context_takeover; client_no_context_takeover; \
             server_max_window_bits=12; client_max_window_bits=9"
        );
        assert_eq!(
            params,
            DeflateParams::default()
                .with_server_no_context_takeover(true)
                .with_client_no_context_takeover(true)
                .with_server_max_window_bits(12)
                .and_then(|value| value.with_client_max_window_bits(9))
                .and_then(|value| value.with_level(1))
                .unwrap()
        );
        // Without the parameter in the offer the client's window stays unlimited.
        let (response, params) = accept(&strict, "permessage-deflate").unwrap();
        assert!(!response.contains("client_max_window_bits"));
        assert_eq!(params.client_max_window_bits(), 15);

        for declined in [
            "permessage-deflate; server_max_window_bits=8",
            "permessage-deflate; server_max_window_bits",
            "permessage-deflate; server_max_window_bits=16",
            "permessage-deflate; server_max_window_bits=010",
            "permessage-deflate; client_max_window_bits=7",
            "permessage-deflate; server_no_context_takeover=1",
            "permessage-deflate; client_no_context_takeover; client_no_context_takeover",
            "permessage-deflate; unknown",
            "permessage-deflate;",
        ] {
            assert!(accept(&default, declined).is_none(), "{declined}");
        }
    }

    #[test]
    fn client_checks_the_response_against_its_offer() {
        let default = Deflate::default();
        assert_eq!(
            default.offer(),
            "permessage-deflate; client_max_window_bits"
        );
        assert_eq!(
            default.confirm(parts("permessage-deflate")),
            Ok(DeflateParams::default())
        );
        assert_eq!(
            default.confirm(parts(
                "permessage-deflate; server_max_window_bits=9; client_max_window_bits=8; \
                 server_no_context_takeover; client_no_context_takeover"
            )),
            Ok(DeflateParams::default()
                .with_server_no_context_takeover(true)
                .with_client_no_context_takeover(true)
                .with_server_max_window_bits(9)
                .and_then(|value| value.with_client_max_window_bits(8))
                .unwrap())
        );

        let strict = Deflate::default()
            .with_server_no_context_takeover(true)
            .with_client_no_context_takeover(true)
            .with_server_max_window_bits(Some(12))
            .and_then(|value| value.with_client_max_window_bits(Some(11)))
            .unwrap();
        assert_eq!(
            strict.offer(),
            "permessage-deflate; server_no_context_takeover; client_no_context_takeover; \
             server_max_window_bits=12; client_max_window_bits=11"
        );
        assert_eq!(
            strict.confirm(parts(
                "permessage-deflate; server_no_context_takeover; server_max_window_bits=11"
            )),
            Ok(DeflateParams::default()
                .with_server_no_context_takeover(true)
                .with_client_no_context_takeover(true)
                .with_server_max_window_bits(11)
                .and_then(|value| value.with_client_max_window_bits(11))
                .unwrap())
        );
        for rejected in [
            "permessage-deflate; server_max_window_bits=12",
            "permessage-deflate; server_no_context_takeover",
            "permessage-deflate; server_no_context_takeover; server_max_window_bits=13",
            "permessage-deflate; server_no_context_takeover; server_max_window_bits=12; \
             client_max_window_bits=12",
            "permessage-deflate; server_no_context_takeover; server_max_window_bits=12; \
             client_max_window_bits",
            "permessage-deflate; server_no_context_takeover; server_max_window_bits=12; x",
        ] {
            assert!(strict.confirm(parts(rejected)).is_err(), "{rejected}");
        }
    }

    #[test]
    fn settings_are_validated() {
        assert!(
            Deflate::default()
                .with_server_max_window_bits(Some(8))
                .is_err()
        );
        assert!(
            Deflate::default()
                .with_client_max_window_bits(Some(16))
                .is_err()
        );
        assert!(Deflate::default().with_level(10).is_err());
        assert!(
            DeflateParams::default()
                .with_server_max_window_bits(7)
                .is_err()
        );
        assert!(
            DeflateParams::default()
                .with_server_max_window_bits(8)
                .and_then(|value| value.with_level(9))
                .is_ok()
        );
    }
}
