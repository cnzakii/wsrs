//! The connection state machine: frames in, events out, frames to send.

use crate::LocalProtocolError;
use crate::deflate::{DeflateParams, Deflater, InflateError, Inflater};
use crate::frame::{
    self, FIN, Failure, Header, MAX_CONTROL_PAYLOAD, OpCode, RSV1,
    close_code::{ABNORMAL, NO_STATUS},
};
use simdutf8::{basic, compat};
use std::ops::Range;

/// Which end of the connection this is. It decides the masking direction: a
/// client masks what it sends and a server requires it (RFC 6455 Section 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The endpoint that sent the opening handshake request.
    Client,
    /// The endpoint that accepted it.
    Server,
}

/// Where a connection is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    /// Messages flow both ways.
    Open,
    /// A Close frame was sent or received and the connection is not over
    /// yet. Nothing more can be sent. A client also stays here after the
    /// closing handshake until the server closes the transport
    /// ([`Connection::receive_eof`]), as RFC 6455 Section 7.1.1 asks.
    Closing,
    /// The WebSocket connection is over: write what
    /// [`Connection::data_to_send`] still holds, then close the transport. A
    /// server gets here when the closing handshake completes, and either end
    /// when the transport ends or when it fails the connection.
    Closed,
}

/// Settings of one [`Connection`]. Start from [`Config::default`] and set
/// fields: more may be added.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Config {
    /// The permessage-deflate parameters agreed in the opening handshake, or
    /// `None` when the extension is not in use.
    pub deflate: Option<DeflateParams>,
    /// The largest message accepted, in bytes after decompression; `None`
    /// for no limit. A peer that exceeds it is failed with 1009.
    pub max_message_size: Option<usize>,
    /// The most frames one message may be split into; `None` for no limit.
    pub max_fragments: Option<usize>,
    /// Deliver a message piece by piece as it arrives instead of whole. See
    /// [`Event::Text`].
    pub partial_messages: bool,
}

impl Default for Config {
    /// No compression, 1 MiB messages of up to 16384 frames, delivered whole.
    fn default() -> Self {
        Self {
            deflate: None,
            max_message_size: Some(1 << 20),
            max_fragments: Some(16384),
            partial_messages: false,
        }
    }
}

/// Something the peer sent, or the end of the connection.
///
/// Payloads borrow the connection's buffers, so an event lives until the
/// connection is used again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A text message, or with [`Config::partial_messages`] the next piece
    /// of one. Every piece is valid UTF-8 by itself: a character split
    /// across pieces of the payload is held back until it is complete.
    Text {
        /// The text.
        data: &'a str,
        /// Whether the message ends here. Always true unless
        /// [`Config::partial_messages`] is set.
        finished: bool,
    },
    /// A binary message, or with [`Config::partial_messages`] the next piece
    /// of one.
    Binary {
        /// The bytes.
        data: &'a [u8],
        /// Whether the message ends here. Always true unless
        /// [`Config::partial_messages`] is set.
        finished: bool,
    },
    /// A Ping, which the connection answers by itself.
    Ping(&'a [u8]),
    /// A Pong, solicited or not.
    Pong(&'a [u8]),
    /// The connection ended. This is always the last event.
    Close {
        /// The peer's close code, or 1005 when its Close frame carried none,
        /// or 1006 when the transport ended without a Close frame. When this
        /// endpoint failed the connection, the code it sent instead: 1002
        /// for a protocol error, 1007 for invalid UTF-8 or compressed data,
        /// 1009 for a message over a limit.
        code: u16,
        /// The peer's close reason, or what this endpoint sent when it
        /// failed the connection.
        reason: &'a str,
    },
}

/// A Sans-I/O WebSocket connection, from the end of the opening handshake on.
///
/// Pass what the transport delivers to [`receive_data`](Self::receive_data),
/// then take events from [`next_event`](Self::next_event) until it returns
/// `None`, then write [`data_to_send`](Self::data_to_send) to the transport.
/// Frames are parsed as events are taken, so the replies the connection
/// makes by itself, a Pong for a Ping and a Close for a Close, are queued by
/// then.
///
/// # Panics
///
/// A client panics when it needs a masking key and the operating system's
/// random number generator fails: RFC 6455 Section 5.3 forbids predictable
/// keys, so there is no fallback.
pub struct Connection {
    input: Input,
    output: Output,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("role", &self.output.role)
            .field("state", &self.output.state)
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Creates a connection that is open, right after the opening handshake.
    pub fn new(role: Role, config: Config) -> Self {
        Self {
            input: Input {
                buf: Vec::new(),
                pos: 0,
                eof: false,
                frame: None,
                message: Vec::new(),
                delivered: 0,
                valid: 0,
                text: None,
                compressed: false,
                fragments: 0,
                size: 0,
                inflater: None,
                expect_mask: role == Role::Server,
                max_message_size: config.max_message_size.unwrap_or(usize::MAX),
                max_fragments: config.max_fragments.unwrap_or(usize::MAX),
                partial: config.partial_messages,
            },
            output: Output {
                role,
                state: State::Open,
                out: Vec::new(),
                masks: (role == Role::Client).then(Masks::new),
                deflater: None,
                scratch: Vec::new(),
                sending: None,
                unsent_pongs: 0,
                pong: Vec::new(),
                pong_pending: false,
                close_sent: false,
                close: None,
                close_delivered: false,
                deflate: config.deflate,
            },
        }
    }

    /// Where the connection is in its life.
    pub fn state(&self) -> State {
        self.output.state
    }

    /// Adds bytes received from the transport. Empty input means nothing was
    /// received, not the end of input: HTTP/2 and HTTP/3 deliver empty DATA
    /// frames. Take the events after each call, since unparsed input only
    /// accumulates.
    ///
    /// This cannot fail: what a peer does wrong is reported as
    /// [`Event::Close`]. Input after that event, or after
    /// [`receive_eof`](Self::receive_eof), is discarded.
    pub fn receive_data(&mut self, data: &[u8]) {
        let input = &mut self.input;
        if input.eof || self.output.close.is_some() {
            return;
        }
        // Parsed bytes are no longer borrowed by an event once we are here.
        input.buf.drain(..input.pos);
        input.pos = 0;
        if input.buf.is_empty() {
            input.buf.shrink_to(RETAINED);
        }
        input.buf.extend_from_slice(data);
    }

    /// Reports that the transport delivered its last byte: TCP EOF, an
    /// HTTP/2 END_STREAM or RST_STREAM, an HTTP/3 FIN or reset.
    ///
    /// The state becomes [`State::Closed`]. The events of the input already
    /// received still come; unless they end with a `Close`, one with code
    /// 1006 follows.
    pub fn receive_eof(&mut self) {
        self.input.eof = true;
        self.output.state = State::Closed;
    }

    /// Returns the next event, or `None` when more input is needed or the
    /// connection is over.
    #[must_use = "an event that is not handled is lost"]
    pub fn next_event(&mut self) -> Option<Event<'_>> {
        let Self { input, output } = self;
        Some(match input.advance(output)? {
            Parsed::Data {
                text: false,
                payload,
                finished,
            } => Event::Binary {
                data: input.payload(payload),
                finished,
            },
            // Every text event is validated in full here, as its `&str` is
            // made.
            Parsed::Data {
                text: true,
                payload,
                finished,
            } => match basic::from_utf8(input.payload(payload)) {
                Ok(data) => Event::Text { data, finished },
                Err(_) => {
                    output.fail(INVALID_TEXT);
                    output.close_delivered = true;
                    output.close_event()
                }
            },
            Parsed::Ping(payload) => Event::Ping(&input.buf[payload]),
            Parsed::Pong(payload) => Event::Pong(&input.buf[payload]),
            Parsed::Close => output.close_event(),
        })
    }

    /// Sends a text message, or the last fragment of one that
    /// [`send_text_partial`](Self::send_text_partial) started.
    ///
    /// # Errors
    ///
    /// The connection is not open, or a fragmented binary message is being
    /// sent.
    pub fn send_text(&mut self, data: &str) -> Result<(), LocalProtocolError> {
        self.output
            .send_message(OpCode::Text, data.as_bytes(), true)
    }

    /// Sends a fragment of a text message that more fragments follow; the
    /// next [`send_text`](Self::send_text) ends the message. Control frames
    /// may be sent in between, other messages may not.
    ///
    /// # Errors
    ///
    /// The connection is not open, or a fragmented binary message is being
    /// sent.
    pub fn send_text_partial(&mut self, data: &str) -> Result<(), LocalProtocolError> {
        self.output
            .send_message(OpCode::Text, data.as_bytes(), false)
    }

    /// Sends a binary message, or the last fragment of one that
    /// [`send_binary_partial`](Self::send_binary_partial) started.
    ///
    /// # Errors
    ///
    /// The connection is not open, or a fragmented text message is being
    /// sent.
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), LocalProtocolError> {
        self.output.send_message(OpCode::Binary, data, true)
    }

    /// Sends a fragment of a binary message that more fragments follow; the
    /// next [`send_binary`](Self::send_binary) ends the message. Control
    /// frames may be sent in between, other messages may not.
    ///
    /// # Errors
    ///
    /// The connection is not open, or a fragmented text message is being
    /// sent.
    pub fn send_binary_partial(&mut self, data: &[u8]) -> Result<(), LocalProtocolError> {
        self.output.send_message(OpCode::Binary, data, false)
    }

    /// Sends a Ping carrying at most 125 bytes.
    ///
    /// # Errors
    ///
    /// The connection is not open, or `data` is longer than 125 bytes.
    pub fn send_ping(&mut self, data: &[u8]) -> Result<(), LocalProtocolError> {
        self.output.send_control(OpCode::Ping, data)
    }

    /// Sends an unsolicited Pong carrying at most 125 bytes, a one-way
    /// heartbeat. Pings are answered without it.
    ///
    /// # Errors
    ///
    /// The connection is not open, or `data` is longer than 125 bytes.
    pub fn send_pong(&mut self, data: &[u8]) -> Result<(), LocalProtocolError> {
        self.output.send_control(OpCode::Pong, data)
    }

    /// Starts the closing handshake by sending a Close frame.
    ///
    /// `code` is 1000 to 1003, 1007 to 1014 or 3000 to 4999, and `reason` at
    /// most 123 bytes. 1005, the code that stands for "no code", sends a
    /// Close frame without one and takes no reason. Once a Close frame was
    /// sent or the connection is over, this does nothing.
    ///
    /// # Errors
    ///
    /// The code or the reason is not allowed.
    pub fn close(&mut self, code: u16, reason: &str) -> Result<(), LocalProtocolError> {
        if !(is_close_code(code) || (code == NO_STATUS && reason.is_empty())) {
            return Err(LocalProtocolError(
                "close code must be 1000-1003, 1007-1014 or 3000-4999",
            ));
        }
        if reason.len() > MAX_CONTROL_PAYLOAD - 2 {
            return Err(LocalProtocolError("close reason is longer than 123 bytes"));
        }
        if self.output.state == State::Open {
            self.output.write_close(code, reason);
            self.output.state = State::Closing;
        }
        Ok(())
    }

    /// Takes the bytes to write to the transport, in order. The `Drain`
    /// gives them as one slice through `as_slice`, and empties the queue
    /// when dropped.
    #[must_use = "the bytes leave the queue even if they are not written"]
    pub fn data_to_send(&mut self) -> std::vec::Drain<'_, u8> {
        if self.output.out.is_empty() {
            self.output.out.shrink_to(RETAINED);
        }
        self.output.write_pong();
        self.output.unsent_pongs = 0;
        self.output.out.drain(..)
    }
}

/// Close codes that may appear in a Close frame: those RFC 6455 Section 7.4.1
/// defines for the wire, the three registered since (1012 to 1014), and the
/// ranges left to libraries and applications.
fn is_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// How many Pings are answered one by one between two takes of the output.
/// 60 is Node's ws default for pending automatic Pongs (`maxPendingAutoPongs`).
/// Autobahn case 2.10 sends ten Pings at once and expects ten Pongs.
const MAX_UNSENT_PONGS: usize = 60;

/// The most a frame header makes the assembly buffer reserve. The length is
/// the peer's word, and with no message limit a failed allocation would
/// abort the process.
const MAX_RESERVE: usize = 1 << 24;

/// How much capacity an idle buffer keeps. One large message must not pin
/// its size in memory for the rest of the connection's life.
const RETAINED: usize = 1 << 16;

const INVALID_TEXT: Failure = Failure::invalid_data("invalid UTF-8 in text message");
const MESSAGE_TOO_BIG: Failure = Failure::too_big("message too big");

/// What `Input::advance` found, as positions rather than borrows.
enum Parsed {
    Data {
        text: bool,
        payload: Payload,
        finished: bool,
    },
    Ping(Range<usize>),
    Pong(Range<usize>),
    Close,
}

/// Where the payload of a data event lies.
enum Payload {
    /// A whole unfragmented message, still in the receive buffer.
    Received(Range<usize>),
    /// The first bytes of the assembly buffer.
    Assembled(usize),
}

/// A data frame whose payload is being consumed as it arrives.
struct Frame {
    remaining: usize,
    /// The masking key, rotated to the next payload byte.
    mask: Option<[u8; 4]>,
    fin: bool,
}

/// The receiving half: the bytes events borrow from.
struct Input {
    /// Received bytes; those before `pos` are parsed.
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    frame: Option<Frame>,
    /// Payload of the message in progress, unmasked and decompressed.
    message: Vec<u8>,
    /// How much of `message` the last event returned; dropped on the next call.
    delivered: usize,
    /// How much of a text `message` is known to be valid UTF-8.
    valid: usize,
    /// Whether the message in progress is text, or `None` between messages.
    text: Option<bool>,
    compressed: bool,
    fragments: usize,
    /// Payload bytes of the message in progress, after decompression.
    size: usize,
    inflater: Option<Inflater>,
    expect_mask: bool,
    max_message_size: usize,
    max_fragments: usize,
    partial: bool,
}

impl Input {
    fn payload(&self, payload: Payload) -> &[u8] {
        match payload {
            Payload::Received(range) => &self.buf[range],
            Payload::Assembled(len) => &self.message[..len],
        }
    }

    fn advance(&mut self, output: &mut Output) -> Option<Parsed> {
        if self.delivered > 0 {
            self.message.drain(..self.delivered);
            self.message.shrink_to(RETAINED);
            self.valid = self.valid.saturating_sub(self.delivered);
            self.delivered = 0;
        }
        loop {
            if output.close.is_some() {
                // Nothing follows the Close event, whatever else arrived.
                self.buf.clear();
                self.pos = 0;
                return (!std::mem::replace(&mut output.close_delivered, true))
                    .then_some(Parsed::Close);
            }
            let step = if self.frame.is_some() {
                self.read_payload(output)
            } else {
                self.read_header(output)
            };
            match step {
                Ok(Some(parsed)) => return Some(parsed),
                Ok(None) => {}
                Err(Step::Fail(failure)) => output.fail(failure),
                Err(Step::NeedData) if self.eof => output.close = Some((ABNORMAL, String::new())),
                Err(Step::NeedData) => return None,
            }
        }
    }

    /// Reads a frame header, and the whole frame when it need not be
    /// streamed. `Ok(None)` means progress without an event.
    fn read_header(&mut self, output: &mut Output) -> Result<Option<Parsed>, Step> {
        let header = frame::parse_header(&self.buf[self.pos..])?.ok_or(Step::NeedData)?;
        if header.mask.is_some() != self.expect_mask {
            return Err(Step::Fail(if self.expect_mask {
                Failure::protocol("unmasked frame from a client")
            } else {
                Failure::protocol("masked frame from a server")
            }));
        }
        // RSV1 marks the first frame of a compressed message (RFC 7692).
        let compressible =
            output.deflate.is_some() && matches!(header.opcode, OpCode::Text | OpCode::Binary);
        if header.rsv1 && !compressible {
            return Err(Step::Fail(Failure::protocol("reserved bits set")));
        }
        let len = usize::try_from(header.len).map_err(|_| MESSAGE_TOO_BIG)?;

        let text = match (header.opcode, self.text) {
            (OpCode::Ping, _) => {
                let payload = self.whole_frame(&header, len).ok_or(Step::NeedData)?;
                output.answer_ping(&self.buf[payload.clone()]);
                return Ok(Some(Parsed::Ping(payload)));
            }
            (OpCode::Pong, _) => {
                let payload = self.whole_frame(&header, len).ok_or(Step::NeedData)?;
                return Ok(Some(Parsed::Pong(payload)));
            }
            (OpCode::Close, _) => {
                let payload = self.whole_frame(&header, len).ok_or(Step::NeedData)?;
                output.receive_close(&self.buf[payload])?;
                return Ok(None);
            }
            (OpCode::Continuation, None) => {
                return Err(Step::Fail(Failure::protocol(
                    "continuation frame without a message",
                )));
            }
            (OpCode::Text | OpCode::Binary, Some(_)) => {
                return Err(Step::Fail(Failure::protocol(
                    "new message inside a fragmented one",
                )));
            }
            (OpCode::Continuation, Some(text)) => text,
            (OpCode::Text | OpCode::Binary, None) => {
                self.compressed = header.rsv1;
                self.fragments = 0;
                self.size = 0;
                header.opcode == OpCode::Text
            }
        };
        self.fragments += 1;
        if self.fragments > self.max_fragments {
            return Err(Step::Fail(Failure::too_big("too many fragments")));
        }
        // A compressed frame is measured as it is inflated instead.
        if !self.compressed {
            if len > self.max_message_size - self.size {
                return Err(Step::Fail(MESSAGE_TOO_BIG));
            }
            self.size += len;
        }

        // An unfragmented, uncompressed message that is here in full is
        // returned from where it lies.
        if header.fin
            && header.opcode != OpCode::Continuation
            && !self.compressed
            && let Some(payload) = self.whole_frame(&header, len)
        {
            return Ok(Some(Parsed::Data {
                text,
                payload: Payload::Received(payload),
                finished: true,
            }));
        }
        if !self.compressed {
            // Room for the declared payload at once, instead of growing to
            // it by doubling and copying.
            self.message.reserve(len.min(MAX_RESERVE));
        }
        self.text = Some(text);
        self.pos += header.size;
        self.frame = Some(Frame {
            remaining: len,
            mask: header.mask,
            fin: header.fin,
        });
        Ok(None)
    }

    /// Consumes the frame at `pos` if all of it has arrived, and returns
    /// where its unmasked payload lies.
    fn whole_frame(&mut self, header: &Header, len: usize) -> Option<Range<usize>> {
        let start = self.pos + header.size;
        if self.buf.len() - start < len {
            return None;
        }
        let payload = start..start + len;
        self.pos = payload.end;
        if let Some(key) = header.mask {
            frame::apply_mask(&mut self.buf[payload.clone()], key);
        }
        Some(payload)
    }

    /// Moves what has arrived of the current frame's payload into `message`.
    fn read_payload(&mut self, output: &Output) -> Result<Option<Parsed>, Step> {
        let Some(frame) = &mut self.frame else {
            return Ok(None);
        };
        let len = frame.remaining.min(self.buf.len() - self.pos);
        if len == 0 && frame.remaining > 0 {
            return Err(Step::NeedData);
        }
        let chunk = &mut self.buf[self.pos..self.pos + len];
        if let Some(key) = &mut frame.mask {
            frame::apply_mask(chunk, *key);
            key.rotate_left(len % 4);
        }
        self.pos += len;
        frame.remaining -= len;
        let frame_done = frame.remaining == 0;
        let finished = frame_done && frame.fin;
        if frame_done {
            self.frame = None;
        }

        if self.compressed {
            let inflater = match (&mut self.inflater, &output.deflate) {
                (Some(inflater), _) => inflater,
                (inflater @ None, Some(params)) => {
                    inflater.insert(params.inflater(output.role == Role::Server))
                }
                // Unreachable: only a negotiated extension lets RSV1 through.
                (None, None) => return Err(Step::Fail(Failure::protocol("reserved bits set"))),
            };
            let before = self.message.len();
            let budget = self.max_message_size - self.size;
            let inflated = inflater.inflate(chunk, &mut self.message, budget, finished);
            self.size += self.message.len() - before;
            if let Err(error) = inflated {
                // Report the first failure in the stream, so how the
                // transport cut the input cannot change it: invalid text
                // within the limit comes before what the inflater hit later.
                if self.text == Some(true) {
                    let over = self.size.saturating_sub(self.max_message_size);
                    self.check_text(self.message.len() - over)?;
                }
                return Err(Step::Fail(match error {
                    InflateError::TooBig => MESSAGE_TOO_BIG,
                    // RFC 7692 names no code for this; 1007 is the one for
                    // data "not consistent with the type of the message".
                    InflateError::Corrupt => Failure::invalid_data("invalid compressed data"),
                }));
            }
        } else {
            self.message.extend_from_slice(chunk);
        }

        let text = self.text == Some(true);
        if finished {
            // The event validates the whole message as it makes the `&str`.
            self.text = None;
            self.delivered = self.message.len();
        } else {
            let mut ready = self.message.len();
            if text {
                // Invalid UTF-8 fails the connection (RFC 6455 Section 8.1)
                // as soon as it arrives, not at the end of the message; a
                // character that is still incomplete is kept back.
                self.check_text(ready)?;
                ready = self.valid;
            }
            if !self.partial || ready == 0 {
                return Ok(None);
            }
            self.delivered = ready;
        }
        Ok(Some(Parsed::Data {
            text,
            payload: Payload::Assembled(self.delivered),
            finished,
        }))
    }

    /// Extends the valid prefix of a text `message` over the complete
    /// characters before `end`, failing on an invalid byte.
    fn check_text(&mut self, end: usize) -> Result<(), Step> {
        match compat::from_utf8(&self.message[self.valid..end]) {
            Ok(_) => self.valid = end,
            Err(error) if error.error_len().is_some() => return Err(Step::Fail(INVALID_TEXT)),
            Err(error) => self.valid += error.valid_up_to(),
        }
        Ok(())
    }
}

/// Why `Input` stopped without an event.
enum Step {
    NeedData,
    Fail(Failure),
}

impl From<Failure> for Step {
    fn from(failure: Failure) -> Self {
        Self::Fail(failure)
    }
}

/// The sending half, and the connection state.
struct Output {
    role: Role,
    state: State,
    /// Frames ready for the transport.
    out: Vec<u8>,
    /// The masking keys of a client.
    masks: Option<Masks>,
    deflate: Option<DeflateParams>,
    deflater: Option<Deflater>,
    /// Compressed payload of the frame being written.
    scratch: Vec<u8>,
    /// The opcode of the fragmented message being sent and whether it is
    /// compressed.
    sending: Option<(OpCode, bool)>,
    /// Pongs written since the output was last taken. Each Ping is answered
    /// at once, in order with what the caller sends, up to
    /// `MAX_UNSENT_PONGS`.
    unsent_pongs: usize,
    /// Past that limit, the payload of the Pong owed to the latest Ping,
    /// written when the output is taken or before a Close frame: a newer
    /// Ping replaces an unsent answer, so a flood of Pings cannot grow the
    /// output (RFC 6455 Section 5.5.3 allows answering only the most recent
    /// one).
    pong: Vec<u8>,
    pong_pending: bool,
    close_sent: bool,
    /// The code and reason of the Close event, once the connection is ending.
    close: Option<(u16, String)>,
    close_delivered: bool,
}

impl Output {
    fn mask(&mut self) -> Option<[u8; 4]> {
        self.masks.as_mut().map(Masks::next)
    }

    fn check_open(&self) -> Result<(), LocalProtocolError> {
        match self.state {
            State::Open => Ok(()),
            State::Closing => Err(LocalProtocolError("the connection is closing")),
            State::Closed => Err(LocalProtocolError("the connection is closed")),
        }
    }

    fn send_message(
        &mut self,
        opcode: OpCode,
        data: &[u8],
        fin: bool,
    ) -> Result<(), LocalProtocolError> {
        self.check_open()?;
        let (opcode, compressed, rsv1) = match self.sending {
            Some((sending, _)) if sending != opcode => {
                return Err(LocalProtocolError(
                    "a fragmented message of the other type is being sent",
                ));
            }
            Some((_, compressed)) => (OpCode::Continuation, compressed, 0),
            None if self.deflate.is_some() => (opcode, true, RSV1),
            None => (opcode, false, 0),
        };
        self.sending = match (fin, self.sending) {
            (true, _) => None,
            (false, None) => Some((opcode, compressed)),
            (false, sending) => sending,
        };
        let flags = if fin { FIN } else { 0 } | rsv1;
        let mask = self.mask();
        if compressed {
            let deflater = match (&mut self.deflater, &self.deflate) {
                (Some(deflater), _) => deflater,
                (deflater @ None, Some(params)) => {
                    deflater.insert(params.deflater(self.role == Role::Server))
                }
                (None, None) => unreachable!("compression requires negotiated parameters"),
            };
            self.scratch.clear();
            deflater.deflate(data, &mut self.scratch, fin);
            frame::write_frame(&mut self.out, flags, opcode, &self.scratch, mask);
            self.scratch.shrink_to(RETAINED);
        } else {
            frame::write_frame(&mut self.out, flags, opcode, data, mask);
        }
        Ok(())
    }

    fn send_control(&mut self, opcode: OpCode, data: &[u8]) -> Result<(), LocalProtocolError> {
        self.check_open()?;
        if data.len() > MAX_CONTROL_PAYLOAD {
            return Err(LocalProtocolError(
                "control frame payload is longer than 125 bytes",
            ));
        }
        let mask = self.mask();
        frame::write_frame(&mut self.out, FIN, opcode, data, mask);
        Ok(())
    }

    fn answer_ping(&mut self, data: &[u8]) {
        // Once this endpoint sent its Close frame, it writes nothing more.
        if self.close_sent {
            return;
        }
        if self.unsent_pongs < MAX_UNSENT_PONGS {
            self.unsent_pongs += 1;
            let mask = self.mask();
            frame::write_frame(&mut self.out, FIN, OpCode::Pong, data, mask);
        } else {
            self.pong.clear();
            self.pong.extend_from_slice(data);
            self.pong_pending = true;
        }
    }

    fn write_pong(&mut self) {
        if std::mem::take(&mut self.pong_pending) {
            let mask = self.mask();
            frame::write_frame(&mut self.out, FIN, OpCode::Pong, &self.pong, mask);
        }
    }

    /// Writes a Close frame; 1005 writes one without a code. The payload
    /// must fit a control frame.
    fn write_close(&mut self, code: u16, reason: &str) {
        self.write_pong();
        let mut payload = [0; MAX_CONTROL_PAYLOAD];
        let mut len = 0;
        if code != NO_STATUS {
            payload[..2].copy_from_slice(&code.to_be_bytes());
            payload[2..2 + reason.len()].copy_from_slice(reason.as_bytes());
            len = 2 + reason.len();
        }
        let mask = self.mask();
        frame::write_frame(&mut self.out, FIN, OpCode::Close, &payload[..len], mask);
        self.close_sent = true;
    }

    /// Handles the peer's Close frame (RFC 6455 Sections 5.5.1 and 7.4).
    fn receive_close(&mut self, payload: &[u8]) -> Result<(), Failure> {
        let (code, reason) = match payload {
            [] => (NO_STATUS, ""),
            [_] => return Err(Failure::protocol("close frame with a 1-byte payload")),
            [high, low, reason @ ..] => {
                let code = u16::from_be_bytes([*high, *low]);
                if !is_close_code(code) {
                    return Err(Failure::protocol("invalid close code"));
                }
                let reason = basic::from_utf8(reason)
                    .map_err(|_| Failure::invalid_data("invalid UTF-8 in close reason"))?;
                (code, reason)
            }
        };
        if !self.close_sent {
            // "The endpoint typically echos the status code it received."
            self.write_close(code, "");
        }
        self.close = Some((code, reason.to_owned()));
        if self.role == Role::Server {
            self.state = State::Closed;
        } else if self.state == State::Open {
            self.state = State::Closing;
        }
        Ok(())
    }

    /// Fails the connection (RFC 6455 Section 7.1.7): sends a Close frame
    /// unless one went out already, and ends the connection.
    fn fail(&mut self, failure: Failure) {
        if !self.close_sent {
            self.write_close(failure.code, failure.reason);
        }
        self.close = Some((failure.code, failure.reason.to_owned()));
        self.state = State::Closed;
    }

    fn close_event(&self) -> Event<'_> {
        let (code, reason) = self
            .close
            .as_ref()
            .map_or((ABNORMAL, ""), |(code, reason)| (*code, reason));
        Event::Close { code, reason }
    }
}

/// Masking keys, which RFC 6455 Section 5.3 wants unpredictable and "derived
/// from a strong source of entropy": bytes straight from the operating
/// system's CSPRNG, fetched a block at a time to spare a system call per frame.
struct Masks {
    pool: [u8; 256],
    next: usize,
}

impl Masks {
    fn new() -> Self {
        Self {
            pool: [0; 256],
            next: 256,
        }
    }

    fn next(&mut self) -> [u8; 4] {
        if self.next == self.pool.len() {
            getrandom::fill(&mut self.pool).expect("the operating system provides random bytes");
            self.next = 0;
        }
        let pool = &self.pool[self.next..];
        self.next += 4;
        [pool[0], pool[1], pool[2], pool[3]]
    }
}
