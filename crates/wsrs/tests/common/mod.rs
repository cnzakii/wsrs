//! What the integration tests share: connections, frames built by hand for
//! what a correct peer never sends, and events without their borrow.

// Each test binary uses only the helpers its own tests need.
#![allow(dead_code)]

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};
use wsrs::{Config, Connection, DeflateParams, Event, Role, State};

/// An event without its borrow of the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ev {
    Text(String, bool),
    Binary(Vec<u8>, bool),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(u16, String),
}

/// A whole text message.
pub fn text(data: &str) -> Ev {
    Ev::Text(data.to_owned(), true)
}

/// A piece of a text message that does not end it.
pub fn text_piece(data: &str) -> Ev {
    Ev::Text(data.to_owned(), false)
}

/// A whole binary message.
pub fn binary(data: &[u8]) -> Ev {
    Ev::Binary(data.to_vec(), true)
}

/// A piece of a binary message that does not end it.
pub fn binary_piece(data: &[u8]) -> Ev {
    Ev::Binary(data.to_vec(), false)
}

pub fn ping(data: &[u8]) -> Ev {
    Ev::Ping(data.to_vec())
}

pub fn pong(data: &[u8]) -> Ev {
    Ev::Pong(data.to_vec())
}

pub fn close(code: u16, reason: &str) -> Ev {
    Ev::Close(code, reason.to_owned())
}

/// The default settings with `edit` applied.
pub fn config(edit: impl FnOnce(&mut Config)) -> Config {
    let mut config = Config::default();
    edit(&mut config);
    config
}

pub fn server() -> Connection {
    Connection::new(Role::Server, Config::default())
}

pub fn client() -> Connection {
    Connection::new(Role::Client, Config::default())
}

pub fn server_with(edit: impl FnOnce(&mut Config)) -> Connection {
    Connection::new(Role::Server, config(edit))
}

pub fn client_with(edit: impl FnOnce(&mut Config)) -> Connection {
    Connection::new(Role::Client, config(edit))
}

/// A connection with permessage-deflate under its default parameters.
pub fn deflating(role: Role) -> Connection {
    Connection::new(
        role,
        config(|config| config.deflate = Some(DeflateParams::default())),
    )
}

/// Takes the next event, if one is ready.
pub fn next(connection: &mut Connection) -> Option<Ev> {
    Some(match connection.next_event()? {
        Event::Text { data, finished } => Ev::Text(data.to_owned(), finished),
        Event::Binary { data, finished } => Ev::Binary(data.to_owned(), finished),
        Event::Ping(data) => Ev::Ping(data.to_owned()),
        Event::Pong(data) => Ev::Pong(data.to_owned()),
        Event::Close { code, reason } => Ev::Close(code, reason.to_owned()),
    })
}

/// Takes every event that is ready.
pub fn events(connection: &mut Connection) -> Vec<Ev> {
    std::iter::from_fn(|| next(connection)).collect()
}

/// Takes the bytes the connection wants written.
pub fn sent(connection: &mut Connection) -> Vec<u8> {
    connection.data_to_send().collect()
}

/// The events of one read.
pub fn receive(connection: &mut Connection, data: &[u8]) -> Vec<Ev> {
    connection.receive_data(data);
    events(connection)
}

/// The events of `wire` arriving in reads of `step` bytes.
pub fn feed(connection: &mut Connection, wire: &[u8], step: usize) -> Vec<Ev> {
    wire.chunks(step)
        .flat_map(|chunk| receive(connection, chunk))
        .collect()
}

/// What a connection made of its input.
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub events: Vec<Ev>,
    /// The frames it sent, as `frames` splits them.
    pub sent: Vec<(u8, Vec<u8>)>,
    pub state: State,
}

/// What a connection from `make` does with `wire`. Transport boundaries
/// carry no meaning, so the bytes are given whole and one at a time, and both
/// must come to the same.
pub fn read(make: impl Fn() -> Connection, wire: &[u8]) -> Outcome {
    let outcome = |step| {
        let mut connection = make();
        let events = feed(&mut connection, wire, step);
        Outcome {
            events,
            sent: frames(&sent(&mut connection)),
            state: connection.state(),
        }
    };
    let whole = outcome(wire.len().max(1));

    assert_eq!(outcome(1), whole, "one byte at a time");
    whole
}

/// The masking key of `frame`.
pub const KEY: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

/// One frame as a client sends it, masked with `KEY`. `first` is the byte
/// with FIN, RSV1 to RSV3 and the opcode.
pub fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
    frame_with(first, payload, Some(KEY), 0)
}

/// One frame as a server sends it.
pub fn unmasked(first: u8, payload: &[u8]) -> Vec<u8> {
    frame_with(first, payload, None, 0)
}

/// One frame built by hand. `wide` forces a 2- or 8-byte length field
/// whatever the length; 0 picks the shortest.
pub fn frame_with(first: u8, payload: &[u8], mask: Option<[u8; 4]>, wide: usize) -> Vec<u8> {
    let masked = if mask.is_some() { 0x80 } else { 0 };
    let size = payload.len();
    let mut frame = vec![first];
    if wide == 8 || (wide == 0 && size > 0xFFFF) {
        frame.push(masked | 127);
        frame.extend((size as u64).to_be_bytes());
    } else if wide == 2 || (wide == 0 && size > 125) {
        frame.push(masked | 126);
        frame.extend((size as u16).to_be_bytes());
    } else {
        frame.push(masked | size as u8);
    }
    match mask {
        Some(key) => {
            frame.extend(key);
            frame.extend(payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
        }
        None => frame.extend(payload),
    }
    frame
}

/// The header of a frame that declares `length` bytes of payload in a
/// 64-bit field, with a masking key and no payload.
pub fn header_declaring(first: u8, length: u64) -> Vec<u8> {
    let mut header = vec![first, 0xFF];
    header.extend(length.to_be_bytes());
    header.extend(KEY);
    header
}

/// The payload of a Close frame.
pub fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    [&code.to_be_bytes()[..], reason.as_bytes()].concat()
}

/// Splits what a connection sent into `(first byte, unmasked payload)`.
pub fn frames(mut wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while let [first, second, rest @ ..] = wire {
        let (size, rest) = match second & 0x7F {
            126 => (
                u16::from_be_bytes(rest[..2].try_into().unwrap()) as usize,
                &rest[2..],
            ),
            127 => (
                u64::from_be_bytes(rest[..8].try_into().unwrap()) as usize,
                &rest[8..],
            ),
            size => (size as usize, rest),
        };
        let (key, rest) = if second & 0x80 != 0 {
            (&rest[..4], &rest[4..])
        } else {
            (&[0; 4][..], rest)
        };
        let payload = rest[..size].iter().zip(key.iter().cycle());
        frames.push((*first, payload.map(|(b, k)| b ^ k).collect()));
        wire = &rest[size..];
    }
    assert!(wire.is_empty(), "half a frame header was sent");
    frames
}

/// The empty stored block that ends a sync flush, which a sender leaves out
/// and a receiver puts back (RFC 7692 Section 7.2).
const TAIL: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];

/// Compresses messages as one permessage-deflate sender would, with context
/// takeover: each ends with a sync flush whose tail is removed.
pub fn deflate(messages: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut compressor = Compress::new_with_window_bits(Compression::default(), false, 15);
    messages
        .iter()
        .map(|message| {
            let mut message = *message;
            let mut out = Vec::new();
            loop {
                out.reserve(message.len() / 2 + 64);
                let before = compressor.total_in();
                compressor
                    .compress_vec(message, &mut out, FlushCompress::Sync)
                    .unwrap();
                message = &message[(compressor.total_in() - before) as usize..];
                // Spare room after a call means the flush is complete.
                if message.is_empty() && out.len() < out.capacity() {
                    break;
                }
            }
            assert!(out.ends_with(&TAIL));
            out.truncate(out.len() - TAIL.len());
            out
        })
        .collect()
}

/// Bytes without a pattern, the same for the same `seed`: nothing in them
/// compresses and nothing matches the bytes of another seed.
pub fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        (state >> 24) as u8
    };
    (0..len).map(|_| next()).collect()
}

/// A stored DEFLATE block holding `data`.
pub fn stored(data: &[u8]) -> Vec<u8> {
    let size = data.len() as u16;
    let mut block = vec![0x00];
    block.extend(size.to_le_bytes());
    block.extend((!size).to_le_bytes());
    block.extend(data);
    block
}

/// The receiving end of one permessage-deflate sender, with a window of
/// exactly `2 ** window_bits` bytes: a reference further back is an error.
pub struct Inflater(Decompress);

impl Inflater {
    pub fn new(window_bits: u8) -> Self {
        Self(Decompress::new_with_window_bits(false, window_bits))
    }

    /// Inflates the payload of the sender's next message, or returns `None`
    /// when it is not a DEFLATE stream for this window.
    pub fn inflate(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        let input = [payload, &TAIL].concat();
        let mut input = input.as_slice();
        let mut out = Vec::new();
        loop {
            // One byte of room at a time: zlib copies a match from the
            // output of the same call without looking at its window, so
            // only a call that starts at the match is held to the limit.
            let mut byte = [0];
            let (consumed, produced) = (self.0.total_in(), self.0.total_out());
            self.0
                .decompress(input, &mut byte, FlushDecompress::Sync)
                .ok()?;
            input = &input[(self.0.total_in() - consumed) as usize..];
            if self.0.total_out() == produced {
                return input.is_empty().then_some(out);
            }
            out.push(byte[0]);
        }
    }
}
