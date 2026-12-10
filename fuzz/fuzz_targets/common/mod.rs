// Each fuzz binary imports only the helpers needed by its own oracle.
#![allow(dead_code)]

use wsrs::{Config, Connection, DeflateParams, Event, Role, State};

/// The limits of a connection made with the `0x80` control bit.
pub(crate) const SMALL_MESSAGE: usize = 512;
pub(crate) const SMALL_FRAGMENTS: usize = 8;

/// An event without its borrow of the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ev {
    Text(String, bool),
    Binary(Vec<u8>, bool),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(u16, String),
}

impl Ev {
    pub(crate) fn is_close(&self) -> bool {
        matches!(self, Self::Close(..))
    }
}

pub(crate) fn role(control: u8) -> Role {
    if control & 0x40 == 0 {
        Role::Server
    } else {
        Role::Client
    }
}

/// `0x20` negotiates permessage-deflate, `0x10` delivers partial messages
/// and `0x80` sets small limits.
pub(crate) fn config(control: u8) -> Config {
    let mut config = Config::default();
    if control & 0x20 != 0 {
        config.deflate = Some(DeflateParams::default());
    }
    config.partial_messages = control & 0x10 != 0;
    if control & 0x80 != 0 {
        config.max_message_size = Some(SMALL_MESSAGE);
        config.max_fragments = Some(SMALL_FRAGMENTS);
    }
    config
}

fn rank(state: State) -> u8 {
    match state {
        State::Open => 0,
        State::Closing => 1,
        State::Closed => 2,
    }
}

/// Takes every event that is ready, checking what holds on any input: the
/// state only moves forward, Close is the last event, and the events are
/// bounded by `budget`, so a read cannot loop without consuming input.
pub(crate) fn drain(connection: &mut Connection, events: &mut Vec<Ev>, budget: usize) {
    let mut state = connection.state();
    loop {
        let closed = events.last().is_some_and(Ev::is_close);
        let event = match connection.next_event() {
            None => break,
            Some(Event::Text { data, finished }) => Ev::Text(data.to_owned(), finished),
            Some(Event::Binary { data, finished }) => Ev::Binary(data.to_owned(), finished),
            Some(Event::Ping(data)) => Ev::Ping(data.to_owned()),
            Some(Event::Pong(data)) => Ev::Pong(data.to_owned()),
            Some(Event::Close { code, reason }) => Ev::Close(code, reason.to_owned()),
        };
        assert!(!closed, "{event:?} followed the Close event");
        events.push(event);
        assert!(events.len() <= budget, "more events than input allows");
        let next = connection.state();
        assert!(rank(next) >= rank(state), "{state:?} went back to {next:?}");
        state = next;
    }
    if events.last().is_some_and(Ev::is_close) {
        assert_ne!(connection.state(), State::Open);
    }
}

/// Joins the pieces of partial messages, so that deliveries which differ
/// only in where a message was cut compare equal. A message that never
/// finished is dropped: how much of it was delivered before the connection
/// ended depends on the cuts.
pub(crate) fn messages(events: &[Ev]) -> Vec<Ev> {
    let mut joined = Vec::new();
    let (mut text, mut binary) = (String::new(), Vec::new());
    for event in events {
        match event {
            Ev::Text(data, finished) => {
                text.push_str(data);
                if *finished {
                    joined.push(Ev::Text(std::mem::take(&mut text), true));
                }
            }
            Ev::Binary(data, finished) => {
                binary.extend_from_slice(data);
                if *finished {
                    joined.push(Ev::Binary(std::mem::take(&mut binary), true));
                }
            }
            other => joined.push(other.clone()),
        }
    }
    joined
}

/// Splits what a connection sent into `(first byte, unmasked payload)`,
/// checking that every frame is whole, masked exactly when `masked`, and has
/// its length in the shortest form.
pub(crate) fn frames(mut wire: &[u8], masked: bool) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while let [first, second, rest @ ..] = wire {
        assert_eq!(second & 0x80 != 0, masked, "wrong masking direction");
        let (len, rest) = match second & 0x7F {
            126 => {
                let (len, rest) = rest.split_first_chunk::<2>().expect("whole header");
                let len = usize::from(u16::from_be_bytes(*len));
                assert!(len >= 126, "length not minimal");
                (len, rest)
            }
            127 => {
                let (len, rest) = rest.split_first_chunk::<8>().expect("whole header");
                let len = usize::try_from(u64::from_be_bytes(*len)).expect("length fits");
                assert!(len > 0xFFFF, "length not minimal");
                (len, rest)
            }
            len => (usize::from(len), rest),
        };
        let (key, rest) = if masked {
            let (key, rest) = rest.split_first_chunk::<4>().expect("whole header");
            (*key, rest)
        } else {
            ([0; 4], rest)
        };
        let (payload, rest) = rest.split_at_checked(len).expect("whole payload");
        let payload = payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k);
        frames.push((*first, payload.collect()));
        wire = rest;
    }
    assert!(wire.is_empty(), "trailing byte after the last frame");
    frames
}
