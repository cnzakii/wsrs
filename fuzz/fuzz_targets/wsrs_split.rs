#![no_main]

mod common;

use common::{Ev, config, drain, frames, messages, role};
use libfuzzer_sys::fuzz_target;
use wsrs::{Connection, Role, State};

#[derive(Debug, PartialEq)]
struct Outcome {
    /// The events, with the pieces of partial messages joined.
    events: Vec<Ev>,
    /// What the connection sent, taken once at the end: taking it more often
    /// lets more Pongs out, since past 60 unsent ones a newer Ping replaces
    /// the last.
    sent: Vec<(u8, Vec<u8>)>,
    state: State,
}

fn finish(mut connection: Connection, events: &[Ev], control: u8) -> Outcome {
    let sent: Vec<u8> = connection.data_to_send().collect();
    Outcome {
        events: messages(events),
        sent: frames(&sent, role(control) == Role::Client),
        state: connection.state(),
    }
}

/// Feeds `wire` in pieces of `chunk_size` bytes, then the end of input.
fn run(control: u8, wire: &[u8], chunk_size: usize) -> Outcome {
    let mut connection = Connection::new(role(control), config(control));
    let mut events = Vec::new();
    for chunk in wire.chunks(chunk_size) {
        connection.receive_data(chunk);
        drain(&mut connection, &mut events, wire.len() + 2);
    }
    connection.receive_eof();
    drain(&mut connection, &mut events, wire.len() + 2);
    finish(connection, &events, control)
}

/// Delivers every byte and the end of input before the first poll.
fn run_eof_first(control: u8, wire: &[u8]) -> Outcome {
    let mut connection = Connection::new(role(control), config(control));
    connection.receive_data(wire);
    connection.receive_eof();
    let mut events = Vec::new();
    drain(&mut connection, &mut events, wire.len() + 2);
    finish(connection, &events, control)
}

// Where the transport cuts the byte stream changes nothing: the same bytes
// give the same events, the same replies and the same final state, whether
// they arrive at once, a few at a time, or all before the first poll. Nor
// does partial delivery change which messages arrive.
fuzz_target!(|input: &[u8]| {
    let Some((&control, wire)) = input.split_first() else {
        return;
    };
    let whole = run(control, wire, wire.len().max(1));
    assert_eq!(whole, run(control, wire, usize::from(control & 0x0F) + 1));
    assert_eq!(whole, run(control, wire, 1));
    assert_eq!(whole, run_eof_first(control, wire));
    assert_eq!(whole, run(control ^ 0x10, wire, wire.len().max(1)));
});
