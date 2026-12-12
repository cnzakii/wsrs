#![no_main]

mod common;

use common::{Ev, SMALL_MESSAGE, config, drain, frames, messages, role};
use libfuzzer_sys::fuzz_target;
use wsrs::{Connection, Role, State};

const PONG: u8 = 0x8A;
const CLOSE: u8 = 0x88;
/// The longest control frame: a header, a masking key and 125 bytes.
const CONTROL_FRAME: usize = 2 + 4 + 125;

// Arbitrary peer bytes never panic, and whatever they are: the events end
// with exactly one Close, nothing follows it, the connection answers with
// Pongs and at most one final Close frame, and the limits hold.
fuzz_target!(|input: &[u8]| {
    let Some((&control, wire)) = input.split_first() else {
        return;
    };
    let role = role(control);
    let mut connection = Connection::new(role, config(control));
    let budget = wire.len() + 2;
    let (mut events, mut output) = (Vec::new(), Vec::new());

    for chunk in wire.chunks(usize::from(control & 0x0F) * 7 + 1) {
        connection.receive_data(chunk);
        drain(&mut connection, &mut events, budget);
        let sent = connection.data_to_send();
        // One read is answered with the latest Pong and a Close at most,
        // however many Pings it held.
        assert!(sent.len() <= 2 * CONTROL_FRAME);
        output.extend(sent);
    }
    connection.receive_eof();
    assert_eq!(connection.state(), State::Closed);
    drain(&mut connection, &mut events, budget);
    output.extend(connection.data_to_send());

    let Some(Ev::Close(code, _)) = events.last() else {
        panic!("the events do not end with Close: {events:?}");
    };
    assert!(matches!(code, 1000..=1003 | 1005..=1014 | 3000..=4999));
    assert_eq!(events.iter().filter(|event| event.is_close()).count(), 1);

    // The connection is over: input is discarded and nothing can be sent.
    connection.receive_data(wire);
    assert!(connection.next_event().is_none());
    assert!(connection.send_text("late").is_err());
    assert!(connection.send_binary(b"late").is_err());
    assert!(connection.send_ping(b"").is_err());
    assert!(connection.send_pong(b"").is_err());
    assert_eq!(connection.close(1000, ""), Ok(()));
    assert_eq!(connection.data_to_send().len(), 0);
    assert_eq!(connection.state(), State::Closed);

    let mut sent = frames(&output, role == Role::Client);
    // 1006 stands for a transport that ended without a Close frame, so none
    // was received and none was owed; any other code went out in one.
    match (sent.pop_if(|(first, _)| *first == CLOSE), *code) {
        (None, 1006) => {}
        (Some((_, payload)), 1005) => assert!(payload.is_empty()),
        (Some((_, payload)), code) => assert_eq!(payload[..2], code.to_be_bytes()),
        (None, code) => panic!("no Close frame was sent for {code}"),
    }
    let pings: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Ev::Ping(data) => Some(data),
            _ => None,
        })
        .collect();
    assert!(sent.len() <= pings.len());
    for (first, payload) in &sent {
        assert_eq!(*first, PONG, "only Pongs precede the Close frame");
        assert!(pings.contains(&payload));
    }

    if control & 0x80 != 0 {
        let mut size = 0;
        for event in &events {
            let (len, finished) = match event {
                Ev::Text(data, finished) => (data.len(), *finished),
                Ev::Binary(data, finished) => (data.len(), *finished),
                _ => continue,
            };
            size += len;
            assert!(size <= SMALL_MESSAGE, "a message passed the limit");
            if finished {
                size = 0;
            }
        }
    }
    // Without partial delivery every data event is a whole message.
    if control & 0x10 == 0 {
        assert_eq!(messages(&events), events);
    }
});
