#![no_main]

mod common;

use common::{Ev, drain, messages};
use libfuzzer_sys::fuzz_target;
use wsrs::{Config, Connection, DeflateParams, Role, State};

fn config(control: [u8; 2]) -> Config {
    let [flags, deflate] = control;
    let mut config = Config::default();
    config.max_message_size = None;
    config.max_fragments = None;
    config.partial_messages = flags & 0x10 != 0;
    if flags & 0x20 != 0 {
        let params = DeflateParams::default()
            .with_server_no_context_takeover(deflate & 0x40 != 0)
            .with_client_no_context_takeover(deflate & 0x80 != 0)
            .with_server_max_window_bits(8 + (deflate & 0x07))
            .and_then(|value| value.with_client_max_window_bits(8 + (deflate >> 3 & 0x07)))
            .and_then(|value| value.with_level(u32::from(flags & 0x0F).min(9)));
        config.deflate = Some(params.expect("the parameters are in range"));
    }
    config
}

/// Applies the operations `script` encodes to `sender` and returns the
/// events its peer must see. An operation is a byte that selects it, a
/// length byte, and that many bytes of payload.
fn send(sender: &mut Connection, mut script: &[u8]) -> Vec<Ev> {
    let mut expected = Vec::new();
    // The type of the fragmented message being sent.
    let mut sending = None;
    while let [operation, len, rest @ ..] = script {
        let (payload, rest) = rest.split_at(usize::from(*len).min(rest.len()));
        script = rest;
        let open = sender.state() == State::Open;
        let fin = operation & 0x08 != 0;
        let text = operation & 0x07 == 0;
        match operation & 0x07 {
            0 | 1 => {
                let string = String::from_utf8_lossy(payload);
                let result = match (text, fin) {
                    (true, true) => sender.send_text(&string),
                    (true, false) => sender.send_text_partial(&string),
                    (false, true) => sender.send_binary(payload),
                    (false, false) => sender.send_binary_partial(payload),
                };
                // A message of the other type cannot start inside one.
                assert_eq!(
                    result.is_ok(),
                    open && sending.is_none_or(|kind| kind == text)
                );
                if result.is_ok() {
                    sending = (!fin).then_some(text);
                    expected.push(if text {
                        Ev::Text(string.into_owned(), fin)
                    } else {
                        Ev::Binary(payload.to_vec(), fin)
                    });
                }
            }
            2 | 3 => {
                let payload = &payload[..payload.len().min(125)];
                let result = if operation & 0x07 == 2 {
                    expected.push(Ev::Ping(payload.to_vec()));
                    sender.send_ping(payload)
                } else {
                    expected.push(Ev::Pong(payload.to_vec()));
                    sender.send_pong(payload)
                };
                assert_eq!(result.is_ok(), open);
                if result.is_err() {
                    expected.pop();
                }
            }
            4 => {
                let code = [1000, 1001, 1005, 1011, 3000, 4999][usize::from(*len) % 6];
                let reason = String::from_utf8_lossy(&payload[..payload.len().min(40)]);
                let reason = if code == 1005 { "" } else { &*reason };
                assert_eq!(sender.close(code, reason), Ok(()));
                if open {
                    expected.push(Ev::Close(code, reason.to_owned()));
                }
            }
            // Caller errors change nothing.
            5 => assert!(sender.send_ping(&[0; 126]).is_err()),
            6 => assert!(sender.close(1006, "").is_err()),
            _ => assert!(sender.close(1000, &"x".repeat(124)).is_err()),
        }
    }
    expected
}

/// Sends the script from one role to the other, cut into `chunk_size` pieces.
fn exchange(from: Role, control: [u8; 2], script: &[u8], chunk_size: usize) {
    let to = if from == Role::Client {
        Role::Server
    } else {
        Role::Client
    };
    let mut sender = Connection::new(from, config(control));
    let mut receiver = Connection::new(to, config(control));
    let expected = send(&mut sender, script);
    let closed = expected.last().is_some_and(Ev::is_close);

    let wire: Vec<u8> = sender.data_to_send().collect();
    let (mut events, mut replies) = (Vec::new(), Vec::new());
    for chunk in wire.chunks(chunk_size) {
        receiver.receive_data(chunk);
        drain(&mut receiver, &mut events, wire.len() + 2);
        replies.extend(receiver.data_to_send());
    }
    assert_eq!(messages(&events), messages(&expected));
    if control[0] & 0x10 == 0 {
        // Sent fragments arrive as whole messages.
        assert_eq!(messages(&events), events);
    }

    // The receiver's own replies are valid for the sender: Pongs for the
    // Pings, then the Close that echoes the code.
    sender.receive_data(&replies);
    let mut answers = Vec::new();
    drain(&mut sender, &mut answers, replies.len() + 2);
    match answers.pop_if(|answer| answer.is_close()) {
        Some(Ev::Close(code, reason)) => {
            let Some(Ev::Close(sent, _)) = expected.last() else {
                panic!("the peer closed a connection that was not closed");
            };
            assert_eq!((code, reason.as_str()), (*sent, ""));
        }
        _ => assert!(!closed, "the Close frame was not answered"),
    }
    for answer in &answers {
        let Ev::Pong(data) = answer else {
            panic!("{answer:?} is not an answer to anything sent");
        };
        assert!(expected.contains(&Ev::Ping(data.clone())));
    }
}

// What one connection sends, the other receives unchanged, in both
// directions, under every permessage-deflate setting, however the messages
// are fragmented and wherever the transport cuts the bytes.
fuzz_target!(|input: &[u8]| {
    let [flags, deflate, script @ ..] = input else {
        return;
    };
    let control = [*flags, *deflate];
    for from in [Role::Client, Role::Server] {
        exchange(from, control, script, usize::MAX);
        exchange(from, control, script, usize::from(deflate & 0x3F) + 1);
    }
});
