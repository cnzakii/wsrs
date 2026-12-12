//! RFC 6455 and RFC 7692 requirements on frames and messages, by section,
//! through the public API only. Where another implementation's bug report or
//! advisory prompted a case, the comment cites it. The opening handshake is
//! in `handshake.rs`; what the RFCs leave to the engine is in `protocol.rs`.

mod common;

use common::*;
use std::collections::HashSet;
use wsrs::{Config, Connection, DeflateParams, Role, State};

const INVALID_TEXT: &str = "invalid UTF-8 in text message";
const RESERVED_BITS: &str = "reserved bits set";
const CLOSE_CODE: &str = "close code must be 1000-1003, 1007-1014 or 3000-4999";

/// Close codes that may appear in a Close frame: those of RFC 6455 Section
/// 7.4.1, the three registered with IANA since, and the ends of the ranges
/// of Section 7.4.2.
const WIRE_CODES: [u16; 16] = [
    1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 3999, 4000, 4999,
];

/// Codes that are reserved, unassigned, or stand for something that is not
/// a Close frame.
const OTHER_CODES: [u16; 12] = [
    0, 999, 1004, 1005, 1006, 1015, 1016, 1100, 2000, 2999, 5000, 65535,
];

/// Byte sequences that are not UTF-8.
const NOT_UTF8: [&[u8]; 12] = [
    // https://github.com/python-hyper/wsproto/issues/24: Python 2.7 decoded
    // surrogates; the bytes of Autobahn case 6.4.1.
    b"\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5\xed\xa0\x80edited",
    b"\xed\xa0\x80",         // U+D800
    b"\xed\xbf\xbf",         // U+DFFF
    b"\xc0\xaf",             // Overlong "/"
    b"\xe0\x80\xaf",         //
    b"\xf0\x80\x80\xaf",     //
    b"\xf4\x90\x80\x80",     // U+110000
    b"\xf8\x88\x80\x80\x80", // A 5-byte sequence
    b"\x80",                 // A continuation byte alone
    b"\xc3",                 // Cut short
    b"\xfe",
    b"\xff",
];

fn deflating_server() -> Connection {
    deflating(Role::Server)
}

/// The message of the error a call was refused with.
fn refusal(result: Result<(), wsrs::LocalProtocolError>) -> String {
    result.unwrap_err().to_string()
}

// RFC 6455 Section 5.7: the example frames, as a client and as a server
// receive them.
#[test]
fn the_example_frames_of_rfc_6455_are_read() {
    let from_server = [
        &b"\x81\x05Hello"[..],
        b"\x01\x03Hel\x80\x02lo",
        b"\x89\x05Hello",
        &[&b"\x82\x7e\x01\x00"[..], &[7; 256]].concat(),
        &[
            &b"\x82\x7f\x00\x00\x00\x00\x00\x01\x00\x00"[..],
            &[7; 65536],
        ]
        .concat(),
    ]
    .concat();
    let from_client =
        b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58\x8a\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";

    let client = read(client, &from_server);
    let server = read(server, from_client);

    assert_eq!(
        client.events,
        [
            text("Hello"),
            text("Hello"),
            ping(b"Hello"),
            binary(&[7; 256]),
            binary(&[7; 65536]),
        ]
    );
    assert_eq!(client.sent, [(0x8A, b"Hello".to_vec())]);
    assert_eq!(server.events, [text("Hello"), pong(b"Hello")]);
}

// RFC 6455 Section 5.7: the same frames, as a server writes them.
#[test]
fn a_server_writes_the_example_frames_of_rfc_6455() {
    let mut server = server();

    server.send_text("Hello").unwrap();
    server.send_text_partial("Hel").unwrap();
    server.send_text("lo").unwrap();
    server.send_ping(b"Hello").unwrap();
    server.send_pong(b"Hello").unwrap();
    server.close(1000, "").unwrap();

    assert_eq!(
        sent(&mut server),
        b"\x81\x05Hello\x01\x03Hel\x80\x02lo\x89\x05Hello\x8a\x05Hello\x88\x02\x03\xe8"
    );
}

// RFC 6455 Section 5.2: "the minimal number of bytes MUST be used to encode
// the length".
#[test]
fn a_payload_length_is_written_in_the_fewest_bytes() {
    let headers: [(usize, &[u8]); 6] = [
        (0, b"\x82\x00"),
        (125, b"\x82\x7d"),
        (126, b"\x82\x7e\x00\x7e"),
        (65535, b"\x82\x7e\xff\xff"),
        (65536, b"\x82\x7f\x00\x00\x00\x00\x00\x01\x00\x00"),
        (70000, b"\x82\x7f\x00\x00\x00\x00\x00\x01\x11\x70"),
    ];
    for (size, header) in headers {
        let mut server = server();

        server.send_binary(&vec![0; size]).unwrap();

        assert_eq!(sent(&mut server), [header, &vec![0; size]].concat());
    }
}

// RFC 6455 Section 5.2 asks the sender for the shortest length encoding; a
// longer one still names a single length, so it is read. websockets reads it
// too and wsproto refuses it (test_differential.py).
// https://github.com/denoland/fastwebsockets/issues/145: non-minimal 16- and
// 64-bit length encodings were accepted.
#[test]
fn a_payload_length_that_is_not_minimal_is_read() {
    for (wide, sizes) in [(2, &[0, 125][..]), (8, &[0, 125, 126, 65535])] {
        for &size in sizes {
            let wire = frame_with(0x82, &vec![0; size], Some(KEY), wide);

            let outcome = read(server, &wire);

            assert_eq!(outcome.events, [binary(&vec![0; size])], "{size} in {wide}");
        }
    }
}

// RFC 6455 Section 5.2: the most significant bit of a 64-bit length "MUST be
// 0".
// https://github.com/advisories/GHSA-m7jv-hq7h-mq7c (CVE-2020-13935): Tomcat
// did not validate the payload length, and an invalid one could trigger an
// infinite loop.
// https://github.com/snapview/tungstenite-rs/issues/33: a length of all ones
// panicked with "attempt to add with overflow" on `length + header_length`.
#[test]
fn a_length_with_the_top_bit_set_fails_the_connection() {
    let reason = "payload length above 2^63";
    for length in [1 << 63, (1 << 63) + 1, u64::MAX] {
        let wire = header_declaring(0x82, length);

        let outcome = read(
            || server_with(|config| config.max_message_size = None),
            &wire,
        );

        assert_eq!(
            outcome,
            Outcome {
                events: vec![close(1002, reason)],
                sent: vec![(0x88, close_payload(1002, reason))],
                state: State::Closed,
            }
        );
    }
}

// RFC 6455 Section 5.2: an unknown opcode fails the connection; 0x3 to 0x7
// and 0xB to 0xF are reserved.
// https://github.com/snapview/tungstenite-rs/issues/33: the last input is
// the one reported there, opcode 3 before a length of all ones.
#[test]
fn a_reserved_opcode_fails_the_connection() {
    let mut wires: Vec<Vec<u8>> = (0x3..=0x7)
        .chain(0xB..=0xF)
        .flat_map(|opcode| [frame(opcode, b"x"), frame(0x80 | opcode, b"")])
        .collect();
    wires.push(b"\x83\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00\x00\x00".to_vec());
    for wire in wires {
        let outcome = read(server, &wire);

        assert_eq!(
            outcome.events,
            [close(1002, "unknown opcode")],
            "{:#x}",
            wire[0]
        );
    }
}

// RFC 6455 Section 5.7 masks "Hello" with the key 37 fa 21 3d; Section 5.3
// asks for a fresh key for each frame.
#[test]
fn a_client_masks_every_frame_with_a_new_key() {
    let mut client = client();
    let sending: [(u8, &[u8]); 4] = [
        (0x81, b"Hello"),
        (0x82, b""),
        (0x89, b"p"),
        (0x88, b"\x03\xe8bye"),
    ];

    client.send_text("Hello").unwrap();
    client.send_binary(b"").unwrap();
    client.send_ping(b"p").unwrap();
    client.close(1000, "bye").unwrap();
    let wire = sent(&mut client);

    let mut rest = wire.as_slice();
    let mut keys = HashSet::new();
    for (first, payload) in sending {
        let key: [u8; 4] = rest[2..6].try_into().unwrap();
        let expected = frame_with(first, payload, Some(key), 0);
        assert_eq!(rest[..expected.len()], expected);
        keys.insert(key);
        rest = &rest[expected.len()..];
    }
    assert_eq!(rest, []);
    assert_eq!(keys.len(), 4);
}

// RFC 6455 Section 5.3: the masking key "needs to be unpredictable".
// Unpredictability cannot be tested; a key that repeats or a pattern shared
// by two connections can.
// https://github.com/advisories/GHSA-w67g-5rqw-f597: gorilla took its
// masking keys from math/rand.
#[test]
fn masking_keys_do_not_repeat() {
    let mut keys = HashSet::new();

    for _ in 0..2 {
        let mut client = client();
        for _ in 0..2000 {
            client.send_binary(b"").unwrap();
        }
        let wire = sent(&mut client);
        keys.extend(wire.chunks(6).map(|frame| frame[2..6].to_vec()));
    }

    // 4000 random 32-bit keys rarely collide.
    assert!(keys.len() > 3990, "{} distinct keys", keys.len());
    let first_bytes: HashSet<u8> = keys.iter().map(|key| key[0]).collect();
    assert!(first_bytes.len() > 200);
}

// RFC 6455 Section 5.1: a server closes the connection on an unmasked frame
// and a client on a masked one; the Close frame each sends follows the same
// rule.
// https://github.com/denoland/fastwebsockets/issues/145: the server accepted
// unmasked frames and the client masked ones.
// https://github.com/websockets/ws/issues/1716: an unmasked frame crashed a
// server.
// https://github.com/gorilla/websocket/issues/616: a server frame with the
// MASK bit.
#[test]
fn a_frame_masked_in_the_wrong_direction_fails_the_connection() {
    for first in [0x81, 0x82, 0x89, 0x8A, 0x88, 0x01] {
        let (mut server, mut client) = (server(), client());

        let from_client = receive(&mut server, &unmasked(first, b""));
        let from_server = receive(&mut client, &frame(first, b""));

        let reason = "unmasked frame from a client";
        assert_eq!(from_client, [close(1002, reason)], "{first:#x}");
        assert_eq!(
            sent(&mut server),
            unmasked(0x88, &close_payload(1002, reason))
        );
        let reason = "masked frame from a server";
        assert_eq!(from_server, [close(1002, reason)], "{first:#x}");
        let reply = sent(&mut client);
        assert_eq!(reply[1] & 0x80, 0x80);
        assert_eq!(frames(&reply), [(0x88, close_payload(1002, reason))]);
    }
}

// RFC 6455 Section 5.2: a reserved bit that no negotiated extension defines
// fails the connection.
// https://github.com/advisories/GHSA-mq44-7p77-q5h7 (CVE-2026-59881):
// aiohttp's client inflated frames with RSV1 set though permessage-deflate
// had not been negotiated.
#[test]
fn rsv1_without_the_extension_fails_the_connection() {
    let payload = deflate(&[b"Hello"]).remove(0);

    let server = read(server, &frame(0xC1, &payload));
    let client = read(client, &unmasked(0xC1, &payload));

    assert_eq!(server.events, [close(1002, RESERVED_BITS)]);
    assert_eq!(client.events, [close(1002, RESERVED_BITS)]);
}

// RFC 7692 Section 6.1: RSV1 is set on the first frame of a compressed
// message only.
// https://github.com/python-websockets/websockets/issues/1720: TEXT FIN=0
// RSV1=1, then CONT FIN=1 RSV1=1 was accepted.
#[test]
fn rsv1_on_a_continuation_frame_fails_the_connection() {
    let payload = deflate(&[b"Hello"]).remove(0);
    let messages = [
        [frame(0x41, &payload[..3]), frame(0xC0, &payload[3..])].concat(),
        [frame(0x01, b"He"), frame(0xC0, b"llo")].concat(),
    ];
    for wire in messages {
        let outcome = read(deflating_server, &wire);

        assert_eq!(outcome.events, [close(1002, RESERVED_BITS)]);
    }
}

// RFC 6455 Section 5.2 and RFC 7692 Section 6: the extension compresses data
// messages, so RSV1 has no meaning on a control frame, with the extension or
// without it. websockets and wsproto refuse it too.
// https://github.com/aio-libs/aiohttp/pull/14007 and
// https://github.com/daltoniam/Starscream/issues/848: Starscream compresses
// control frames, so aiohttp went back to ignoring RSV1 on them.
#[test]
fn rsv1_on_a_control_frame_fails_the_connection() {
    let makes: [fn() -> Connection; 2] = [server, deflating_server];
    for first in [0xC8, 0xC9, 0xCA] {
        for make in makes {
            let outcome = read(make, &frame(first, b""));

            assert_eq!(outcome.events, [close(1002, RESERVED_BITS)], "{first:#x}");
        }
    }
}

// RFC 6455 Section 5.2: permessage-deflate defines RSV1 alone.
// https://github.com/websockets/ws/pull/2280 is the sending side of the
// same rule.
#[test]
fn rsv2_and_rsv3_fail_the_connection_even_with_the_extension() {
    for bits in [0x10, 0x20, 0x30, 0x70] {
        for first in [0x81, 0x89, 0x80] {
            let outcome = read(deflating_server, &frame(first | bits, b""));

            assert_eq!(
                outcome.events,
                [close(1002, RESERVED_BITS)],
                "{:#x}",
                first | bits
            );
        }
    }
}

// RFC 6455 Section 5.2 and RFC 7692 Section 6.1: the only reserved bit sent
// is RSV1, on the first frame of a compressed message.
// https://github.com/websockets/ws/pull/2280: the sender could emit frames
// with RSV2 or RSV3 set.
#[test]
fn reserved_bits_are_sent_only_as_negotiated() {
    for (deflate, rsv1) in [(None, 0), (Some(DeflateParams::default()), 0x40)] {
        let mut client = client_with(|config| config.deflate = deflate);

        client.send_text_partial("a").unwrap();
        client.send_ping(b"p").unwrap();
        client.send_text_partial("b").unwrap();
        client.send_text("c").unwrap();
        client.send_binary(b"d").unwrap();
        client.send_pong(b"").unwrap();
        client.close(1000, "").unwrap();

        let firsts: Vec<u8> = frames(&sent(&mut client))
            .iter()
            .map(|(first, _)| *first)
            .collect();
        assert_eq!(
            firsts,
            [0x01 | rsv1, 0x89, 0x00, 0x80, 0x82 | rsv1, 0x8A, 0x88]
        );
    }
}

// RFC 6455 Section 5.5: a control frame carries at most 125 bytes.
#[test]
fn a_control_frame_may_carry_125_bytes() {
    let reason = "\0".repeat(123);
    let payload = close_payload(1000, &reason);
    let frames = [
        (0x88, close(1000, &reason)),
        (0x89, ping(&payload)),
        (0x8A, pong(&payload)),
    ];
    for (first, event) in frames {
        let outcome = read(server, &frame(first, &payload));

        assert_eq!(outcome.events, [event]);
    }
}

// RFC 6455 Section 5.5: a longer one fails the connection, from the two
// bytes that declare its length.
// https://github.com/denoland/fastwebsockets/pull/142: the limit was
// applied to Ping only.
#[test]
fn a_control_frame_longer_than_125_bytes_fails_the_connection() {
    for first in [0x88, 0x89, 0x8A] {
        let header = &frame(first, &[0; 126])[..2];

        let outcome = read(server, header);

        assert_eq!(
            outcome.events,
            [close(1002, "control frame too long")],
            "{first:#x}"
        );
    }
}

// RFC 6455 Section 5.5: "Control frames ... MUST NOT be fragmented."
#[test]
fn a_fragmented_control_frame_fails_the_connection() {
    for first in [0x08, 0x09, 0x0A] {
        let outcome = read(server, &frame(first, b""));

        assert_eq!(
            outcome.events,
            [close(1002, "fragmented control frame")],
            "{first:#x}"
        );
    }
}

// RFC 6455 Section 5.5, for what this endpoint sends. A close reason shares
// the 125 bytes with the 2-byte code, and is measured in bytes of UTF-8.
// https://github.com/snapview/tungstenite-rs/pull/564: close() with a
// 124-byte reason and a 126-byte Ping went out, the peer refused them and
// the closing handshake never completed.
// https://github.com/websocket-client/websocket-client/issues/1091: a
// 300-byte ping was sent with a 16-bit length.
#[test]
fn a_control_frame_longer_than_125_bytes_cannot_be_sent() {
    let mut client = client();

    let refused = [
        client.send_ping(&[0; 126]),
        client.send_pong(&[0; 126]),
        client.send_pong(&[0; 300]),
        client.close(1000, &"r".repeat(124)),
        client.close(1000, &"é".repeat(62)),
    ]
    .map(refusal);

    let too_long = "control frame payload is longer than 125 bytes";
    let reason = "close reason is longer than 123 bytes";
    assert_eq!(refused, [too_long, too_long, too_long, reason, reason]);
    assert_eq!(sent(&mut client), []);
    assert_eq!(client.state(), State::Open);
}

// RFC 6455 Section 5.5: 125 bytes exactly are sent.
#[test]
fn a_control_frame_of_125_bytes_can_be_sent() {
    let mut client = client();
    let reason = "r".repeat(123);

    client.send_ping(&[0; 125]).unwrap();
    client.send_pong(&[0; 125]).unwrap();
    client.close(1000, &reason).unwrap();

    assert_eq!(
        frames(&sent(&mut client)),
        [
            (0x89, vec![0; 125]),
            (0x8A, vec![0; 125]),
            (0x88, close_payload(1000, &reason)),
        ]
    );
}

// RFC 6455 Section 5.4: "Control frames MAY be injected in the middle of a
// fragmented message", and the fragments keep the type of the first.
#[test]
fn control_frames_may_come_between_the_fragments_of_a_message() {
    let mut client = client();
    client.send_binary_partial(b"a").unwrap();
    client.send_ping(b"1").unwrap();
    client.send_binary_partial(b"").unwrap();
    client.send_pong(b"2").unwrap();
    client.send_binary(b"b").unwrap();
    client.send_text("next").unwrap();
    let wire = sent(&mut client);

    let outcome = read(server, &wire);

    assert_eq!(
        outcome.events,
        [ping(b"1"), pong(b"2"), binary(b"ab"), text("next")]
    );
    assert_eq!(outcome.sent, [(0x8A, b"1".to_vec())]);
}

// RFC 6455 Section 5.5.3: "A Pong frame MAY be sent unsolicited ... A
// response to an unsolicited Pong frame is not expected."
// https://github.com/advisories/GHSA-9g4r-f5gq-qjrr (CVE-2026-140005):
// websocket-driver looked Pong callbacks up by payload in a plain object, so
// a Pong nobody asked for, carrying a property name, crashed the process.
#[test]
fn an_unsolicited_pong_is_reported_and_not_answered() {
    let payloads: [&[u8]; 4] = [
        b"unsolicited",
        b"__proto__",
        b"hasOwnProperty",
        b"constructor",
    ];
    for payload in payloads {
        let outcome = read(server, &frame(0x8A, payload));

        assert_eq!(
            outcome,
            Outcome {
                events: vec![pong(payload)],
                sent: vec![],
                state: State::Open,
            }
        );
    }
}

// RFC 7692 Section 6.1: "An endpoint MUST NOT set the 'Per-Message
// Compressed' bit of control frames", whose payloads go out as they are.
#[test]
fn control_frames_are_never_compressed() {
    let mut server = deflating_server();

    server.send_ping(b"hello hello hello").unwrap();
    server.send_pong(b"hello hello hello").unwrap();
    server.close(1000, "hello hello hello").unwrap();

    assert_eq!(
        sent(&mut server),
        b"\x89\x11hello hello hello\x8a\x11hello hello hello\x88\x13\x03\xe8hello hello hello"
    );
}

// RFC 6455 Section 5.4: "The fragments of one message MUST NOT be
// interleaved between the fragments of another message".
// https://github.com/aio-libs/aiohttp/pull/13553: TEXT FIN=0, TEXT FIN=0,
// CONT FIN=1 was merged into one message.
// https://github.com/denoland/fastwebsockets/issues/146: Text "first-", Text
// "second-", Continuation "end": the first message was dropped and the rest
// delivered.
#[test]
fn a_new_message_inside_a_fragmented_one_fails_the_connection() {
    for second in [0x01, 0x81, 0x02, 0x82] {
        let wire = [
            frame(0x01, b"first-"),
            frame(second, b"second-"),
            frame(0x80, b"end"),
        ]
        .concat();

        let outcome = read(server, &wire);

        assert_eq!(
            outcome.events,
            [close(1002, "new message inside a fragmented one")],
            "{second:#x}"
        );
    }
}

// RFC 6455 Section 5.4: a continuation frame continues a message.
#[test]
fn a_continuation_frame_without_a_message_fails_the_connection() {
    for first in [0x00, 0x80] {
        let outcome = read(server, &frame(first, b"x"));

        assert_eq!(
            outcome.events,
            [close(1002, "continuation frame without a message")],
            "{first:#x}"
        );
    }
}

// RFC 6455 Section 5.4, for what this endpoint sends: a message of the
// other type cannot start before the one being sent has ended.
#[test]
fn a_fragment_of_the_other_type_cannot_be_sent_inside_a_message() {
    let mut client = client();

    client.send_text_partial("a").unwrap();
    let inside_text = [client.send_binary(b"b"), client.send_binary_partial(b"b")].map(refusal);
    client.send_text("c").unwrap();
    client.send_binary_partial(b"d").unwrap();
    let inside_binary = refusal(client.send_text("e"));
    client.send_binary(b"f").unwrap();

    let reason = "a fragmented message of the other type is being sent";
    assert_eq!(inside_text, [reason, reason]);
    assert_eq!(inside_binary, reason);
    assert_eq!(
        frames(&sent(&mut client)),
        [
            (0x01, b"a".to_vec()),
            (0x80, b"c".to_vec()),
            (0x02, b"d".to_vec()),
            (0x80, b"f".to_vec()),
        ]
    );
}

// RFC 6455 Sections 5.6 and 8.1: a text message is UTF-8, and an endpoint
// that finds it is not fails the connection, with 1007 (Section 7.4.1).
// Unfragmented, fragmented and compressed, whole or piece by piece.
// https://github.com/python-hyper/wsproto/issues/24
#[test]
fn text_that_is_not_utf8_fails_the_connection() {
    for payload in NOT_UTF8 {
        let compressed = deflate(&[payload]).remove(0);
        let wires = [
            frame(0x81, payload),
            [frame(0x01, b""), frame(0x80, payload)].concat(),
            frame(0xC1, &compressed),
        ];
        for wire in wires {
            let mut piecewise = server_with(|config| {
                config.deflate = Some(DeflateParams::default());
                config.partial_messages = true;
            });

            let whole = read(deflating_server, &wire);
            let pieces = receive(&mut piecewise, &wire);

            assert_eq!(whole.events, [close(1007, INVALID_TEXT)], "{payload:x?}");
            assert_eq!(pieces, [close(1007, INVALID_TEXT)], "{payload:x?}");
        }
    }
}

// RFC 6455 Section 5.6: binary data is the application's to interpret.
#[test]
fn bytes_that_are_not_utf8_are_a_binary_message() {
    for payload in NOT_UTF8 {
        let outcome = read(server, &frame(0x82, payload));

        assert_eq!(outcome.events, [binary(payload)]);
    }
}

// RFC 6455 Section 5.6: the message is UTF-8, not each fragment; Autobahn
// cases 6.2.x.
// https://github.com/denoland/fastwebsockets/issues/122: a text fragment
// ending inside a code point was refused as invalid.
#[test]
fn a_character_may_span_fragments() {
    let message = "κόσμε 😀";
    let encoded = message.as_bytes();
    for cut in 1..encoded.len() {
        let wire = [frame(0x01, &encoded[..cut]), frame(0x80, &encoded[cut..])].concat();

        let outcome = read(server, &wire);

        assert_eq!(outcome.events, [text(message)], "cut at {cut}");
    }
}

// RFC 6455 Section 8.1; Autobahn cases 6.3.2 and 6.4.x ("fail fast"): the
// invalid byte arrives inside a continuation frame that is neither complete
// nor final.
// https://github.com/Gelbpunkt/tokio-websockets/pull/23: text was validated
// only once the message was complete.
#[test]
fn invalid_utf8_fails_in_the_fragment_that_holds_it() {
    for partial in [false, true] {
        let mut server = server_with(|config| config.partial_messages = partial);
        let fragment = frame(0x00, b"\xf4\x90\x80\x80 and more");

        let before = receive(&mut server, &frame(0x01, b"valid"));
        let failed = receive(&mut server, &fragment[..8]);

        let delivered = if partial {
            vec![text_piece("valid")]
        } else {
            vec![]
        };
        assert_eq!(before, delivered);
        assert_eq!(failed, [close(1007, INVALID_TEXT)]);
    }
}

// RFC 6455 Section 8.1: the same for a frame that is the whole message.
#[test]
fn invalid_utf8_fails_before_its_frame_is_complete() {
    let mut server = server();
    let wire = frame(0x81, b"a\xffbc");

    let events = receive(&mut server, &wire[..wire.len() - 2]);

    assert_eq!(events, [close(1007, INVALID_TEXT)]);
}

// RFC 6455 Section 8.1: "_Fail the WebSocket Connection_".
// https://github.com/python-websockets/websockets/issues/1523: after a text
// message that was not UTF-8 the connection stayed open.
#[test]
fn invalid_utf8_ends_the_connection() {
    let wire = [frame(0x81, b"\xff"), frame(0x81, b"next")].concat();
    let mut connection = server();

    let outcome = read(server, &wire);
    receive(&mut connection, &wire);
    let late = refusal(connection.send_text("late"));

    assert_eq!(
        outcome,
        Outcome {
            events: vec![close(1007, INVALID_TEXT)],
            sent: vec![(0x88, close_payload(1007, INVALID_TEXT))],
            state: State::Closed,
        }
    );
    assert_eq!(late, "the connection is closed");
}

// RFC 6455 Section 5.6: a message that ends inside a character is not
// UTF-8, whatever was delivered of it before.
#[test]
fn a_character_cut_off_by_the_end_of_the_message_is_invalid() {
    for keep in 1..=3 {
        let start = ["a".as_bytes(), &"😀".as_bytes()[..keep]].concat();
        let wire = [frame(0x01, &start), frame(0x80, b"")].concat();
        let mut piecewise = server_with(|config| config.partial_messages = true);

        let whole = read(server, &wire);
        let pieces = receive(&mut piecewise, &wire);

        assert_eq!(whole.events, [close(1007, INVALID_TEXT)]);
        assert_eq!(whole.state, State::Closed);
        assert_eq!(pieces, [text_piece("a"), close(1007, INVALID_TEXT)]);
    }
}

// RFC 6455 Section 5.5.1: the reason of a Close frame is UTF-8; Autobahn
// case 7.5.1.
#[test]
fn a_close_reason_that_is_not_utf8_fails_the_connection() {
    let payloads = [
        b"\x03\xe8\xce\xba\xe1\xbd\xb9\xcf\x83\xed\xa0\x80".to_vec(),
        [&b"\x03\xe8"[..], "é".repeat(61).as_bytes(), b"\xc3"].concat(),
    ];
    for payload in payloads {
        let outcome = read(server, &frame(0x88, &payload));

        assert_eq!(
            outcome.events,
            [close(1007, "invalid UTF-8 in close reason")]
        );
    }
}

// RFC 6455 Section 5.5.1: a body, if there is one, starts with a 2-byte
// code.
// https://github.com/gorilla/websocket/pull/1030: a Close frame with a
// 1-byte body was read as one without a code (1005).
#[test]
fn a_close_frame_with_one_byte_fails_the_connection() {
    let outcome = read(server, &frame(0x88, b"\x03"));

    assert_eq!(
        outcome.events,
        [close(1002, "close frame with a 1-byte payload")]
    );
}

// RFC 6455 Sections 7.4.1 and 7.4.2, and the IANA registry for 1012 to 1014.
// https://github.com/snapview/tungstenite-rs/pull/574: 1014, registered
// after RFC 6455, was answered with 1002.
#[test]
fn a_close_code_meant_for_the_wire_is_accepted_and_echoed() {
    for code in WIRE_CODES {
        let outcome = read(server, &frame(0x88, &code.to_be_bytes()));

        assert_eq!(
            outcome,
            Outcome {
                events: vec![close(code, "")],
                sent: vec![(0x88, code.to_be_bytes().to_vec())],
                state: State::Closed,
            }
        );
    }
}

// RFC 6455 Sections 7.4.1 and 7.4.2: the same codes can be sent, with a
// reason of up to 123 bytes.
#[test]
fn a_close_code_meant_for_the_wire_can_be_sent() {
    let reason = "é".repeat(61) + "a";
    for code in WIRE_CODES {
        let mut server = server();

        server.close(code, &reason).unwrap();

        assert_eq!(
            sent(&mut server),
            unmasked(0x88, &close_payload(code, &reason))
        );
        assert_eq!(server.state(), State::Closing);
    }
}

// RFC 6455 Sections 7.4.1 and 7.4.2: 1005, 1006 and 1015 "MUST NOT be set as
// a status code in a Close control frame", and the rest are reserved or
// undefined; Autobahn cases 7.9.x.
#[test]
fn a_close_code_not_meant_for_the_wire_fails_the_connection() {
    let reason = "invalid close code";
    for code in OTHER_CODES {
        let outcome = read(server, &frame(0x88, &code.to_be_bytes()));

        assert_eq!(
            outcome,
            Outcome {
                events: vec![close(1002, reason)],
                sent: vec![(0x88, close_payload(1002, reason))],
                state: State::Closed,
            },
            "{code}"
        );
    }
}

// RFC 6455 Sections 7.4.1 and 7.4.2, for what this endpoint sends. 1005 is
// the exception: it stands for a Close frame without a code, which takes no
// reason.
// https://github.com/snapview/tungstenite-rs/pull/566: 0x03EE, 1006, went
// out. https://github.com/python-hyper/wsproto/issues/182: 1006 was sent as
// 1000. Also https://github.com/aio-libs/aiohttp/issues/14167,
// https://github.com/websocket-client/websocket-client/issues/1089 and
// https://github.com/Gelbpunkt/tokio-websockets/pull/89.
#[test]
fn a_close_code_not_meant_for_the_wire_cannot_be_sent() {
    for role in [Role::Client, Role::Server] {
        let mut connection = Connection::new(role, Config::default());

        let mut refused: Vec<String> = OTHER_CODES
            .into_iter()
            .filter(|code| *code != 1005)
            .map(|code| refusal(connection.close(code, "")))
            .collect();
        refused.push(refusal(connection.close(1005, "reason")));

        assert_eq!(refused, [CLOSE_CODE; 12]);
        assert_eq!(sent(&mut connection), []);
        assert_eq!(connection.state(), State::Open);
    }
}

// RFC 6455 Section 7.4.1: 1005 "is designated for use in applications
// expecting a status code to indicate that no status code was actually
// present"; Section 5.5.1 lets a Close frame have no body.
#[test]
fn a_close_frame_without_a_code_is_sent_and_read_as_1005() {
    let (mut client, mut server) = (client(), server());

    client.close(1005, "").unwrap();
    let wire = sent(&mut client);
    let events = receive(&mut server, &wire);

    assert_eq!(wire[..2], [0x88, 0x80]);
    assert_eq!(wire.len(), 6);
    assert_eq!(events, [close(1005, "")]);
    assert_eq!(sent(&mut server), [0x88, 0x00]);
}

// RFC 6455 Section 5.5.1: "When sending a Close frame in response, the
// endpoint typically echos the status code it received." The reason is the
// peer's own.
// https://github.com/Gelbpunkt/tokio-websockets/issues/54: a Close frame
// with a code and no reason was sliced out of range.
#[test]
fn the_reply_to_a_close_frame_echoes_its_code_without_the_reason() {
    let long = "é".repeat(61);
    let closes = [
        (1005, "", vec![]),
        (1000, "", b"\x03\xe8".to_vec()),
        (1001, "gone", b"\x03\xe9".to_vec()),
        (4999, long.as_str(), b"\x13\x87".to_vec()),
    ];
    for (code, reason, reply) in closes {
        let payload = if code == 1005 {
            vec![]
        } else {
            close_payload(code, reason)
        };

        let outcome = read(server, &frame(0x88, &payload));

        assert_eq!(
            outcome,
            Outcome {
                events: vec![close(code, reason)],
                sent: vec![(0x88, reply)],
                state: State::Closed,
            }
        );
    }
}

// RFC 6455 Section 5.5.1: an endpoint that sent a Close frame sends no
// second one, whoever started.
// https://github.com/denoland/fastwebsockets/pull/116: a second Close frame
// went out after the closing handshake.
#[test]
fn one_close_frame_is_sent() {
    let peer_close = frame(0x88, b"\x03\xe8");
    for local_first in [true, false] {
        let mut server = server();
        if local_first {
            server.close(1000, "").unwrap();
        }

        let first = receive(&mut server, &peer_close.repeat(2));
        server.close(1001, "").unwrap();
        let later = receive(&mut server, &peer_close);

        assert_eq!(first, [close(1000, "")]);
        assert_eq!(later, []);
        assert_eq!(sent(&mut server), b"\x88\x02\x03\xe8");
    }
}

// RFC 6455 Sections 5.5.1 and 7.1.1: the peer's reply completes the closing
// handshake this endpoint started, and a server may then close the
// transport.
#[test]
fn the_peers_reply_closes_a_server_that_sent_a_close_frame() {
    let mut server = server();

    server.close(1001, "bye").unwrap();
    let closing = (server.state(), sent(&mut server));
    let events = receive(&mut server, &frame(0x88, b"\x03\xe9bye"));

    assert_eq!(closing, (State::Closing, b"\x88\x05\x03\xe9bye".to_vec()));
    assert_eq!(events, [close(1001, "bye")]);
    assert_eq!(server.state(), State::Closed);
    assert_eq!(sent(&mut server), []);
}

// RFC 6455 Section 7.1.1: "The underlying TCP connection, in most normal
// cases, SHOULD be closed first by the server", so a client is not closed
// by the closing handshake, whoever started it, but by the end of input.
#[test]
fn a_client_waits_for_the_server_to_end_the_transport() {
    for start in [true, false] {
        let mut client = client();
        if start {
            client.close(1000, "").unwrap();
        }

        let closed = receive(&mut client, &unmasked(0x88, b"\x03\xe8"));
        let waiting = (client.state(), frames(&sent(&mut client)));
        client.receive_eof();

        assert_eq!(closed, [close(1000, "")]);
        assert_eq!(
            waiting,
            (State::Closing, vec![(0x88, b"\x03\xe8".to_vec())])
        );
        assert_eq!(client.state(), State::Closed);
        assert_eq!(events(&mut client), []);
    }
}

// RFC 6455 Section 5.5.1: the peer may go on sending until it answers the
// Close frame.
#[test]
fn messages_that_arrive_after_a_close_frame_was_sent_are_delivered() {
    let mut server = server();
    server.close(1000, "").unwrap();

    let events = receive(
        &mut server,
        &[
            frame(0x81, b"still"),
            frame(0x02, b"he"),
            frame(0x80, b"re"),
        ]
        .concat(),
    );

    assert_eq!(events, [text("still"), binary(b"here")]);
    assert_eq!(server.state(), State::Closing);
}

// RFC 6455 Section 5.5.1: nothing is sent after a Close frame, not even the
// Pong for a Ping that was in flight, and that Ping changes nothing else.
// https://github.com/coder/websocket/issues/585: a Ping that was in flight
// when Close() was called aborted the closing handshake.
#[test]
fn a_ping_after_a_close_frame_was_sent_is_reported_and_not_answered() {
    let mut server = server();
    server.close(1000, "done").unwrap();

    let pinged = receive(&mut server, &frame(0x89, b"in flight"));
    let state = server.state();
    let closed = receive(&mut server, &frame(0x88, b"\x03\xe8done"));

    assert_eq!(pinged, [ping(b"in flight")]);
    assert_eq!(state, State::Closing);
    assert_eq!(closed, [close(1000, "done")]);
    assert_eq!(server.state(), State::Closed);
    assert_eq!(sent(&mut server), b"\x88\x06\x03\xe8done");
}

// RFC 6455 Section 5.5.1: "After sending a Close frame, an endpoint MUST
// NOT send any more data frames." Section 7.1.1 ends the connection, after
// which there is nothing to send to.
#[test]
fn nothing_can_be_sent_once_a_close_frame_went_out() {
    for (closed, reason) in [
        (false, "the connection is closing"),
        (true, "the connection is closed"),
    ] {
        let mut server = server();
        server.close(1000, "").unwrap();
        if closed {
            server.receive_eof();
        }
        let state = server.state();

        let refused = [
            server.send_text("late"),
            server.send_binary(b"late"),
            server.send_ping(b""),
            server.send_pong(b""),
        ]
        .map(refusal);

        assert_eq!(refused, [reason; 4]);
        assert_eq!(sent(&mut server), b"\x88\x02\x03\xe8");
        assert_eq!(server.state(), state);
    }
}

// RFC 7692 Section 7.2.3: the example payloads, in the order of the
// section. 7.2.3.1 one block, whole and in two frames; 7.2.3.2 the second
// "Hello" under context takeover; 7.2.3.3 a stored block; 7.2.3.4 a block
// with BFINAL set; 7.2.3.5 two blocks in one message.
#[test]
fn the_example_messages_of_rfc_7692_are_read() {
    let wire = [
        &b"\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00"[..],
        b"\x41\x03\xf2\x48\xcd\x80\x04\xc9\xc9\x07\x00",
        b"\xc1\x05\xf2\x00\x11\x00\x00",
        b"\xc1\x0b\x00\x05\x00\xfa\xff\x48\x65\x6c\x6c\x6f\x00",
        b"\xc1\x08\xf3\x48\xcd\xc9\xc9\x07\x00\x00",
        b"\xc1\x0d\xf2\x48\x05\x00\x00\x00\xff\xff\xca\xc9\xc9\x07\x00",
    ]
    .concat();

    let outcome = read(|| deflating(Role::Client), &wire);

    assert_eq!(outcome.events, vec![text("Hello"); 6]);
}

// RFC 7692 Sections 7.2.3.1 and 7.2.3.2: "Hello" twice, as a server that
// keeps its context writes it.
#[test]
fn a_server_writes_the_example_messages_of_rfc_7692() {
    let mut server = deflating_server();

    server.send_text("Hello").unwrap();
    server.send_text("Hello").unwrap();

    assert_eq!(
        sent(&mut server),
        b"\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00\xc1\x05\xf2\x00\x11\x00\x00"
    );
}

// RFC 7692 Section 7.2.3.4 has the sender add an empty block after one with
// BFINAL set. websockets and wsproto read a message that leaves it out, and
// so does wsrs: found by the differential tests, when the message was
// delivered and the valid one behind it failed.
#[test]
fn a_final_block_without_padding_is_read() {
    let wire = [
        frame(0xC1, b"\xf3\x48\xcd\xc9\xc9\x07\x00"),
        frame(0xC1, b"\xf2\x48\xcd\xc9\xc9\x07\x00"),
    ]
    .concat();

    let outcome = read(deflating_server, &wire);

    assert_eq!(outcome.events, [text("Hello"), text("Hello")]);
}

// RFC 7692 Section 6: compression is a property of the message, which a
// control frame between its fragments does not change.
// https://github.com/python-hyper/wsproto/pull/205: a Ping or Pong between
// the fragments of a compressed message cleared the per-message state, and
// the continuation came out still deflated.
#[test]
fn a_control_frame_inside_a_compressed_message_leaves_it_compressed() {
    let payload = deflate(&[b"Hello, compressed world"]).remove(0);
    for (control, event) in [(0x89, ping(b"x")), (0x8A, pong(b"x"))] {
        let wire = [
            frame(0x41, &payload[..5]),
            frame(control, b"x"),
            frame(0x80, &payload[5..]),
        ]
        .concat();

        let outcome = read(deflating_server, &wire);

        assert_eq!(outcome.events, [event, text("Hello, compressed world")]);
    }
}

// RFC 7692 Section 6: "an endpoint MAY ... send uncompressed messages", so
// each message says for itself whether it is compressed.
// https://github.com/python-hyper/wsproto/pull/65: after a frame without
// RSV1 the next compressed message was passed through as it was.
#[test]
fn compressed_and_uncompressed_messages_alternate() {
    let compressed = deflate(&[b"first", b"second"]);
    let wire = [
        frame(0xC1, &compressed[0]),
        frame(0x89, b""),
        frame(0x81, b"plain"),
        frame(0xC1, &compressed[1]),
        frame(0x82, b"plain"),
    ]
    .concat();

    let outcome = read(deflating_server, &wire);

    assert_eq!(
        outcome.events,
        [
            text("first"),
            ping(b""),
            text("plain"),
            text("second"),
            binary(b"plain"),
        ]
    );
}

// RFC 7692 Section 7.2.1: a message may be compressed in any number of
// frames, empty ones included.
// https://github.com/netty/netty/pull/17785: the deflate encoder threw on
// an empty non-final fragment, which the decoder accepted.
#[test]
fn empty_fragments_of_a_compressed_message_are_sent() {
    let mut sender = deflating_server();
    sender.send_text_partial("").unwrap();
    sender.send_text_partial("a").unwrap();
    sender.send_text_partial("").unwrap();
    sender.send_text("").unwrap();
    sender.send_binary_partial(b"").unwrap();
    sender.send_binary(b"").unwrap();
    let wire = sent(&mut sender);

    let outcome = read(|| deflating(Role::Client), &wire);

    assert_eq!(outcome.events, [text("a"), binary(b"")]);
}

// RFC 7692 Section 7.2.1, for the receiver.
#[test]
fn empty_fragments_of_a_compressed_message_are_read() {
    let payload = deflate(&[b"Hello"]).remove(0);
    let wire = [
        frame(0x41, b""),
        frame(0x00, &payload),
        frame(0x00, b""),
        frame(0x80, b""),
    ]
    .concat();

    let outcome = read(deflating_server, &wire);

    assert_eq!(outcome.events, [text("Hello")]);
}

// RFC 7692 Sections 7.1.1.1 and 7.1.1.2: an endpoint that agreed not to take
// its context over compresses every message alone, so a decompressor that
// kept nothing reads each one.
// https://github.com/uNetworking/uWebSockets/issues/1347: Safari on iOS 15
// agreed to client_no_context_takeover and went on referring to earlier
// messages, which a server with one shared inflater cannot decode.
#[test]
fn an_endpoint_that_agreed_to_no_context_takeover_compresses_each_message_alone() {
    let message = "the same words ".repeat(20);
    for role in [Role::Client, Role::Server] {
        let params = DeflateParams::default()
            .with_server_no_context_takeover(role == Role::Server)
            .with_client_no_context_takeover(role == Role::Client);
        let mut connection = Connection::new(role, config(|config| config.deflate = Some(params)));

        for _ in 0..3 {
            connection.send_text(&message).unwrap();
        }

        let payloads: Vec<Vec<u8>> = frames(&sent(&mut connection))
            .into_iter()
            .map(|(_, payload)| payload)
            .collect();
        let inflated: Vec<_> = payloads
            .iter()
            .map(|payload| Inflater::new(15).inflate(payload))
            .collect();
        assert_eq!(inflated, vec![Some(message.as_bytes().to_vec()); 3]);
        assert_eq!(payloads[0], payloads[1]);
        assert_eq!(payloads[0], payloads[2]);
    }
}

// RFC 7692 Section 7.2.3.2: with context takeover a repeated message refers
// back to the one before it.
#[test]
fn an_endpoint_that_keeps_its_context_refers_back_to_earlier_messages() {
    let message = "the same words ".repeat(20);
    for role in [Role::Client, Role::Server] {
        let mut connection = deflating(role);

        connection.send_text(&message).unwrap();
        connection.send_text(&message).unwrap();

        let payloads = frames(&sent(&mut connection));
        let mut inflater = Inflater::new(15);
        let alone = Inflater::new(15).inflate(&payloads[1].1);
        for (_, payload) in &payloads {
            assert_eq!(inflater.inflate(payload), Some(message.as_bytes().to_vec()));
        }
        assert_eq!(alone, None);
    }
}

// RFC 7692 Sections 7.1.2.1 and 7.1.2.2: an endpoint whose window was
// limited "MUST NOT use" a larger one. The message repeats 300 bytes
// further apart than the window, twice, so a compressor with a larger
// window would refer back across it.
#[test]
fn a_negotiated_window_is_never_exceeded() {
    for window in 9..=15 {
        let repeated = noise(300, 1);
        let message = [&repeated[..], &noise(1 << window, 2), &repeated].concat();
        for role in [Role::Client, Role::Server] {
            let params = match role {
                Role::Client => DeflateParams::default().with_client_max_window_bits(window),
                Role::Server => DeflateParams::default().with_server_max_window_bits(window),
            };
            let mut connection =
                Connection::new(role, config(|config| config.deflate = params.ok()));

            connection.send_binary(&message).unwrap();
            connection.send_binary(&message).unwrap();

            let mut inflater = Inflater::new(window);
            for (_, payload) in frames(&sent(&mut connection)) {
                assert_eq!(
                    inflater.inflate(&payload).as_ref(),
                    Some(&message),
                    "{role:?} with {window} bits"
                );
            }
        }
    }
}

// RFC 7692 Section 7.1.2.2 lets a server limit a client to a window of 256
// bytes, which zlib cannot compress with. A client told to use it complies
// with what any window can read.
// https://github.com/python-websockets/websockets/pull/1768,
// https://github.com/netty/netty/issues/8702 and
// https://github.com/madler/zlib/issues/171: websockets accepted the
// parameter and answered 500 when zlib raised; Netty negotiates it and
// throws on the first compressed write.
#[test]
fn an_endpoint_limited_to_a_window_of_256_bytes_stays_within_it() {
    let message = b"abcdefgh".repeat(4000);
    let params = DeflateParams::default()
        .with_client_max_window_bits(8)
        .unwrap();
    let mut client = client_with(|config| config.deflate = Some(params));

    client.send_binary(&message).unwrap();
    client.send_binary(&message).unwrap();

    // The smallest window zlib reads with; the stored blocks that are sent
    // refer to none.
    let mut inflater = Inflater::new(9);
    let inflated: Vec<_> = frames(&sent(&mut client))
        .iter()
        .map(|(first, payload)| (*first, inflater.inflate(payload)))
        .collect();
    assert_eq!(inflated, vec![(0xC2, Some(message)); 2]);
}

// RFC 7692 Section 7.1.2.2, for the receiver: a peer that keeps to a window
// of 256 bytes is read. The reports of the test above.
#[test]
fn a_peer_limited_to_a_window_of_256_bytes_is_read() {
    let params = DeflateParams::default()
        .with_client_max_window_bits(8)
        .unwrap();
    // A stored block and the first byte of the empty one that ends it.
    let payload = [stored(b"stored"), vec![0x00]].concat();

    let outcome = read(
        || server_with(|config| config.deflate = Some(params.clone())),
        &frame(0xC1, &payload),
    );

    assert_eq!(outcome.events, [text("stored")]);
}
