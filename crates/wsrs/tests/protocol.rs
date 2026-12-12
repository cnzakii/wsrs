//! What the engine promises beyond the letter of the RFCs, through the
//! public API only: the same events however the transport cuts the input,
//! replies in order with what the caller sends, messages delivered piece by
//! piece, limits that hold as bytes arrive, and what the end of input and a
//! closed connection mean. Where another implementation's bug report or
//! advisory prompted a case, the comment cites it.

mod common;

use common::*;
use wsrs::{Connection, DeflateParams, Event, Role, State};

const TOO_BIG: &str = "message too big";
const TOO_MANY_FRAGMENTS: &str = "too many fragments";
const INVALID_TEXT: &str = "invalid UTF-8 in text message";

/// Text with characters of every encoded length, at their boundaries.
const TEXTS: [&str; 4] = [
    "aé€😀",
    "😀😀😀",
    "\0\x7f\u{80}\u{7ff}\u{800}\u{ffff}\u{10000}\u{10ffff}",
    "日本語",
];

/// What a failed server sends and reports.
fn failed(code: u16, reason: &str) -> Outcome {
    Outcome {
        events: vec![close(code, reason)],
        sent: vec![(0x88, close_payload(code, reason))],
        state: State::Closed,
    }
}

/// The bytes 0, 1, 2 and so on, wrapping after 255.
fn counting(len: usize) -> Vec<u8> {
    (0..len).map(|index| index as u8).collect()
}

#[test]
fn messages_cross_in_both_directions() {
    let (mut client, mut server) = (client(), server());

    client.send_text("héllo").unwrap();
    client.send_binary(&[0, 1, 2]).unwrap();
    let to_server = sent(&mut client);
    let at_server = receive(&mut server, &to_server);
    server.send_text("héllo").unwrap();
    server.send_binary(b"").unwrap();
    let to_client = sent(&mut server);
    let at_client = receive(&mut client, &to_client);

    assert_eq!(at_server, [text("héllo"), binary(&[0, 1, 2])]);
    assert_eq!(at_client, [text("héllo"), binary(b"")]);
}

#[test]
fn any_split_of_the_input_gives_the_same_events() {
    let mut client = client();
    client.send_text_partial("a").unwrap();
    client.send_ping(b"p").unwrap();
    client.send_text_partial("é").unwrap();
    client.send_text("").unwrap();
    client.send_binary(&[7; 70_000]).unwrap();
    client.close(1000, "bye").unwrap();
    let wire = sent(&mut client);

    for step in [1, 2, 3, 7, 4096, wire.len()] {
        let events = feed(&mut server(), &wire, step);

        assert_eq!(
            events,
            [
                ping(b"p"),
                text("aé"),
                binary(&[7; 70_000]),
                close(1000, "bye"),
            ],
            "in reads of {step}"
        );
    }
}

#[test]
fn an_event_comes_with_the_byte_that_completes_its_frame() {
    let wire = [
        frame(0x89, b"ping"),
        frame(0x81, b"text"),
        frame(0x88, b"\x03\xe8"),
    ]
    .concat();
    let mut server = server();

    let arrivals: Vec<(usize, Vec<Ev>)> = wire
        .iter()
        .enumerate()
        .map(|(index, byte)| (index, receive(&mut server, &[*byte])))
        .filter(|(_, events)| !events.is_empty())
        .collect();

    assert_eq!(
        arrivals,
        [
            (9, vec![ping(b"ping")]),
            (19, vec![text("text")]),
            (27, vec![close(1000, "")]),
        ]
    );
}

// HTTP/2 and HTTP/3 deliver empty DATA frames; the end of input is
// `receive_eof`.
#[test]
fn empty_input_is_not_the_end_of_input() {
    let wire = frame(0x81, b"text");
    let mut server = server();

    let reads = [
        receive(&mut server, b""),
        receive(&mut server, &wire[..4]),
        receive(&mut server, b""),
        receive(&mut server, &wire[4..]),
    ];

    assert_eq!(reads, [vec![], vec![], vec![], vec![text("text")]]);
    assert_eq!(server.state(), State::Open);
}

// uWebSockets/uWebSockets#1867: a frame consumed in parts (20 bytes, 20
// bytes, the rest) was unmasked from the start of the key in each part.
// https://github.com/uNetworking/uWebSockets/pull/1867
#[test]
fn the_mask_continues_across_reads() {
    let payload = counting(768);
    let wire = frame_with(0x82, &payload, Some([0xDE, 0xAD, 0xBE, 0xEF]), 0);
    let reads: [&[usize]; 4] = [&[20, 20], &[1, 2, 3, 5, 7], &[9; 50], &[1; 776]];
    for sizes in reads {
        for partial in [false, true] {
            let mut server = server_with(|config| config.partial_messages = partial);
            let mut rest = wire.as_slice();
            let mut received = Vec::new();

            for size in sizes.iter().copied().chain([wire.len()]) {
                let (read, later) = rest.split_at(size.min(rest.len()));
                received.extend(receive(&mut server, read));
                rest = later;
            }

            let (data, ends): (Vec<_>, Vec<_>) = received
                .iter()
                .map(|event| match event {
                    Ev::Binary(data, finished) => (data.as_slice(), *finished),
                    other => panic!("{other:?}"),
                })
                .unzip();
            // Whole, or in pieces of which only the last ends the message.
            let last = [vec![false; ends.len() - 1], vec![true]].concat();
            assert_eq!(data.concat(), payload, "{sizes:?}");
            assert_eq!(ends, last);
            assert!(partial || received.len() == 1);
        }
    }
}

// https://github.com/uNetworking/uWebSockets/issues/1633: a binary frame and
// its continuation arriving in the same read of about 17 KiB left a wrong
// count of remaining bytes.
#[test]
fn a_frame_and_its_continuation_arrive_in_one_read() {
    let first = counting(256 * 60);
    let rest: Vec<u8> = counting(256 * 8).into_iter().rev().collect();
    let wire = [
        frame(0x02, &first),
        frame(0x80, &rest),
        frame(0x89, b"next"),
    ]
    .concat();
    for step in [wire.len(), 17 << 10, 4096, 1] {
        let events = feed(&mut server(), &wire, step);

        assert_eq!(
            events,
            [binary(&[&first[..], &rest].concat()), ping(b"next")],
            "in reads of {step}"
        );
    }
}

// Frames are parsed as events are taken, so the Pong is queued by the time
// the caller sees the Ping, and not before.
#[test]
fn a_ping_is_answered_when_its_event_is_taken() {
    let mut server = server();

    server.receive_data(&frame(0x89, b"payload"));
    let before = sent(&mut server);
    let taken = events(&mut server);
    let after = sent(&mut server);

    assert_eq!(before, []);
    assert_eq!(taken, [ping(b"payload")]);
    assert_eq!(after, b"\x8a\x07payload");
    assert_eq!(sent(&mut server), []);
}

// The same for the state: it follows the events taken, not the bytes
// received.
#[test]
fn the_state_changes_when_the_close_event_is_taken() {
    let mut server = server();

    server.receive_data(&frame(0x88, b"\x03\xe8"));
    let before = server.state();
    let taken = events(&mut server);

    assert_eq!(before, State::Open);
    assert_eq!(taken, [close(1000, "")]);
    assert_eq!(server.state(), State::Closed);
}

// RFC 6455 Section 5.5.3 lets an endpoint answer only the most recent Ping;
// websockets and Node's ws answer each one, and Autobahn case 2.10 sends ten
// Pings at once and expects ten Pongs.
#[test]
fn every_ping_is_answered_in_order() {
    let wire = [frame(0x89, b"1"), frame(0x89, b"2"), frame(0x89, b"3")].concat();

    let outcome = read(server, &wire);

    assert_eq!(outcome.events, [ping(b"1"), ping(b"2"), ping(b"3")]);
    assert_eq!(
        outcome.sent,
        [
            (0x8A, b"1".to_vec()),
            (0x8A, b"2".to_vec()),
            (0x8A, b"3".to_vec()),
        ]
    );
}

// Past 60 Pongs that were not taken (Node's ws defaults its limit on pending
// automatic Pongs to 60, and fails the connection past it), only the latest
// Ping is answered, which RFC 6455 Section 5.5.3 allows.
// Taking the output starts the count again.
#[test]
fn a_ping_flood_is_answered_by_the_latest_ping_only() {
    let flood: Vec<u8> = (0..100).flat_map(|n| frame(0x89, &[n])).collect();
    let mut server = server();

    let pings = receive(&mut server, &flood);
    let pongs = frames(&sent(&mut server));
    let next = receive(&mut server, &frame(0x89, b"x"));

    let answered = (0..60).chain([99]);
    assert_eq!(pings, (0..100).map(|n| ping(&[n])).collect::<Vec<_>>());
    assert_eq!(pongs, answered.map(|n| (0x8A, vec![n])).collect::<Vec<_>>());
    assert_eq!(next, [ping(b"x")]);
    assert_eq!(sent(&mut server), b"\x8a\x01x");
}

// https://github.com/advisories/GHSA-37g9-w4hg-h9qr (CVE-2026-140009): ws
// buffered a Pong for every Ping of a peer that never read.
// https://github.com/uNetworking/uWebSockets/pull/1972: the same flood made
// uWebSockets drop the socket and go on parsing.
#[test]
fn a_ping_flood_does_not_grow_the_output() {
    let mut server = server();
    let pings = frame(0x89, &[0; 125]).repeat(1000);

    // The I/O layer could not write all along.
    let reported: usize = (0..100).map(|_| receive(&mut server, &pings).len()).sum();

    assert_eq!(reported, 100_000);
    assert_eq!(sent(&mut server), unmasked(0x8A, &[0; 125]).repeat(61));
    assert_eq!(sent(&mut server), []);
}

// Found by the Autobahn runs (cases 5.6, 5.19 and 5.20): the Pong for a Ping
// was written behind the frames queued for later events of the same read.
#[test]
fn a_pong_precedes_the_reply_to_a_later_message() {
    let mut server = server();
    server.receive_data(&[frame(0x89, b"ping"), frame(0x81, b"question")].concat());

    while let Some(event) = server.next_event() {
        if matches!(event, Event::Text { .. }) {
            server.send_text("answer").unwrap();
        }
    }

    assert_eq!(sent(&mut server), b"\x8a\x04ping\x81\x06answer");
}

// Found by the Autobahn runs (cases 3.2, 4.1.3 and 5.15, which expect the
// echo): one event at a time, the caller is still open when it sees a
// message that shares a read with the peer's Close frame.
#[test]
fn a_message_that_arrives_with_the_close_can_be_answered() {
    let mut server = server();
    server.receive_data(&[frame(0x81, b"question"), frame(0x88, b"\x03\xe8")].concat());

    let question = next(&mut server);
    let state = server.state();
    server.send_text("answer").unwrap();
    let rest = events(&mut server);

    assert_eq!(question, Some(text("question")));
    assert_eq!(state, State::Open);
    assert_eq!(rest, [close(1000, "")]);
    assert_eq!(server.state(), State::Closed);
    assert_eq!(sent(&mut server), b"\x81\x06answer\x88\x02\x03\xe8");
}

// Every piece of a text message is a `str`: a character split across
// frames is held back until it is complete.
#[test]
fn partial_text_is_cut_between_characters() {
    for message in TEXTS {
        let encoded = message.as_bytes();
        let boundary = |at: usize| (0..=at).rev().find(|at| message.is_char_boundary(*at));
        for cut in 0..=encoded.len() {
            for second in cut..=encoded.len() {
                let fragments = [
                    frame(0x01, &encoded[..cut]),
                    frame(0x00, &encoded[cut..second]),
                    frame(0x80, &encoded[second..]),
                ];
                let mut server = server_with(|config| config.partial_messages = true);

                let pieces: Vec<Ev> = fragments
                    .iter()
                    .flat_map(|fragment| receive(&mut server, fragment))
                    .collect();

                // What is complete of each fragment, and the rest at the end.
                let (first, middle) = (boundary(cut).unwrap(), boundary(second).unwrap());
                let mut expected = vec![
                    text_piece(&message[..first]),
                    text_piece(&message[first..middle]),
                ];
                expected.retain(|piece| *piece != text_piece(""));
                expected.push(text(&message[middle..]));
                assert_eq!(pieces, expected, "{message:?} cut at {cut} and {second}");
            }
        }
    }
}

// Assembled whole, the same fragments give the same text.
#[test]
fn text_cut_anywhere_is_assembled_whole() {
    for message in TEXTS {
        let encoded = message.as_bytes();
        for cut in 0..=encoded.len() {
            for second in cut..=encoded.len() {
                let wire = [
                    frame(0x01, &encoded[..cut]),
                    frame(0x00, &encoded[cut..second]),
                    frame(0x80, &encoded[second..]),
                ]
                .concat();

                let events = receive(&mut server(), &wire);

                assert_eq!(events, [text(message)], "cut at {cut} and {second}");
            }
        }
    }
}

#[test]
fn partial_text_arriving_a_byte_at_a_time_comes_a_character_at_a_time() {
    for message in TEXTS {
        let mut server = server_with(|config| config.partial_messages = true);

        let pieces = feed(&mut server, &frame(0x81, message.as_bytes()), 1);

        let last = message.chars().count() - 1;
        let expected: Vec<Ev> = message
            .chars()
            .enumerate()
            .map(|(index, character)| Ev::Text(character.to_string(), index == last))
            .collect();
        assert_eq!(pieces, expected);
    }
}

#[test]
fn a_frame_that_arrives_in_two_reads_is_delivered_in_two_pieces() {
    let wire = frame(0x82, &[9; 100]);
    let mut server = server_with(|config| config.partial_messages = true);

    // The first read holds the 6 bytes of the header and the masking key.
    let pieces = [
        receive(&mut server, &wire[..50]),
        receive(&mut server, &wire[50..]),
    ];

    assert_eq!(
        pieces,
        [vec![binary_piece(&[9; 44])], vec![binary(&[9; 56])]]
    );
}

#[test]
fn partial_messages_are_not_buffered() {
    let wire = frame(0x82, &vec![0; 1 << 20]);
    let mut server = server_with(|config| {
        config.partial_messages = true;
        config.max_message_size = None;
    });

    let sizes: Vec<(usize, bool)> = feed(&mut server, &wire, 1 << 16)
        .iter()
        .map(|event| match event {
            Ev::Binary(data, finished) => (data.len(), *finished),
            other => panic!("{other:?}"),
        })
        .collect();

    // Each read of 64 KiB is delivered at once; 14 bytes are the header.
    let mut expected = vec![(1 << 16, false); 16];
    expected[0] = ((1 << 16) - 14, false);
    expected.push((14, true));
    assert_eq!(sizes, expected);
}

#[test]
fn a_whole_frame_is_one_finished_piece() {
    let mut server = server_with(|config| config.partial_messages = true);

    let events = receive(&mut server, &frame(0x82, b"whole"));

    assert_eq!(events, [binary(b"whole")]);
}

#[test]
fn empty_fragments_are_not_delivered_until_the_message_ends() {
    let mut server = server_with(|config| config.partial_messages = true);
    let wire = [frame(0x01, b""), frame(0x00, b""), frame(0x80, b"")].concat();

    let events = receive(&mut server, &wire);

    assert_eq!(events, [text("")]);
}

#[test]
fn a_control_frame_is_reported_between_the_pieces_around_it() {
    let mut server = server_with(|config| config.partial_messages = true);
    let wire = [frame(0x02, b"ab"), frame(0x89, b"p"), frame(0x80, b"cd")].concat();

    let events = receive(&mut server, &wire);

    assert_eq!(events, [binary_piece(b"ab"), ping(b"p"), binary(b"cd")]);
}

#[test]
fn a_message_may_be_exactly_as_long_as_the_limit() {
    // https://github.com/aio-libs/aiohttp/issues/14352: with
    // max_msg_size=256 a 256-byte message was refused with 1009 unless it
    // was compressed: `>=` on one path, `>` on the other.
    // https://github.com/python-websockets/websockets/issues/1715: a
    // decompressed message one or two bytes over max_size was silently cut
    // to max_size instead of being refused.
    for limit in [0, 1, 125, 126, 256, 65535, 65536] {
        for fragments in [1, 3] {
            for compressed in [false, true] {
                let wire = |size: usize| {
                    let message = counting(size);
                    let payload = if compressed {
                        deflate(&[&message]).remove(0)
                    } else {
                        message
                    };
                    let cuts: Vec<usize> = (0..=fragments)
                        .map(|index| payload.len() * index / fragments)
                        .collect();
                    let frames: Vec<Vec<u8>> = (0..fragments)
                        .map(|index| {
                            let opcode = if index == 0 { 0x02 } else { 0x00 };
                            let rsv1 = if compressed && index == 0 { 0x40 } else { 0 };
                            let fin = if index == fragments - 1 { 0x80 } else { 0 };
                            frame(fin | rsv1 | opcode, &payload[cuts[index]..cuts[index + 1]])
                        })
                        .collect();
                    frames.concat()
                };
                let make = || {
                    server_with(|config| {
                        config.max_message_size = Some(limit);
                        config.deflate = compressed.then(DeflateParams::default);
                    })
                };

                let fits = read(make, &wire(limit));
                let over = [1, 2].map(|extra| read(make, &wire(limit + extra)));

                let case = format!("{limit} in {fragments}, compressed: {compressed}");
                assert_eq!(fits.events, [binary(&counting(limit))], "{case}");
                assert_eq!(
                    over,
                    [failed(1009, TOO_BIG), failed(1009, TOO_BIG)],
                    "{case}"
                );
            }
        }
    }
}

// https://github.com/advisories/GHSA-xcgm-r5h9-7989 (CVE-2026-54274):
// "Incomplete websocket frame payloads bypass memory limits": aiohttp
// applied the limit once the frame was complete.
#[test]
fn an_oversized_frame_is_refused_from_its_header() {
    let wire = frame(0x82, &vec![0; (1 << 16) + 1]);
    let mut server = server_with(|config| config.max_message_size = Some(1 << 16));

    // The header and the masking key, then the payload.
    let refused = receive(&mut server, &wire[..14]);
    let later = receive(&mut server, &wire[14..]);

    assert_eq!(refused, [close(1009, TOO_BIG)]);
    assert_eq!(later, []);
}

// https://github.com/advisories/GHSA-3xh2-74w9-5vxm (CVE-2020-27813): an
// integer overflow on the frame length let a peer bypass gorilla's read
// limit and exhaust memory.
// https://github.com/advisories/GHSA-3rp8-rxj8-mvjw (CVE-2026-128128):
// aiohttp added the declared length to the size buffered so far in 64-bit
// arithmetic, which wrapped: a small fragment, then a frame declaring a
// length near 2**63.
// https://github.com/denoland/fastwebsockets/pull/52: a 64-bit length was
// truncated to usize on 32-bit targets; the lengths just above 2**32 and
// 2**31 are the ones that wrap there.
#[test]
fn a_huge_declared_length_does_not_pass_the_limit() {
    for length in [(1 << 63) - 1, 1 << 62, 1 << 32, (1 << 31) + 1] {
        let wires = [
            header_declaring(0x82, length),
            [frame(0x02, b"a"), header_declaring(0x80, length)].concat(),
        ];
        for wire in wires {
            let outcome = read(server, &wire);

            assert_eq!(outcome, failed(1009, TOO_BIG), "{length:#x}");
        }
    }
}

// https://github.com/snapview/tungstenite-rs/pull/572: the payload was
// reserved as soon as the header parsed, so a declared terabyte aborted the
// process; the reported bytes, from a server.
#[test]
fn a_declared_terabyte_is_not_reserved() {
    let header = b"\x82\x7f\x00\x00\x01\x00\x00\x00\x00\x00";

    let unlimited = read(
        || client_with(|config| config.max_message_size = None),
        header,
    );
    let limited = read(client, header);

    assert_eq!(
        unlimited,
        Outcome {
            events: vec![],
            sent: vec![],
            state: State::Open,
        }
    );
    assert_eq!(limited.events, [close(1009, TOO_BIG)]);
}

// https://github.com/denoland/fastwebsockets/pull/140: the fragment
// collector capped each frame but not their sum.
// https://github.com/python-websockets/websockets/issues/1602: max_size was
// applied to each fragment, not to the message.
#[test]
fn the_fragments_of_a_message_count_toward_its_limit() {
    let mut server = server_with(|config| config.max_message_size = Some(1000));
    let fragments = [frame(0x02, &[0; 400]), frame(0x00, &[0; 400])].concat();

    let within = receive(&mut server, &fragments);
    let over = receive(&mut server, &frame(0x00, &[0; 201])[..8]);

    assert_eq!(within, []);
    assert_eq!(over, [close(1009, TOO_BIG)]);
}

// https://github.com/gorilla/websocket/issues/1037: the unread tail of one
// fragmented message counted toward the read limit of the next.
#[test]
fn each_message_is_measured_from_zero() {
    let fragmented = [frame(0x02, &[0; 60]), frame(0x80, &[0; 40])].concat();
    for partial in [false, true] {
        let mut server = server_with(|config| {
            config.max_message_size = Some(100);
            config.partial_messages = partial;
        });

        let rounds: Vec<Vec<Ev>> = (0..3)
            .flat_map(|_| {
                [
                    receive(&mut server, &fragmented),
                    receive(&mut server, &frame(0x82, &[0; 100])),
                ]
            })
            .collect();

        let assembled = if partial {
            vec![binary_piece(&[0; 60]), binary(&[0; 40])]
        } else {
            vec![binary(&[0; 100])]
        };
        let round = [assembled, vec![binary(&[0; 100])]];
        assert_eq!(rounds, [round.clone(), round.clone(), round].concat());
    }
}

#[test]
fn the_message_limit_holds_across_partial_pieces() {
    let mut server = server_with(|config| {
        config.partial_messages = true;
        config.max_message_size = Some(4);
    });
    let wire = [frame(0x02, b"abc"), frame(0x80, b"de")].concat();

    let events = receive(&mut server, &wire);

    assert_eq!(events, [binary_piece(b"abc"), close(1009, TOO_BIG)]);
}

#[test]
fn a_message_may_have_exactly_as_many_fragments_as_the_limit() {
    for limit in [1, 2, 100] {
        let wire = |count: usize| {
            let mut firsts = vec![0x00; count];
            firsts[0] = 0x01;
            firsts[count - 1] |= 0x80;
            let frames: Vec<Vec<u8>> = firsts.iter().map(|first| frame(*first, b"x")).collect();
            frames.concat()
        };
        let make = || server_with(|config| config.max_fragments = Some(limit));

        let fits = read(make, &wire(limit));
        let over = read(make, &wire(limit + 1));

        assert_eq!(fits.events, [text(&"x".repeat(limit))]);
        assert_eq!(over, failed(1009, TOO_MANY_FRAGMENTS));
    }
}

// The default limit of 16384 fragments, whether they carry a byte or none.
// https://github.com/advisories/GHSA-96hv-2xvq-fx4p (CVE-2026-48779) and
// https://github.com/websockets/ws/issues/2331: endless one-byte frames with
// FIN clear cost far more than the bytes they carry.
// https://github.com/websockets/ws/pull/2329: the fragment count sat behind
// `if (data.length)`, so empty continuations were free.
// https://github.com/advisories/GHSA-7487-9gcw-9w8w (CVE-2026-140001):
// websocket-driver kept a buffer per zero-length fragment.
#[test]
fn a_fragment_flood_is_cut_at_the_limit() {
    let payloads: [&[u8]; 2] = [b"x", b""];
    for payload in payloads {
        let mut server = server();
        let allowed = [frame(0x01, payload), frame(0x00, payload).repeat(16383)].concat();

        let within = receive(&mut server, &allowed);
        let over = receive(&mut server, &frame(0x00, payload));

        assert_eq!(within, []);
        assert_eq!(over, [close(1009, TOO_MANY_FRAGMENTS)]);
        assert_eq!(server.state(), State::Closed);
    }
}

#[test]
fn control_frames_count_neither_as_fragments_nor_toward_the_message() {
    let pings = frame(0x89, &[0; 125]).repeat(10);
    let wire = [frame(0x01, b"a"), pings, frame(0x80, b"b")].concat();

    let outcome = read(
        || {
            server_with(|config| {
                config.max_fragments = Some(2);
                config.max_message_size = Some(2);
            })
        },
        &wire,
    );

    let mut expected = vec![ping(&[0; 125]); 10];
    expected.push(text("ab"));
    assert_eq!(outcome.events, expected);
}

#[test]
fn limits_can_be_lifted() {
    let mut server = server_with(|config| {
        config.max_message_size = None;
        config.max_fragments = None;
    });
    let wire = [
        frame(0x02, b""),
        frame(0x00, b"").repeat(20_000),
        frame(0x80, &vec![1; 2 << 20]),
    ]
    .concat();

    let events = receive(&mut server, &wire);

    assert_eq!(events, [binary(&vec![1; 2 << 20])]);
}

// The limit is on the message after decompression, and is met while
// inflating: 64 MiB of zeros in one frame or in three.
// https://github.com/python-websockets/websockets/pull/407
// (CVE-2018-1000518, https://github.com/advisories/GHSA-6g87-ff9q-v847):
// websockets 4.0 did not apply max_size while decompressing.
// https://github.com/advisories/GHSA-hf5h-hh56-3vrg (CVE-2016-10544): uws
// checked the compressed length; the inflated message crashed it.
// https://github.com/advisories/GHSA-mp7j-qc5w-4988 (CVE-2026-54490):
// websocket-driver compared its limit with frame length headers.
// https://github.com/faye/permessage-deflate-node/security/advisories/GHSA-67p7-xj24-jfm9:
// about 1000 times the wire size was allocated on inflate.
// https://github.com/netty/netty/pull/15005 and
// https://github.com/advisories/GHSA-mm9x-g8pc-w292 (CVE-2020-11612): the
// zlib decoder behind the extension had no allocation limit.
#[test]
fn a_decompression_bomb_stops_at_the_limit() {
    let bomb = deflate(&[&vec![0; 64 << 20]]).remove(0);
    let last = bomb.len() - 1;
    let wires = [
        frame(0xC2, &bomb),
        [
            frame(0x42, &bomb[..1000]),
            frame(0x00, &bomb[1000..last]),
            frame(0x80, &bomb[last..]),
        ]
        .concat(),
    ];
    for wire in wires {
        let outcome = read(|| deflating(Role::Server), &wire);

        // Far below the limit of 1 MiB as frames.
        assert!(wire.len() < 1 << 17);
        assert_eq!(outcome, failed(1009, TOO_BIG));
    }
}

// https://github.com/websockets/ws/pull/2285: resetting the inflater on
// overflow with data still queued produced Z_DATA_ERROR and the wrong close
// code.
#[test]
fn a_decompression_bomb_fails_with_1009_whatever_follows_it() {
    let compressed = deflate(&[&vec![0; 8 << 20], b"after"]);
    let wire = [frame(0xC2, &compressed[0]), frame(0xC2, &compressed[1])].concat();

    let outcome = read(|| deflating(Role::Server), &wire);

    assert_eq!(outcome, failed(1009, TOO_BIG));
}

// RFC 7692 names no close code for a payload that is not a DEFLATE stream.
// 1007 is the one for data "not consistent with the type of the message"
// (RFC 6455 Section 7.4.1), which wsproto sends too; websockets sends 1002.
#[test]
fn a_payload_that_is_not_a_deflate_stream_fails_the_connection_with_1007() {
    let outcome = read(|| deflating(Role::Server), &frame(0xC1, &[0xFF; 8]));

    assert_eq!(outcome, failed(1007, "invalid compressed data"));
}

// Found by the fuzz targets: a compressed message that is wrong in two ways
// failed with a code that depended on where the transport cut the input.
// The first failure in the stream is the one reported.
#[test]
fn the_failure_of_a_compressed_message_does_not_depend_on_the_cuts() {
    // 0xFF is no block header: BTYPE 11 is reserved.
    let invalid_utf8_then_corrupt = [stored(b"\xff"), vec![0xFF]].concat();
    let invalid_utf8_then_too_big = [stored(b"\xff"), stored(b"aaaaaaaa"), vec![0x00]].concat();
    let too_big_then_corrupt = [stored(b"aaaaaaaa"), vec![0xFF]].concat();
    // The input the fuzzer found, without its control byte.
    let found = b"\xc1\x87\x01\xfe\xfc\xc5\xfb\x0c\xb5\x31\x3c\xc8\x05\x03\xc1\x85\x01\x02\xfd\x04\xf3\x02\x12\x04\x01";
    let cases = [
        (
            frame(0xC1, &invalid_utf8_then_corrupt),
            None,
            1007,
            INVALID_TEXT,
        ),
        (
            frame(0xC1, &invalid_utf8_then_too_big),
            Some(4),
            1007,
            INVALID_TEXT,
        ),
        (frame(0xC2, &too_big_then_corrupt), Some(4), 1009, TOO_BIG),
        (found.to_vec(), None, 1007, INVALID_TEXT),
    ];
    for (wire, limit, code, reason) in cases {
        for step in [wire.len(), 1, 2, 7] {
            let mut server = server_with(|config| {
                config.deflate = Some(DeflateParams::default());
                config.max_message_size = limit;
            });

            let events = feed(&mut server, &wire, step);

            assert_eq!(events, [close(code, reason)], "{wire:02x?} by {step}");
        }
    }
}

// https://github.com/advisories/GHSA-pgmr-8h6h-x8vv (CVE-2026-144302): after
// sending Close, websocket-driver stopped applying its maximum length, so a
// peer that ignored the Close could send without bound.
#[test]
fn the_message_limit_holds_after_a_close_frame_was_sent() {
    let mut server = server_with(|config| config.max_message_size = Some(100));
    server.close(1000, "").unwrap();
    let closing = sent(&mut server);

    let within = receive(&mut server, &frame(0x82, &[0; 100]));
    let over = receive(
        &mut server,
        &[frame(0x02, &[0; 60]), frame(0x00, &[0; 41])[..8].to_vec()].concat(),
    );

    assert_eq!(closing, b"\x88\x02\x03\xe8");
    assert_eq!(within, [binary(&[0; 100])]);
    assert_eq!(over, [close(1009, TOO_BIG)]);
    assert_eq!(server.state(), State::Closed);
    // The one Close frame went out before.
    assert_eq!(sent(&mut server), []);
}

// The advisory of the test above, for the other limit.
#[test]
fn the_fragment_limit_holds_after_a_close_frame_was_sent() {
    let mut server = server_with(|config| config.max_fragments = Some(4));
    server.close(1000, "").unwrap();

    let events = receive(
        &mut server,
        &[frame(0x01, b""), frame(0x00, b"").repeat(4)].concat(),
    );

    assert_eq!(events, [close(1009, TOO_MANY_FRAGMENTS)]);
}

// 1006 stands for a connection that ended without a Close frame (RFC 6455
// Section 7.4.1) and is never sent.
#[test]
fn the_end_of_input_without_a_close_frame_is_reported_as_1006() {
    let mut server = server();

    server.receive_eof();
    let state = server.state();
    let ended = events(&mut server);

    assert_eq!(state, State::Closed);
    assert_eq!(ended, [close(1006, "")]);
    assert_eq!(events(&mut server), []);
    assert_eq!(sent(&mut server), []);
}

#[test]
fn input_after_the_end_of_input_is_discarded() {
    let mut server = server();
    server.receive_eof();
    let ended = events(&mut server);

    let later = receive(&mut server, &frame(0x81, b"late"));
    server.receive_eof();

    assert_eq!(ended, [close(1006, "")]);
    assert_eq!(later, []);
    assert_eq!(events(&mut server), []);
}

#[test]
fn frames_received_before_the_end_of_input_are_still_reported() {
    let mut server = server();

    server.receive_data(
        &[
            frame(0x81, b"last words"),
            frame(0x81, b"cut")[..4].to_vec(),
        ]
        .concat(),
    );
    server.receive_eof();
    let state = server.state();
    let ended = events(&mut server);

    assert_eq!(state, State::Closed);
    assert_eq!(ended, [text("last words"), close(1006, "")]);
    assert_eq!(sent(&mut server), []);
}

#[test]
fn the_end_of_input_after_the_peers_close_frame_is_not_abnormal() {
    let mut server = server();

    server.receive_data(&frame(0x88, b"\x03\xe8"));
    server.receive_eof();
    let ended = events(&mut server);

    assert_eq!(ended, [close(1000, "")]);
    assert_eq!(events(&mut server), []);
}

// https://github.com/coder/websocket/issues/578: a connection closing
// inside a fragmented message returned the part received as a complete
// message.
#[test]
fn a_message_cut_off_by_the_end_of_input_is_not_delivered() {
    let mut server = server();

    server.receive_data(&[frame(0x01, b"only the first"), frame(0x00, b" half")].concat());
    server.receive_eof();

    assert_eq!(events(&mut server), [close(1006, "")]);
}

// The report of the test above: delivered piece by piece, no piece claims
// to end the message.
#[test]
fn no_piece_ends_a_message_cut_off_by_the_end_of_input() {
    let mut server = server_with(|config| config.partial_messages = true);

    server.receive_data(&frame(0x01, b"only the first"));
    server.receive_eof();

    assert_eq!(
        events(&mut server),
        [text_piece("only the first"), close(1006, "")]
    );
}

#[test]
fn input_after_the_close_event_is_discarded() {
    let mut server = server();
    // Even bytes that are no frame at all.
    let wire = [frame(0x88, b"\x03\xe8"), vec![0xFF; 20]].concat();

    let closed = receive(&mut server, &wire);
    let later = receive(&mut server, &frame(0x81, b"late"));

    assert_eq!(closed, [close(1000, "")]);
    assert_eq!(later, []);
    assert_eq!(sent(&mut server), b"\x88\x02\x03\xe8");
}

// https://github.com/python-websockets/websockets/issues/1651: a frame with
// opcode 15 after the server's Close frame hung the client.
#[test]
fn a_client_ignores_what_follows_the_servers_close_frame() {
    let mut client = client();
    let wire = [unmasked(0x88, b"\x03\xe8"), unmasked(0x8F, b"")].concat();

    let closed = receive(&mut client, &wire);
    let state = client.state();
    let later = receive(&mut client, &unmasked(0x8F, b""));
    client.receive_eof();

    assert_eq!(closed, [close(1000, "")]);
    assert_eq!(state, State::Closing);
    assert_eq!(later, []);
    assert_eq!(events(&mut client), []);
    assert_eq!(client.state(), State::Closed);
}

// A connection that fails stops reading and sending at once.
#[test]
fn a_failed_connection_is_closed_and_ignores_what_follows() {
    let mut client = client();

    let failed = receive(&mut client, &frame(0x81, b"x"));
    let state = client.state();
    let refused = client.send_text("x").unwrap_err().to_string();
    let later = receive(&mut client, &unmasked(0x81, b"x"));
    client.receive_eof();

    assert_eq!(failed, [close(1002, "masked frame from a server")]);
    assert_eq!(state, State::Closed);
    assert_eq!(refused, "the connection is closed");
    assert_eq!(later, []);
    assert_eq!(events(&mut client), []);
}

// The buffers of a connection may hold megabytes; its role and state say
// what it is.
#[test]
fn a_connection_prints_its_role_and_state() {
    let mut connection = client();
    connection.close(1000, "").unwrap();

    let printed = format!("{connection:?}");

    assert_eq!(printed, "Connection { role: Client, state: Closing, .. }");
}

#[test]
fn closing_again_does_nothing() {
    let mut server = server();

    server.close(1001, "").unwrap();
    server.close(1002, "again").unwrap();
    let closing = sent(&mut server);
    let closed = receive(&mut server, &frame(0x88, b"\x03\xe9"));
    server.close(1000, "").unwrap();

    assert_eq!(closing, b"\x88\x02\x03\xe9");
    assert_eq!(closed, [close(1001, "")]);
    assert_eq!(sent(&mut server), []);
}

#[test]
fn the_arguments_of_close_are_checked_whatever_the_state() {
    let mut server = server();
    server.close(1000, "").unwrap();
    server.receive_eof();

    let refused = server.close(1006, "").unwrap_err().to_string();

    assert_eq!(
        refused,
        "close code must be 1000-1003, 1007-1014 or 3000-4999"
    );
}

#[test]
fn compressed_messages_cross_with_every_setting() {
    let binary_message = counting(256 * 300);
    for bits in 8..=15 {
        for no_context_takeover in [false, true] {
            let params = DeflateParams::default()
                .with_server_no_context_takeover(no_context_takeover)
                .with_client_no_context_takeover(no_context_takeover)
                .with_server_max_window_bits(bits)
                .and_then(|value| value.with_client_max_window_bits(bits))
                .unwrap();
            let connection = |role| {
                let params = params.clone();
                Connection::new(role, config(|config| config.deflate = Some(params)))
            };
            let mut ends = [connection(Role::Client), connection(Role::Server)];
            // Each way twice, for what context takeover carries over; the
            // second time a byte at a time.
            for step in [usize::MAX, 1, usize::MAX, 1] {
                let [sender, receiver] = &mut ends;
                sender.send_text("").unwrap();
                sender.send_text_partial(&"abc".repeat(1000)).unwrap();
                sender.send_text_partial("").unwrap();
                sender.send_text(&"def".repeat(1000)).unwrap();
                sender.send_binary(&binary_message).unwrap();
                let wire = sent(sender);

                let events = feed(receiver, &wire, step);

                assert_eq!(
                    events,
                    [
                        text(""),
                        text(&("abc".repeat(1000) + &"def".repeat(1000))),
                        binary(&binary_message),
                    ],
                    "{bits} bits, no context takeover: {no_context_takeover}"
                );
                ends.reverse();
            }
        }
    }
}

#[test]
fn a_repetitive_message_is_smaller_on_the_wire_when_compressed() {
    let message = "compress me ".repeat(500);
    let (mut client, mut server) = (deflating(Role::Client), deflating(Role::Server));

    client.send_text(&message).unwrap();
    let wire = sent(&mut client);
    let events = receive(&mut server, &wire);

    assert_eq!(wire[0], 0xC1);
    assert!(wire.len() < 100, "{} bytes", wire.len());
    assert_eq!(events, [text(&message)]);
}
