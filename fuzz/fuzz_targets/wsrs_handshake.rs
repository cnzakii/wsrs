#![no_main]

mod common;

use common::{Ev, drain};
use libfuzzer_sys::fuzz_target;
use wsrs::{
    Config, Connection, Deflate, HandshakeOptions, Role, client_handshake, server_handshake,
};

/// A permessage-deflate configuration picked by two bytes.
fn deflate(bits: u8, flags: u8) -> Deflate {
    let limit = |bits: u8| (bits >= 9).then_some(bits);
    Deflate::default()
        .with_server_no_context_takeover(flags & 0x01 != 0)
        .with_client_no_context_takeover(flags & 0x02 != 0)
        .with_server_max_window_bits(limit(bits & 0x0F))
        .and_then(|value| value.with_client_max_window_bits(limit(bits >> 4)))
        .expect("the settings are in range")
}

fn options(control: u8, bits: u8) -> HandshakeOptions {
    let mut options = HandshakeOptions::default();
    options.extended_connect = control & 0x80 != 0;
    if control & 0x40 != 0 {
        options.subprotocols = vec!["chat".to_owned(), "superchat".to_owned()];
    }
    if control & 0x20 != 0 {
        options.deflate = Some(deflate(bits, control));
    }
    options
}

/// The header fields of `data`: one per line, split at the first colon.
fn fields(data: &[u8]) -> Vec<(&[u8], &[u8])> {
    data.split(|byte| *byte == b'\n')
        .map(|line| {
            let colon = line.iter().position(|byte| *byte == b':');
            colon.map_or((line, &[][..]), |at| (&line[..at], &line[at + 1..]))
        })
        .collect()
}

fn connection(role: Role, deflate: Option<wsrs::DeflateParams>) -> Connection {
    let mut config = Config::default();
    config.deflate = deflate;
    Connection::new(role, config)
}

// Header parsing never panics; whatever a server accepts it answers with
// headers that are safe to send and describe what it agreed to; and a wsrs
// client and a wsrs server always agree, under any two configurations, on
// parameters their connections can talk with.
fuzz_target!(|input: &[u8]| {
    let [control, bits, peer_bits, text @ ..] = input else {
        return;
    };
    let options = options(*control, *bits);
    let headers = fields(text);

    // Arbitrary headers as a request.
    match server_handshake(&headers, &options) {
        Ok(accepted) => {
            for (name, value) in &accepted.headers {
                assert_eq!(*name, name.to_ascii_lowercase());
                assert!(!value.contains(['\r', '\n', '\0']), "{value:?}");
            }
            let has = |name| accepted.headers.iter().any(|(header, _)| *header == name);
            assert_eq!(has("sec-websocket-accept"), !options.extended_connect);
            assert_eq!(has("sec-websocket-extensions"), accepted.deflate.is_some());
            assert_eq!(
                has("sec-websocket-protocol"),
                accepted.subprotocol.is_some()
            );
            assert!(accepted.deflate.is_none() || options.deflate.is_some());
            if let Some(subprotocol) = &accepted.subprotocol {
                assert!(options.subprotocols.contains(subprotocol));
            }
        }
        Err(error) => assert!(matches!(error.status, 400 | 426 | 501)),
    }

    // Arbitrary headers as a response.
    let offer = client_handshake(&options).expect("the options are valid");
    for status in [101, 200] {
        if let Ok(accepted) = offer.verify(status, &headers) {
            assert!(accepted.deflate.is_none() || options.deflate.is_some());
            if let Some(subprotocol) = &accepted.subprotocol {
                assert!(options.subprotocols.contains(subprotocol));
            }
        }
    }

    // A wsrs client and a wsrs server with configurations of their own.
    let mut peer = options.clone();
    peer.deflate = Some(deflate(*peer_bits, *control >> 2));
    let accepted = server_handshake(offer.headers(), &peer).expect("a wsrs offer is valid");
    let verified = offer
        .verify(
            if options.extended_connect { 200 } else { 101 },
            &accepted.headers,
        )
        .expect("a wsrs answer is valid");
    assert_eq!(verified.subprotocol, accepted.subprotocol);
    assert_eq!(verified.deflate.is_some(), options.deflate.is_some());
    if let (Some(client), Some(server)) = (&verified.deflate, &accepted.deflate) {
        assert_eq!(
            client.server_max_window_bits(),
            server.server_max_window_bits()
        );
        assert_eq!(
            client.client_max_window_bits(),
            server.client_max_window_bits()
        );
        assert_eq!(
            client.server_no_context_takeover(),
            server.server_no_context_takeover()
        );
        assert_eq!(
            client.client_no_context_takeover(),
            server.client_no_context_takeover()
        );
    }
    let mut client = connection(Role::Client, verified.deflate);
    let mut server = connection(Role::Server, accepted.deflate);
    let message = String::from_utf8_lossy(text);
    let deliver = |from: &mut Connection, to: &mut Connection| {
        from.send_text(&message).expect("the connection is open");
        let wire: Vec<u8> = from.data_to_send().collect();
        to.receive_data(&wire);
        let mut events = Vec::new();
        drain(to, &mut events, 2);
        assert_eq!(events, [Ev::Text(message.clone().into_owned(), true)]);
    };
    // Twice, for what context takeover carries from one message to the next.
    for _ in 0..2 {
        deliver(&mut client, &mut server);
        deliver(&mut server, &mut client);
    }
});
