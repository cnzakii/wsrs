//! The opening handshake at the level of header lists, through the public
//! API only: RFC 6455 Section 4 for an HTTP/1.1 Upgrade, RFC 8441 and RFC
//! 9220 for an extended CONNECT, and RFC 7692 Section 7 for the negotiation
//! of permessage-deflate. Where another implementation's bug report or
//! advisory prompted a case, the comment cites it.

use std::collections::HashSet;
use std::time::Instant;
use wsrs::{
    ClientOffer, Deflate, DeflateParams, HandshakeOptions, Header, accept_key, client_handshake,
    server_handshake,
};

// RFC 6455 Section 1.3.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

const NOT_AN_UPGRADE: &str = "not a WebSocket upgrade request";
const VERSION: &str = "unsupported WebSocket version";
const ACCEPT_KEY: &str = "missing or incorrect Sec-WebSocket-Accept";
const NOT_OFFERED: &str = "server selected an extension not offered";
const PARAMETERS: &str = "invalid permessage-deflate parameters";
const EXTENSIONS: &str = "Sec-WebSocket-Extensions";
const PROTOCOL: &str = "Sec-WebSocket-Protocol";

/// A header field as a peer sent it; the value may be any bytes.
type Field = (&'static str, Vec<u8>);

/// The request of RFC 6455 Section 1.3.
fn request() -> Vec<Field> {
    [
        ("Host", "server.example.com"),
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", KEY),
        ("Origin", "http://example.com"),
        ("Sec-WebSocket-Version", "13"),
    ]
    .map(|(name, value)| (name, value.as_bytes().to_vec()))
    .to_vec()
}

/// That request less the fields called `name`.
fn without(name: &str) -> Vec<Field> {
    let mut fields = request();
    fields.retain(|(field, _)| !field.eq_ignore_ascii_case(name));
    fields
}

/// `fields` and one more.
fn with(mut fields: Vec<Field>, name: &'static str, value: impl AsRef<[u8]>) -> Vec<Field> {
    fields.push((name, value.as_ref().to_vec()));
    fields
}

/// The default options with `edit` applied.
fn options(edit: impl FnOnce(&mut HandshakeOptions)) -> HandshakeOptions {
    let mut options = HandshakeOptions::default();
    edit(&mut options);
    options
}

fn plain() -> HandshakeOptions {
    HandshakeOptions::default()
}

fn supporting(subprotocols: &[&str]) -> HandshakeOptions {
    options(|options| options.subprotocols = subprotocols.iter().map(|&name| name.into()).collect())
}

fn deflating(settings: Deflate) -> HandshakeOptions {
    options(|options| options.deflate = Some(settings))
}

fn extended() -> HandshakeOptions {
    options(|options| options.extended_connect = true)
}

/// Settings with these window limits and context takeover flags, in the
/// order server, client.
fn settings(windows: (Option<u8>, Option<u8>), no_context_takeover: (bool, bool)) -> Deflate {
    Deflate::default()
        .with_server_no_context_takeover(no_context_takeover.0)
        .with_client_no_context_takeover(no_context_takeover.1)
        .with_server_max_window_bits(windows.0)
        .and_then(|value| value.with_client_max_window_bits(windows.1))
        .unwrap()
}

/// Agreed parameters with these windows and context takeover flags, in the
/// order server, client.
fn agreed(windows: (u8, u8), no_context_takeover: (bool, bool)) -> DeflateParams {
    DeflateParams::default()
        .with_server_no_context_takeover(no_context_takeover.0)
        .with_client_no_context_takeover(no_context_takeover.1)
        .with_server_max_window_bits(windows.0)
        .and_then(|value| value.with_client_max_window_bits(windows.1))
        .unwrap()
}

fn header(name: &'static str, value: &str) -> Header {
    (name, value.to_owned())
}

/// The headers that say which protocol a 426 response asks for.
fn upgrade() -> Vec<Header> {
    vec![
        header("upgrade", "websocket"),
        header("connection", "Upgrade"),
    ]
}

fn upgrade_to_13() -> Vec<Header> {
    vec![
        header("upgrade", "websocket"),
        header("connection", "Upgrade"),
        header("sec-websocket-version", "13"),
    ]
}

/// The status, headers and reason a request is rejected with.
fn rejection<N: AsRef<[u8]>, V: AsRef<[u8]>>(
    headers: &[(N, V)],
    options: &HandshakeOptions,
) -> (u16, Vec<Header>, &'static str) {
    let error = server_handshake(headers, options).unwrap_err();
    (error.status, error.headers, error.reason)
}

/// The response element and the parameters a server with `settings` answers
/// the offer in `Sec-WebSocket-Extensions` with, or `None` when it declines.
fn negotiate(settings: &Deflate, offer: impl AsRef<[u8]>) -> Option<(String, DeflateParams)> {
    let accepted = server_handshake(
        &with(request(), EXTENSIONS, offer),
        &deflating(settings.clone()),
    )
    .unwrap();
    let element = accepted
        .headers
        .iter()
        .find(|(name, _)| *name == "sec-websocket-extensions")
        .map(|(_, value)| value.clone());
    assert_eq!(element.is_some(), accepted.deflate.is_some());
    element.zip(accepted.deflate)
}

/// The response of a server without options to `offer`.
fn response(offer: &ClientOffer) -> Vec<Field> {
    server_handshake(offer.headers(), &plain())
        .unwrap()
        .headers
        .into_iter()
        .map(|(name, value)| (name, value.into_bytes()))
        .collect()
}

/// What a client with `settings` makes of a response whose
/// `Sec-WebSocket-Extensions` is `answer`: the parameters, or why it refuses.
fn confirm(settings: &Deflate, answer: impl AsRef<[u8]>) -> Result<DeflateParams, &'static str> {
    let offer = client_handshake(&deflating(settings.clone())).unwrap();
    let headers = with(response(&offer), EXTENSIONS, answer);
    match offer.verify(101, &headers) {
        Ok(accepted) => Ok(accepted.deflate.expect("the extension was answered")),
        Err(error) => Err(error.reason),
    }
}

/// Why a client that offered the subprotocol "chat" refuses `headers`.
fn refusal(status: u16, change: impl FnOnce(Vec<Field>) -> Vec<Field>) -> &'static str {
    let offer = client_handshake(&supporting(&["chat"])).unwrap();
    let headers = change(response(&offer));
    offer.verify(status, &headers).unwrap_err().reason
}

// RFC 6455 Sections 1.3 and 4.2.2: the example key and its accept value.
#[test]
fn the_accept_key_of_the_rfc_example() {
    assert_eq!(accept_key(KEY.as_bytes()), ACCEPT);
}

// RFC 6455 Sections 1.3 and 4.2.2: the example request and its response.
#[test]
fn the_server_answers_the_request_of_rfc_6455() {
    let accepted = server_handshake(&request(), &plain()).unwrap();

    assert_eq!(
        accepted.headers,
        [
            header("upgrade", "websocket"),
            header("connection", "Upgrade"),
            header("sec-websocket-accept", ACCEPT),
        ]
    );
    assert_eq!((accepted.subprotocol, accepted.deflate), (None, None));
}

// RFC 9110 Section 5.1: field names are case-insensitive.
#[test]
fn header_names_are_compared_without_case() {
    let shouting: Vec<(String, Vec<u8>)> = request()
        .into_iter()
        .map(|(name, value)| (name.to_uppercase(), value))
        .collect();
    let offer = client_handshake(&plain()).unwrap();
    let answer: Vec<(String, Vec<u8>)> = response(&offer)
        .into_iter()
        .map(|(name, value)| (name.to_uppercase(), value))
        .collect();

    let accepted = server_handshake(&shouting, &plain()).unwrap();
    let verified = offer.verify(101, &answer);

    assert_eq!(accepted.headers[2], header("sec-websocket-accept", ACCEPT));
    assert!(verified.is_ok());
}

// RFC 9110 Section 5.5: whitespace around a field value is not part of it.
#[test]
fn whitespace_around_header_values_is_ignored() {
    let pad = |fields: Vec<Field>| -> Vec<Field> {
        fields
            .into_iter()
            .map(|(name, value)| (name, [&b"  "[..], &value, b"\t "].concat()))
            .collect()
    };
    let offer = client_handshake(&plain()).unwrap();

    let accepted = server_handshake(&pad(request()), &plain()).unwrap();
    let verified = offer.verify(101, &pad(response(&offer)));

    assert_eq!(accepted.headers[2], header("sec-websocket-accept", ACCEPT));
    assert!(verified.is_ok());
}

// RFC 6455 Section 4.2.1: the request must ask to upgrade to "websocket"
// with a Connection field that includes "Upgrade"; RFC 9110 Section 15.5.22
// has the 426 response name the protocol.
// https://github.com/uNetworking/uWebSockets/pull/1966: any request with
// Sec-WebSocket-Key was upgraded.
#[test]
fn a_request_that_does_not_ask_to_upgrade_to_websocket_is_answered_426() {
    let requests = [
        ("no upgrade", without("upgrade")),
        ("no connection", without("connection")),
        (
            "another upgrade",
            with(without("upgrade"), "Upgrade", "h2c"),
        ),
        (
            "upgrade with a version",
            with(without("upgrade"), "Upgrade", "websocket/13"),
        ),
        (
            "connection without upgrade",
            with(without("connection"), "Connection", "keep-alive"),
        ),
    ];
    for (name, headers) in requests {
        let rejected = rejection(&headers, &plain());

        assert_eq!(rejected, (426, upgrade(), NOT_AN_UPGRADE), "{name}");
    }
}

// RFC 9110 Section 5.6.2: a token is ASCII, so a byte next to "websocket"
// makes another value of it.
// https://github.com/uNetworking/uWebSockets/pull/1971: a byte above 0x7F
// reached the ctype functions as a negative char, which is undefined
// behaviour.
#[test]
fn a_byte_outside_ascii_makes_another_upgrade_token() {
    for byte in [0x80, 0xE9, 0xFF, 0x00, 0x7F] {
        let value = [&b"websocket"[..], &[byte]].concat();
        let headers = with(without("upgrade"), "Upgrade", value);

        let rejected = rejection(&headers, &plain());

        assert_eq!(rejected, (426, upgrade(), NOT_AN_UPGRADE), "{byte:#x}");
    }
}

// RFC 6455 Section 4.2.1: one Sec-WebSocket-Key.
#[test]
fn a_missing_or_repeated_key_is_answered_400() {
    let requests = [
        without("sec-websocket-key"),
        with(request(), "Sec-WebSocket-Key", KEY),
    ];
    for headers in requests {
        let rejected = rejection(&headers, &plain());

        assert_eq!(
            rejected,
            (400, vec![], "missing or repeated Sec-WebSocket-Key")
        );
    }
}

// RFC 6455 Section 4.2.1: a key that, "when decoded, is 16 bytes in length".
// https://github.com/snapview/tungstenite-rs/issues/377: an empty key was
// answered, with Kfh9QIsMVZcl6xEPYxPHzW8SZ8w=.
// https://github.com/gorilla/websocket/issues/617: a key decoding to 20
// bytes was accepted.
// https://github.com/denoland/fastwebsockets/issues/146: the server accepted
// the key "x".
#[test]
fn a_key_that_is_not_16_bytes_in_base64_is_answered_400() {
    let keys: [&[u8]; 9] = [
        b"",
        b"x",
        b"dGhlIHNhbXBsZSBub25jZQ",           // No padding.
        b"dGhlIHNhbXBsZSBub25j====",         //
        b"AAAAAAAAAAAAAAAAAAAAAAAAAAA=",     // 20 bytes.
        b"AAAAAAAAAAAAAAAAAAA=",             // 14 bytes.
        b"dGhlIHNhbX!sZSBub25jZQ==",         //
        b"dGhlIHNhbX sZSBub25jZQ==",         //
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff==",
    ];
    for key in keys {
        let headers = with(without("sec-websocket-key"), "Sec-WebSocket-Key", key);

        let rejected = rejection(&headers, &plain());

        assert_eq!(
            rejected,
            (400, vec![], "invalid Sec-WebSocket-Key"),
            "{key:?}"
        );
    }
}

// RFC 6455 Sections 4.2.1 and 4.4: one Sec-WebSocket-Version, saying 13;
// Section 4.2.2 answers anything else with 426 and the version supported.
#[test]
fn a_version_other_than_13_is_answered_426_with_the_version_supported() {
    let mut requests = vec![
        without("sec-websocket-version"),
        with(request(), "Sec-WebSocket-Version", "13"),
    ];
    for version in ["", "7", "8", "12", "14", "013", "13, 8", "8, 13"] {
        requests.push(with(
            without("sec-websocket-version"),
            "Sec-WebSocket-Version",
            version,
        ));
    }
    for headers in requests {
        let rejected = rejection(&headers, &plain());

        assert_eq!(rejected, (426, upgrade_to_13(), VERSION), "{headers:?}");
    }
}

// RFC 6455 Section 4.2.1, whatever version the request names.
// https://github.com/advisories/GHSA-4mp9-239f-g9hg (CVE-2026-59898):
// Netty's handshakers for versions 7 and 8 upgraded requests that had no
// Connection or Upgrade header.
#[test]
fn an_old_version_does_not_skip_the_upgrade_checks() {
    for version in ["7", "8"] {
        let bare: Vec<Field> = vec![
            ("Sec-WebSocket-Key", KEY.into()),
            ("Sec-WebSocket-Version", version.into()),
        ];
        let complete = with(
            without("sec-websocket-version"),
            "Sec-WebSocket-Version",
            version,
        );

        let rejected = [rejection(&bare, &plain()), rejection(&complete, &plain())];

        assert_eq!(
            rejected,
            [
                (426, upgrade(), NOT_AN_UPGRADE),
                (426, upgrade_to_13(), VERSION),
            ]
        );
    }
}

/// `Connection` fields that say "Upgrade" somewhere.
/// https://github.com/python-hyper/wsproto/issues/58 and
/// https://github.com/denoland/fastwebsockets/issues/146: the value was
/// compared as a whole, so Firefox's "keep-alive, Upgrade" was refused.
/// https://github.com/python-hyper/wsproto/pull/211: of repeated Connection
/// lines only the last was read.
const CONNECTIONS: [&[&str]; 6] = [
    &["keep-alive, Upgrade"],
    &["UPGRADE"],
    &["keep-alive", "upgrade"],
    &["Upgrade", "keep-alive"],
    &["keep-alive", "Upgrade"],
    &[",, upgrade ,"],
];

// RFC 6455 Section 4.2.1: "A |Connection| header field that includes the
// token 'Upgrade', treated as an ASCII case-insensitive value"; RFC 9110
// Section 7.6.1 makes it a list that several lines may carry.
#[test]
fn the_server_reads_connection_as_a_list_of_tokens_across_lines() {
    for lines in CONNECTIONS {
        let headers = lines.iter().fold(without("connection"), |fields, line| {
            with(fields, "Connection", line)
        });

        let accepted = server_handshake(&headers, &plain()).unwrap();

        assert_eq!(
            accepted.headers[2],
            header("sec-websocket-accept", ACCEPT),
            "{lines:?}"
        );
    }
}

// RFC 6455 Section 4.1, for the response. The reports above CONNECTIONS.
#[test]
fn the_client_reads_connection_as_a_list_of_tokens_across_lines() {
    for lines in CONNECTIONS {
        let offer = client_handshake(&plain()).unwrap();
        let mut headers = response(&offer);
        headers.retain(|(name, _)| *name != "connection");
        let headers = lines
            .iter()
            .fold(headers, |fields, line| with(fields, "connection", line));

        let verified = offer.verify(101, &headers);

        assert!(verified.is_ok(), "{lines:?}");
    }
}

// RFC 6455 Section 4.2.1: "An |Upgrade| header field containing the value
// 'websocket', treated as an ASCII case-insensitive value"; RFC 9110
// Section 7.8 makes it a list.
#[test]
fn upgrade_is_a_list_of_tokens_without_case() {
    for value in ["WebSocket", "WEBSOCKET", "h2c, websocket"] {
        let headers = with(without("upgrade"), "Upgrade", value);

        let accepted = server_handshake(&headers, &plain()).unwrap();

        assert_eq!(
            accepted.headers[2],
            header("sec-websocket-accept", ACCEPT),
            "{value}"
        );
    }
}

// RFC 6455 Section 4.2.2: the server picks among the subprotocols the client
// offered, by its own preference, or none; Section 11.3.4 lets the client
// split the list over several lines, and names are case-sensitive tokens.
// https://github.com/snapview/tungstenite-rs/issues/456: subprotocols were
// compared with their whitespace, the offer "foo, bar" split at commas only.
// https://github.com/python-hyper/wsproto/issues/175: of repeated
// Sec-WebSocket-Protocol lines only the last was used.
#[test]
fn the_server_selects_its_first_subprotocol_that_was_offered() {
    let cases: [(&[&str], &[&str], Option<&str>); 14] = [
        (
            &["chat, superchat"],
            &["superchat", "chat"],
            Some("superchat"),
        ),
        (&["chat, superchat"], &["chat", "superchat"], Some("chat")),
        (&["chat"], &["superchat", "chat"], Some("chat")),
        (&["chat,superchat"], &["superchat"], Some("superchat")),
        (&[" chat ,\tsuperchat "], &["superchat"], Some("superchat")),
        (&["foo, bar ,\tbaz"], &["bar"], Some("bar")),
        (&["foo, bar ,\tbaz"], &["baz"], Some("baz")),
        (&["chat", "superchat"], &["superchat"], Some("superchat")),
        (&["chat", "superchat"], &["chat"], Some("chat")),
        (&["chat"], &["superchat"], None),
        (&["chat"], &[], None),
        (&[], &["chat"], None),
        (&["Chat"], &["chat"], None),
        (&["chat2"], &["chat"], None),
    ];
    for (offered, supported, selected) in cases {
        let headers = offered
            .iter()
            .fold(request(), |fields, line| with(fields, PROTOCOL, line));

        let accepted = server_handshake(&headers, &supporting(supported)).unwrap();

        let answered: Vec<Header> = selected
            .iter()
            .map(|name| header("sec-websocket-protocol", name))
            .collect();
        assert_eq!(accepted.subprotocol.as_deref(), selected, "{offered:?}");
        assert_eq!(accepted.headers[3..], answered, "{offered:?}");
    }
}

// RFC 6455 Sections 11.3.2 and 11.3.4 let Sec-WebSocket-Extensions and
// Sec-WebSocket-Protocol be split over several lines.
// https://github.com/python-hyper/wsproto/issues/175: of the repeated lines
// only the last was used.
#[test]
fn repeated_list_headers_are_one_list() {
    let headers = [
        (PROTOCOL, "chat"),
        (EXTENSIONS, "permessage-deflate"),
        (PROTOCOL, "superchat"),
        (EXTENSIONS, "x-other"),
    ]
    .into_iter()
    .fold(request(), |fields, (name, value)| with(fields, name, value));
    let options = options(|options| {
        options.subprotocols = vec!["chat".into()];
        options.deflate = Some(Deflate::default());
    });

    let accepted = server_handshake(&headers, &options).unwrap();

    assert_eq!(accepted.subprotocol.as_deref(), Some("chat"));
    assert_eq!(accepted.deflate, Some(DeflateParams::default()));
}

// RFC 6455 Section 4.1: what the client's request must carry.
#[test]
fn the_client_offers_an_upgrade_to_version_13_with_a_key() {
    let offer = client_handshake(&plain()).unwrap();

    let (key, rest): (Vec<&Header>, Vec<&Header>) = offer
        .headers()
        .iter()
        .partition(|(name, _)| *name == "sec-websocket-key");
    assert_eq!(
        rest,
        [
            &header("upgrade", "websocket"),
            &header("connection", "Upgrade"),
            &header("sec-websocket-version", "13"),
        ]
    );
    assert_eq!(key.len(), 1);
    // 16 bytes in base64: 22 digits, the last of which carries 4 bits, and
    // the padding.
    let digits = key[0].1.as_bytes();
    assert_eq!(digits.len(), 24);
    assert!(
        digits[..22]
            .iter()
            .all(|digit| digit.is_ascii_alphanumeric() || b"+/".contains(digit))
    );
    assert!(b"AQgw".contains(&digits[21]));
    assert_eq!(digits[22..], *b"==");
}

// RFC 6455 Section 4.1: the subprotocols in order of preference, and RFC
// 7692 Section 7: the offer. `client_max_window_bits` is always there,
// because a server may only send it to a client that says so (Section
// 7.1.2.2).
#[test]
fn the_client_offers_its_subprotocols_and_permessage_deflate() {
    let options = options(|options| {
        options.subprotocols = vec!["chat".into(), "superchat".into()];
        options.deflate = Some(Deflate::default());
    });

    let offer = client_handshake(&options).unwrap();

    assert_eq!(
        offer.headers()[4..],
        [
            header("sec-websocket-protocol", "chat, superchat"),
            header(
                "sec-websocket-extensions",
                "permessage-deflate; client_max_window_bits"
            ),
        ]
    );
}

// RFC 7692 Section 7.1: the client's settings are its offer.
#[test]
fn the_client_offers_the_limits_it_is_configured_with() {
    let limits = settings((Some(12), Some(11)), (true, true));

    let offer = client_handshake(&deflating(limits)).unwrap();

    assert_eq!(
        offer.headers()[4..],
        [header(
            "sec-websocket-extensions",
            "permessage-deflate; server_no_context_takeover; client_no_context_takeover; \
             server_max_window_bits=12; client_max_window_bits=11"
        )]
    );
}

// RFC 6455 Section 4.1: the key is "a nonce ... selected randomly for each
// connection".
#[test]
fn every_offer_has_a_key_of_its_own() {
    let keys: HashSet<String> = (0..50)
        .map(|_| client_handshake(&plain()).unwrap().headers()[2].1.clone())
        .collect();

    assert_eq!(keys.len(), 50);
}

// RFC 6455 Section 4.1: subprotocols are distinct tokens (RFC 9110 Section
// 5.6.2).
#[test]
fn the_client_refuses_a_subprotocol_that_is_repeated_or_not_a_token() {
    let not_a_token = "subprotocol is not an HTTP token";
    let cases: [(&[&str], &str); 7] = [
        (&["chat", "chat"], "subprotocol is repeated"),
        (&[""], not_a_token),
        (&["a b"], not_a_token),
        (&["a,b"], not_a_token),
        (&["a\r\nb"], not_a_token),
        (&["é"], not_a_token),
        (&["\"a\""], not_a_token),
    ];
    for (subprotocols, reason) in cases {
        let refused = client_handshake(&supporting(subprotocols)).unwrap_err();

        assert_eq!(refused.to_string(), reason, "{subprotocols:?}");
    }
}

// RFC 9110 Section 5.6.2: the characters of a token.
#[test]
fn every_token_character_may_appear_in_a_subprotocol() {
    let name = "!#$%&'*+-.^_`|~09AZaz";
    let options = supporting(&[name]);

    let offer = client_handshake(&options).unwrap();
    let accepted = server_handshake(offer.headers(), &options).unwrap();
    let verified = offer.verify(101, &accepted.headers).unwrap();

    assert_eq!(verified.subprotocol.as_deref(), Some(name));
}

// RFC 6455 Section 4.1: a response that selects no subprotocol and no
// extension is accepted, and there is nothing to send in return.
#[test]
fn the_client_accepts_an_answer_without_a_subprotocol_or_an_extension() {
    let options = options(|options| {
        options.subprotocols = vec!["a".into(), "chat".into()];
        options.deflate = Some(Deflate::default());
    });
    let offer = client_handshake(&options).unwrap();

    let verified = offer.verify(101, &response(&offer)).unwrap();

    assert_eq!(
        (verified.headers, verified.subprotocol, verified.deflate),
        (vec![], None, None)
    );
}

// RFC 6455 Section 4.1: the subprotocol the server selected, without the
// whitespace around it. The offer holds no state, so it can be verified
// again.
// https://github.com/snapview/tungstenite-rs/issues/456: the client compared
// the selected subprotocol with " bar".
#[test]
fn the_client_accepts_one_of_the_subprotocols_it_offered() {
    let offer = client_handshake(&supporting(&["foo", "bar"])).unwrap();
    let headers = with(response(&offer), PROTOCOL, "  bar ");

    let verified = [offer.verify(101, &headers), offer.verify(101, &headers)]
        .map(|verified| verified.unwrap().subprotocol);

    assert_eq!(verified, [Some("bar".to_owned()), Some("bar".to_owned())]);
}

// RFC 6455 Section 4.1: the client must fail the connection unless the
// status is 101, the Upgrade and Connection fields are those of a WebSocket
// upgrade, and Sec-WebSocket-Accept is the value computed from its own key.
// https://github.com/denoland/fastwebsockets/issues/146: the client never
// compared Sec-WebSocket-Accept with its key.
#[test]
fn the_client_refuses_an_answer_that_does_not_complete_the_upgrade() {
    let other_case = |value: &[u8]| -> Vec<u8> {
        let swap = |byte: &u8| match byte {
            b'a'..=b'z' => byte.to_ascii_uppercase(),
            _ => byte.to_ascii_lowercase(),
        };
        value.iter().map(swap).collect()
    };

    let refused = [
        refusal(200, |headers| headers),
        refusal(400, |headers| headers),
        refusal(101, |headers| headers[1..].to_vec()),
        refusal(101, |headers| vec![headers[0].clone(), headers[2].clone()]),
        refusal(101, |headers| headers[..2].to_vec()),
        refusal(101, |headers| {
            with(headers[..2].to_vec(), "sec-websocket-accept", ACCEPT)
        }),
        refusal(101, |headers| {
            let accept = other_case(&headers[2].1);
            with(headers[..2].to_vec(), "sec-websocket-accept", accept)
        }),
        refusal(101, |headers| {
            with(headers[..2].to_vec(), "sec-websocket-accept", "")
        }),
        refusal(101, |headers| {
            let accept = headers[2].1.clone();
            with(headers, "sec-websocket-accept", accept)
        }),
    ];

    let not_101 = "response status is not 101";
    let no_upgrade = "response does not upgrade to WebSocket";
    assert_eq!(
        refused,
        [
            not_101, not_101, no_upgrade, no_upgrade, ACCEPT_KEY, ACCEPT_KEY, ACCEPT_KEY,
            ACCEPT_KEY, ACCEPT_KEY,
        ]
    );
}

// RFC 6455 Section 4.1: a subprotocol that was "not present in the client's
// handshake" fails the connection, and so does more than one.
#[test]
fn the_client_refuses_a_subprotocol_it_did_not_offer_or_more_than_one() {
    let refused = [
        refusal(101, |headers| with(headers, PROTOCOL, "other")),
        refusal(101, |headers| with(headers, PROTOCOL, "CHAT")),
        refusal(101, |headers| with(headers, PROTOCOL, "chat, chat")),
        refusal(101, |headers| {
            with(with(headers, PROTOCOL, "chat"), PROTOCOL, "chat")
        }),
    ];

    let not_offered = "server selected a subprotocol not offered";
    let several = "server selected several subprotocols";
    assert_eq!(refused, [not_offered, not_offered, several, several]);
}

// RFC 6455 Section 4.1: an extension that was "not present in the client's
// handshake" fails the connection.
// https://github.com/snapview/tungstenite-rs/pull/550: the client ignored
// Sec-WebSocket-Extensions in a response to a request without it, and then
// met frames with RSV1 set.
#[test]
fn the_client_refuses_an_extension_it_did_not_offer() {
    let refused = [
        refusal(101, |headers| with(headers, EXTENSIONS, "x-webkit")),
        refusal(101, |headers| {
            with(headers, EXTENSIONS, "permessage-deflate")
        }),
    ];

    assert_eq!(refused, [NOT_OFFERED, NOT_OFFERED]);
}

// RFC 7692 Section 7.1: what a server answers an offer with. The first
// offer it can accept is used, its own limits apply on top of the client's,
// and the smaller window wins.
#[test]
fn the_server_answers_an_offer_with_the_parameters_both_sides_allow() {
    let default = Deflate::default;
    let no_limits = (15, 15);
    let offers = [
        (
            default(),
            "permessage-deflate",
            "",
            no_limits,
            (false, false),
        ),
        (
            default(),
            "permessage-deflate; client_max_window_bits",
            "",
            no_limits,
            (false, false),
        ),
        (
            default(),
            "permessage-deflate; client_max_window_bits=10",
            "; client_max_window_bits=10",
            (15, 10),
            (false, false),
        ),
        (
            default(),
            "permessage-deflate; client_max_window_bits=8",
            "; client_max_window_bits=8",
            (15, 8),
            (false, false),
        ),
        // The client asks for 15, which is said back.
        (
            default(),
            "permessage-deflate;client_max_window_bits=15",
            "; client_max_window_bits=15",
            no_limits,
            (false, false),
        ),
        // RFC 6455 Section 9.1: a quoted value is the same token.
        (
            default(),
            "permessage-deflate ; client_max_window_bits = \"10\"",
            "; client_max_window_bits=10",
            (15, 10),
            (false, false),
        ),
        (
            default(),
            "permessage-deflate; server_max_window_bits=10",
            "; server_max_window_bits=10",
            (10, 15),
            (false, false),
        ),
        (
            default(),
            "permessage-deflate; server_no_context_takeover; client_no_context_takeover",
            "; server_no_context_takeover; client_no_context_takeover",
            no_limits,
            (true, true),
        ),
        (
            settings((Some(11), Some(12)), (true, true)),
            "permessage-deflate; client_max_window_bits",
            "; server_no_context_takeover; client_no_context_takeover; \
             server_max_window_bits=11; client_max_window_bits=12",
            (11, 12),
            (true, true),
        ),
        // Section 7.1.2.2: without client_max_window_bits in the offer the
        // server must not send it, so the client's window stays unlimited.
        (
            settings((None, Some(9)), (false, false)),
            "permessage-deflate",
            "",
            no_limits,
            (false, false),
        ),
        (
            settings((Some(12), None), (false, false)),
            "permessage-deflate; server_max_window_bits=9",
            "; server_max_window_bits=9",
            (9, 15),
            (false, false),
        ),
        (
            settings((Some(9), None), (false, false)),
            "permessage-deflate; server_max_window_bits=12",
            "; server_max_window_bits=9",
            (9, 15),
            (false, false),
        ),
        (
            settings((None, Some(11)), (false, false)),
            "permessage-deflate; client_max_window_bits=10",
            "; client_max_window_bits=10",
            (15, 10),
            (false, false),
        ),
        (
            settings((None, Some(9)), (false, false)),
            "permessage-deflate; client_max_window_bits=10",
            "; client_max_window_bits=9",
            (15, 9),
            (false, false),
        ),
        (
            default(),
            "permessage-deflate; server_max_window_bits=8, \
             permessage-deflate; client_no_context_takeover, permessage-deflate",
            "; client_no_context_takeover",
            no_limits,
            (false, true),
        ),
        (
            default(),
            "x-webkit-deflate-frame, foo; bar=1, permessage-deflate",
            "",
            no_limits,
            (false, false),
        ),
        // https://github.com/boostorg/beast/pull/3111: the extension-list
        // iterator kept the previous element's parameters.
        (
            default(),
            "x-foo; server_max_window_bits=9; client_no_context_takeover, permessage-deflate",
            "",
            no_limits,
            (false, false),
        ),
        // https://github.com/python-hyper/wsproto/pull/210: an offer after
        // the accepted one, itself unacceptable, still changed the
        // extension's state, and the second compressed message failed.
        (
            default(),
            "permessage-deflate; client_max_window_bits, \
             permessage-deflate; client_no_context_takeover; server_max_window_bits=8",
            "",
            no_limits,
            (false, false),
        ),
    ];
    for (settings, offer, parameters, windows, no_context_takeover) in offers {
        let answer = negotiate(&settings, offer);

        assert_eq!(
            answer,
            Some((
                format!("permessage-deflate{parameters}"),
                agreed(windows, no_context_takeover)
            )),
            "{offer}"
        );
    }
}

// RFC 7692 Section 7.1: a server declines an offer with a parameter it does
// not know, a repeated one or an invalid value, and goes on without the
// extension when no offer is left. Names are compared as they are.
#[test]
fn the_server_declines_an_offer_it_cannot_accept() {
    let offers: [&[u8]; 28] = [
        b"",
        b"permessage-deflate; unknown",
        b"permessage-deflate; x=1",
        b"permessage-deflate; client_max_window_bits; client_max_window_bits=10",
        b"permessage-deflate; server_no_context_takeover=1",
        b"permessage-deflate; client_max_window_bits=7",
        b"permessage-deflate; client_max_window_bits=16",
        b"permessage-deflate; client_max_window_bits=09",
        b"permessage-deflate; client_max_window_bits=",
        b"permessage-deflate;",
        b"Permessage-Deflate",
        b"permessage-deflate; Client_Max_Window_Bits",
        // https://github.com/netty/netty/pull/16693: Integer.parseInt on
        // the parameter threw NumberFormatException out of the handshake.
        b"permessage-deflate; server_max_window_bits",
        b"permessage-deflate; server_max_window_bits=abc",
        b"permessage-deflate; client_max_window_bits=abc",
        b"permessage-deflate; client_max_window_bits=99999999999999999999",
        // https://github.com/advisories/GHSA-5v72-xg48-5rpm: an extension
        // or parameter named after a property of Object.prototype crashed
        // ws.
        b"constructor",
        b",;constructor",
        b"__proto__; toString",
        b"permessage-deflate; constructor",
        b"permessage-deflate; __proto__=1",
        // https://github.com/uNetworking/uWebSockets/pull/1971: a byte
        // above 0x7F reached the ctype functions as a negative char, which
        // is undefined behaviour: "permessage-deflate;
        // <0xE9>client_max_window_bits".
        b"permessage-deflate; \xe9client_max_window_bits",
        b"permessage-deflate; client_max_window_bits=1\xe9",
        b"permessage-deflate\xe9",
        b"permessage-deflate; \x80client_max_window_bits",
        b"permessage-deflate; client_max_window_bits=1\xff",
        b"permessage-deflate\x00",
        b"permessage-deflate; client_max_window_bits=1\x7f",
    ];
    for offer in offers {
        let answer = negotiate(&Deflate::default(), offer);

        assert_eq!(answer, None, "{:?}", String::from_utf8_lossy(offer));
    }
}

// RFC 7692 Section 7.1.2: a window is "a decimal integer without leading
// zeroes between 8 to 15".
// https://github.com/websockets/ws/pull/2355: the value was validated with
// `+value`, which reads 0xa, 010, 1e1, 10.0 and +10 as numbers.
#[test]
fn window_bits_are_plain_decimal() {
    let values: [&[u8]; 8] = [
        b"0xa", b"010", b"1e1", b"10.0", b"+10", b" 10 0", b"1_0", b"\xb9",
    ];
    for value in values {
        for name in ["server_max_window_bits", "client_max_window_bits"] {
            let offer = [b"permessage-deflate; ", name.as_bytes(), b"=", value].concat();

            let answer = negotiate(&Deflate::default(), &offer);

            assert_eq!(answer, None, "{name}={:?}", String::from_utf8_lossy(value));
        }
    }
}

// RFC 7692 Section 7.1.2.1 lets a client limit the server to a window of
// 256 bytes, and a server decline what it does not support: zlib cannot
// compress with that window, so the offer is declined and the next one
// taken.
// https://github.com/python-websockets/websockets/pull/1768,
// https://github.com/netty/netty/issues/8702 and
// https://github.com/madler/zlib/issues/171: websockets accepted the
// parameter and answered 500 when zlib raised; Netty negotiates it and
// throws on the first compressed write.
#[test]
fn the_server_declines_to_compress_with_a_window_of_256_bytes() {
    let alone = negotiate(
        &Deflate::default(),
        "permessage-deflate; server_max_window_bits=8",
    );
    let before_another = negotiate(
        &Deflate::default(),
        "permessage-deflate; server_max_window_bits=8, permessage-deflate",
    );

    assert_eq!(alone, None);
    assert_eq!(
        before_another,
        Some(("permessage-deflate".to_owned(), DeflateParams::default()))
    );
}

// RFC 7692 Sections 7.1.2.1 and 7.1.2.2: the server may lower a window the
// client offered, never raise it.
// https://github.com/boostorg/beast/issues/3119: Beast answered
// server_max_window_bits=9 to an offer of 8.
// https://github.com/websockets/ws/pull/2327: ws answered its configured
// client_max_window_bits to a smaller offer.
#[test]
fn the_server_never_answers_a_larger_window_than_offered() {
    for offered in 9..=15 {
        for configured in [
            None,
            Some(9),
            Some(10),
            Some(11),
            Some(12),
            Some(13),
            Some(14),
            Some(15),
        ] {
            let offer = format!(
                "permessage-deflate; server_max_window_bits={offered}; \
                 client_max_window_bits={offered}"
            );
            let limits = settings((configured, configured), (false, false));

            let answer = negotiate(&limits, &offer);

            let window = offered.min(configured.unwrap_or(15));
            assert_eq!(
                answer,
                Some((
                    format!(
                        "permessage-deflate; server_max_window_bits={window}; \
                         client_max_window_bits={window}"
                    ),
                    agreed((window, window), (false, false))
                )),
                "{offered} offered, {configured:?} configured"
            );
        }
    }
}

// The extension is used only when both sides ask for it.
#[test]
fn the_extension_stays_off_unless_the_server_is_configured_with_it() {
    let headers = with(request(), EXTENSIONS, "permessage-deflate");

    let accepted = server_handshake(&headers, &plain()).unwrap();

    assert_eq!(accepted.deflate, None);
    assert_eq!(accepted.headers.len(), 3);
}

// RFC 7692 Section 7.1 negotiates windows and context takeover; how hard an
// endpoint compresses is its own business.
#[test]
fn each_endpoint_compresses_at_its_own_level() {
    let level = |level| deflating(Deflate::default().with_level(level).unwrap());
    let offer = client_handshake(&level(1)).unwrap();

    let accepted = server_handshake(offer.headers(), &level(9)).unwrap();
    let verified = offer.verify(101, &accepted.headers).unwrap();

    let levels = [accepted.deflate, verified.deflate].map(|params| params.unwrap().level());
    assert_eq!(levels, [9, 1]);
}

// RFC 7692 Section 7.1: what the server answered configures the client. Its
// own settings hold where the answer says nothing, and a window the server
// lowered is the server's to lower.
#[test]
fn the_client_takes_the_parameters_the_server_answers() {
    let default = Deflate::default;
    let answers = [
        (default(), "permessage-deflate", (15, 15), (false, false)),
        (
            default(),
            "permessage-deflate; server_no_context_takeover; client_no_context_takeover; \
             server_max_window_bits=9; client_max_window_bits=8",
            (9, 8),
            (true, true),
        ),
        (
            settings((None, Some(10)), (false, true)),
            "permessage-deflate",
            (15, 10),
            (false, true),
        ),
        (
            settings((Some(12), None), (false, false)),
            "permessage-deflate; server_max_window_bits=11",
            (11, 15),
            (false, false),
        ),
        (
            settings((None, Some(12)), (false, false)),
            "permessage-deflate; client_max_window_bits=11",
            (15, 11),
            (false, false),
        ),
        // https://github.com/coder/websocket/issues/443: the client refused
        // "client_max_window_bits=15" in a response, a parameter RFC 7692
        // Section 7.1.2.2 lets a server send.
        (
            default(),
            "permessage-deflate; client_max_window_bits=15",
            (15, 15),
            (false, false),
        ),
    ];
    for (settings, answer, windows, no_context_takeover) in answers {
        let confirmed = confirm(&settings, answer);

        assert_eq!(
            confirmed,
            Ok(agreed(windows, no_context_takeover)),
            "{answer}"
        );
    }
}

// RFC 7692 Section 7.1: a response that does not keep to the offer fails
// the connection, as does one that is not valid or names the extension
// twice.
// https://github.com/boostorg/beast/pull/3113: an offer of
// server_max_window_bits=10 answered with 15 was accepted.
// https://github.com/websockets/ws/pull/2371: a response dropping or
// raising the offered server parameters was accepted.
// https://github.com/netty/netty/pull/16693: Integer.parseInt on a window
// that is no number threw NumberFormatException out of the handshake.
#[test]
fn the_client_refuses_an_answer_that_does_not_keep_to_its_offer() {
    let default = Deflate::default;
    let ignored_window = "server ignored server_max_window_bits";
    let answers = [
        (
            settings((Some(12), None), (false, false)),
            "permessage-deflate",
            ignored_window,
        ),
        (
            settings((Some(12), None), (false, false)),
            "permessage-deflate; server_max_window_bits=13",
            ignored_window,
        ),
        (
            settings((Some(10), None), (false, false)),
            "permessage-deflate; server_max_window_bits=15",
            ignored_window,
        ),
        (
            settings((None, None), (true, false)),
            "permessage-deflate",
            "server ignored server_no_context_takeover",
        ),
        (
            settings((None, Some(10)), (false, false)),
            "permessage-deflate; client_max_window_bits=11",
            "server raised client_max_window_bits",
        ),
        (
            default(),
            "permessage-deflate; client_max_window_bits",
            "client_max_window_bits without a value",
        ),
        (default(), "permessage-deflate; unknown", PARAMETERS),
        (
            default(),
            "permessage-deflate; server_max_window_bits=16",
            PARAMETERS,
        ),
        (
            default(),
            "permessage-deflate; server_max_window_bits",
            PARAMETERS,
        ),
        (
            default(),
            "permessage-deflate; server_max_window_bits=abc",
            PARAMETERS,
        ),
        (
            default(),
            "permessage-deflate; client_max_window_bits=abc",
            PARAMETERS,
        ),
        (
            default(),
            "permessage-deflate; client_max_window_bits=99999999999999999999",
            PARAMETERS,
        ),
        (
            default(),
            "permessage-deflate, permessage-deflate",
            "server selected permessage-deflate twice",
        ),
        (default(), "permessage-deflate, foo", NOT_OFFERED),
        (default(), "Permessage-Deflate", NOT_OFFERED),
    ];
    for (settings, answer, reason) in answers {
        let confirmed = confirm(&settings, answer);

        assert_eq!(confirmed, Err(reason), "{answer}");
    }
}

// What a client offers a server accepts, and both end up with the same
// parameters.
#[test]
fn a_client_and_a_server_agree_on_the_parameters() {
    let limits = settings((Some(12), None), (false, true));
    let offer = client_handshake(&options(|options| {
        options.subprotocols = vec!["chat".into(), "superchat".into()];
        options.deflate = Some(limits);
    }))
    .unwrap();
    let server = options(|options| {
        options.subprotocols = vec!["superchat".into()];
        options.deflate = Some(Deflate::default());
    });

    let accepted = server_handshake(offer.headers(), &server).unwrap();
    let verified = offer.verify(101, &accepted.headers).unwrap();

    let params = Some(agreed((12, 15), (false, true)));
    assert_eq!(
        (accepted.subprotocol, accepted.deflate),
        (Some("superchat".to_owned()), params.clone())
    );
    assert_eq!(
        (verified.subprotocol, verified.deflate),
        (Some("superchat".to_owned()), params)
    );
}

// RFC 8441 Section 5: over HTTP/2 the handshake is an extended CONNECT,
// without Upgrade, Connection or Sec-WebSocket-Key.
#[test]
fn an_extended_connect_offer_has_no_key() {
    let options = options(|options| {
        options.extended_connect = true;
        options.subprotocols = vec!["chat".into()];
        options.deflate = Some(Deflate::default());
    });

    let offer = client_handshake(&options).unwrap();

    assert_eq!(
        offer.headers(),
        [
            header("sec-websocket-version", "13"),
            header("sec-websocket-protocol", "chat"),
            header(
                "sec-websocket-extensions",
                "permessage-deflate; client_max_window_bits"
            ),
        ]
    );
}

// RFC 8441 Section 5: the response carries no Sec-WebSocket-Accept; the
// subprotocol and the extensions are negotiated as over HTTP/1.1. The
// `:protocol` pseudo-header is "websocket" (Section 4), without case.
#[test]
fn the_server_answers_an_extended_connect_without_an_accept_key() {
    let headers = [
        (":method", "CONNECT"),
        (":protocol", "WebSocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-protocol", "chat"),
        ("sec-websocket-extensions", "permessage-deflate"),
    ];
    let options = options(|options| {
        options.extended_connect = true;
        options.subprotocols = vec!["chat".into()];
        options.deflate = Some(Deflate::default());
    });

    let accepted = server_handshake(&headers, &options).unwrap();

    assert_eq!(
        accepted.headers,
        [
            header("sec-websocket-protocol", "chat"),
            header("sec-websocket-extensions", "permessage-deflate"),
        ]
    );
    assert_eq!(
        (accepted.subprotocol.as_deref(), accepted.deflate),
        (Some("chat"), Some(DeflateParams::default()))
    );
}

// RFC 8441 Section 5: the header fields of an HTTP/1.1 Upgrade are neither
// needed nor in the way.
#[test]
fn the_fields_of_an_upgrade_are_ignored_in_an_extended_connect() {
    let accepted = server_handshake(&request(), &extended()).unwrap();

    assert_eq!(accepted.headers, []);
}

// RFC 8441 Section 5: "a 2xx status code" accepts the request, where an
// HTTP/1.1 Upgrade needs 101.
#[test]
fn a_2xx_status_accepts_an_extended_connect() {
    let options = options(|options| {
        options.extended_connect = true;
        options.subprotocols = vec!["chat".into()];
        options.deflate = Some(Deflate::default());
    });
    let offer = client_handshake(&options).unwrap();
    let headers = server_handshake(offer.headers(), &options).unwrap().headers;

    let verified = [200, 204, 299, 101, 199, 300, 404].map(|status| {
        offer
            .verify(status, &headers)
            .map(|accepted| (accepted.subprotocol, accepted.deflate))
            .map_err(|error| error.reason)
    });

    let accepted = Ok((Some("chat".to_owned()), Some(DeflateParams::default())));
    let refused = Err("response status is not 2xx");
    assert_eq!(
        verified,
        [
            accepted.clone(),
            accepted.clone(),
            accepted,
            refused.clone(),
            refused.clone(),
            refused.clone(),
            refused,
        ]
    );
}

// RFC 9220 Section 3 answers a `:protocol` the server does not implement
// with 501; RFC 6455 Section 4.4 has the version negotiated as before, and
// without an Upgrade the status for a wrong one is 400.
#[test]
fn an_extended_connect_to_another_protocol_or_version_is_rejected() {
    let requests: [&[(&str, &str)]; 3] = [
        &[(":protocol", "webtransport")],
        &[(":protocol", "websocket")],
        &[(":protocol", "websocket"), ("sec-websocket-version", "8")],
    ];

    let rejected = requests.map(|headers| rejection(headers, &extended()));

    let version = vec![header("sec-websocket-version", "13")];
    assert_eq!(
        rejected,
        [
            (501, vec![], "unsupported :protocol"),
            (400, version.clone(), VERSION),
            (400, version, VERSION),
        ]
    );
}

// Header values are parsed in one pass, whatever they hold.
// https://github.com/advisories/GHSA-6fc8-4gx4-v693 (CVE-2021-32640): a
// regular expression in ws split Sec-WebSocket-Protocol in quadratic time:
// 'b' + ' '.repeat(n) + 'x'.
// https://github.com/advisories/GHSA-g78m-2chm-r7qv (CVE-2020-7662):
// websocket-extensions took exponential time to reject an unclosed quoted
// string: a; b="\c\c\c...
// https://rustsec.org/advisories/RUSTSEC-2023-0065.html (CVE-2023-43669):
// tungstenite parsed a long header again for each part that arrived. wsrs
// parses no HTTP, so only the size of one value applies here.
#[test]
fn header_values_are_parsed_in_linear_time() {
    let size = 4 << 20;
    let hostile: [(&'static str, Vec<u8>, Option<&str>); 7] = [
        (
            PROTOCOL,
            [&b"b"[..], &b" ".repeat(size), b"x"].concat(),
            Some("server selected a subprotocol not offered"),
        ),
        (PROTOCOL, b",".repeat(size), None),
        (
            EXTENSIONS,
            [&b"a; b=\""[..], &b"\\c".repeat(size / 2)].concat(),
            Some(NOT_OFFERED),
        ),
        (
            EXTENSIONS,
            b"permessage-deflate; x, ".repeat(size / 23),
            Some(PARAMETERS),
        ),
        (
            EXTENSIONS,
            [&b"permessage-deflate"[..], &b";".repeat(size)].concat(),
            Some(PARAMETERS),
        ),
        ("Connection", b"x,".repeat(size / 2), None),
        ("X-Long", b"a".repeat(5 * size), None),
    ];
    let options = options(|options| {
        options.subprotocols = vec!["chat".into()];
        options.deflate = Some(Deflate::default());
    });
    let offer = client_handshake(&options).unwrap();
    let start = Instant::now();

    for (name, value, refusal) in hostile {
        // Ahead of the fields that would otherwise settle the answer.
        let hostile_request = [vec![(name, value.clone())], request()].concat();
        let hostile_response = [vec![(name, value)], response(&offer)].concat();

        let accepted = server_handshake(&hostile_request, &options).unwrap();
        let verified = offer.verify(101, &hostile_response);

        assert_eq!((accepted.subprotocol, accepted.deflate), (None, None));
        assert_eq!(verified.err().map(|error| error.reason), refusal, "{name}");
    }

    // Linear work on some 80 MiB takes well under a second; quadratic work,
    // hours.
    assert!(start.elapsed().as_secs() < 5);
}

// The number of header fields is the HTTP layer's to limit; a long list is
// nothing special here.
// https://github.com/advisories/GHSA-3h5v-q93c-6h6q (CVE-2024-37890): more
// headers than the HTTP parser's limit crashed ws.
#[test]
fn many_headers_are_only_many_headers() {
    let padding = |start: usize| {
        (start..start + 2000).map(|index| (format!("x-header-{index}"), b"value".to_vec()))
    };
    let fields = request()
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value));
    let headers: Vec<(String, Vec<u8>)> = padding(0).chain(fields).chain(padding(2000)).collect();

    let accepted = server_handshake(&headers, &plain()).unwrap();

    assert_eq!(accepted.headers.len(), 3);
}

// RFC 7692 Section 7.1.2: windows are 8 to 15 bits. An endpoint never asks
// for 8, which zlib cannot compress with, but may be told to use it.
#[test]
fn a_window_limit_outside_the_range_is_refused() {
    let offered = |bits| {
        [
            Deflate::default().with_server_max_window_bits(Some(bits)),
            Deflate::default().with_client_max_window_bits(Some(bits)),
        ]
        .map(|settings| settings.map(|_| ()).map_err(|error| error.to_string()))
    };
    let agreed = |bits| {
        [
            DeflateParams::default().with_server_max_window_bits(bits),
            DeflateParams::default().with_client_max_window_bits(bits),
        ]
        .map(|params| params.map(|_| ()).map_err(|error| error.to_string()))
    };

    for bits in [0, 7, 8, 16, 255] {
        let refused = Err("max_window_bits must be between 9 and 15".to_owned());
        assert_eq!(offered(bits), [refused.clone(), refused], "{bits}");
    }
    for bits in [0, 7, 16, 255] {
        let refused = Err("max_window_bits must be between 8 and 15".to_owned());
        assert_eq!(agreed(bits), [refused.clone(), refused], "{bits}");
    }
    for bits in 9..=15 {
        assert_eq!(offered(bits), [Ok(()), Ok(())], "{bits}");
    }
    for bits in 8..=15 {
        assert_eq!(agreed(bits), [Ok(()), Ok(())], "{bits}");
    }
}

// The levels of zlib.
#[test]
fn a_compression_level_above_9_is_refused() {
    let made = |level| {
        (
            Deflate::default().with_level(level).map(|_| ()),
            DeflateParams::default()
                .with_level(level)
                .map(|params| u32::from(params.level())),
        )
    };

    for level in 0..=9 {
        assert_eq!(made(level), (Ok(()), Ok(level)));
    }
    for level in [10, u32::MAX] {
        let (settings, params) = made(level);
        let refused = [settings.unwrap_err(), params.unwrap_err()].map(|error| error.to_string());
        assert_eq!(refused, ["level must be between 0 and 9"; 2]);
    }
}

#[test]
fn a_handshake_error_prints_its_reason() {
    let offer = client_handshake(&plain()).unwrap();

    let request = server_handshake(&without("upgrade"), &plain()).unwrap_err();
    let response = offer.verify(200, &response(&offer)).unwrap_err();

    assert_eq!(request.to_string(), NOT_AN_UPGRADE);
    assert_eq!(response.to_string(), "response status is not 101");
}

#[test]
fn agreed_parameters_report_what_they_were_made_with() {
    let params = DeflateParams::default()
        .with_server_no_context_takeover(true)
        .with_server_max_window_bits(8)
        .and_then(|value| value.with_client_max_window_bits(9))
        .and_then(|value| value.with_level(0))
        .unwrap();
    let default = DeflateParams::default();

    assert_eq!(
        (
            params.server_max_window_bits(),
            params.client_max_window_bits(),
            params.server_no_context_takeover(),
            params.client_no_context_takeover(),
            params.level(),
        ),
        (8, 9, true, false, 0)
    );
    assert_eq!(default, DeflateParams::default());
    assert_eq!(Deflate::default(), Deflate::default());
}
