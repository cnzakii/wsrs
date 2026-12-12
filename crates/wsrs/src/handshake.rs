//! The opening handshake at the level of header lists (RFC 6455 Section 4),
//! shared by HTTP/1.1 Upgrade and extended CONNECT (RFC 8441, RFC 9220).
//!
//! The caller owns the HTTP side: the request line or pseudo-headers, `Host`
//! and `Origin`, and sending what these functions return.

use crate::LocalProtocolError;
use crate::deflate::{self, Deflate, DeflateParams};
use std::fmt;

/// A header to send: a lowercase name, as HTTP/2 and HTTP/3 require, and a
/// value.
pub type Header = (&'static str, String);

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// What both sides of the opening handshake are configured with. Start from
/// [`HandshakeOptions::default`] and set fields: more may be added.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct HandshakeOptions {
    /// The handshake is an extended CONNECT request (RFC 8441 over HTTP/2,
    /// RFC 9220 over HTTP/3) rather than an HTTP/1.1 Upgrade: there is no
    /// `Upgrade`, `Connection`, `Sec-WebSocket-Key` or `Sec-WebSocket-Accept`
    /// and success is a 2xx status.
    pub extended_connect: bool,
    /// Supported subprotocols, most preferred first.
    pub subprotocols: Vec<String>,
    /// permessage-deflate settings, or `None` to leave the extension off.
    pub deflate: Option<Deflate>,
}

/// The result of a successful opening handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Accepted {
    /// From [`server_handshake`], the headers of the response to send, with
    /// status 101 or, for extended CONNECT, 200. Empty from
    /// [`ClientOffer::verify`].
    pub headers: Vec<Header>,
    /// The subprotocol in use, if any.
    pub subprotocol: Option<String>,
    /// The agreed permessage-deflate parameters, for
    /// [`Config::deflate`](crate::Config::deflate).
    pub deflate: Option<DeflateParams>,
}

/// A handshake request a server cannot accept, with the response to send
/// instead.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidRequest {
    /// The status of the response: 400, 426, or 501 for an extended CONNECT
    /// to another protocol.
    pub status: u16,
    /// Headers the response must carry.
    pub headers: Vec<Header>,
    /// What is wrong with the request.
    pub reason: &'static str,
}

impl fmt::Display for InvalidRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for InvalidRequest {}

/// A handshake response a client cannot accept. There is nothing to answer:
/// close the transport or reset the stream.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidResponse {
    /// What is wrong with the response.
    pub reason: &'static str,
}

impl fmt::Display for InvalidResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for InvalidResponse {}

/// Computes the `Sec-WebSocket-Accept` value for a `Sec-WebSocket-Key`
/// (RFC 6455 Section 4.2.2).
pub fn accept_key(key: &[u8]) -> String {
    base64(&sha1(&[key, GUID].concat()))
}

/// Validates a client's handshake request and builds the server's answer.
///
/// `headers` are the request's header fields; names compare without regard
/// to case. Before calling, check what the header list does not show: the
/// method is GET on HTTP/1.1 or newer, or it is an extended CONNECT.
///
/// The first of `options.subprotocols` that the client offers is selected,
/// and none when there is no match: reject the handshake yourself if the
/// application needs one. permessage-deflate is enabled by the first offer
/// that `options.deflate` can accept.
///
/// # Errors
///
/// The request is not a valid handshake; the error carries the status and
/// headers of the response to send instead.
pub fn server_handshake<N: AsRef<[u8]>, V: AsRef<[u8]>>(
    headers: &[(N, V)],
    options: &HandshakeOptions,
) -> Result<Accepted, InvalidRequest> {
    let version = || ("sec-websocket-version", "13".to_owned());
    let reject = |status, headers, reason| {
        Err(InvalidRequest {
            status,
            headers,
            reason,
        })
    };
    let mut response = Vec::new();

    if options.extended_connect {
        // RFC 9220 Section 3 answers an unsupported `:protocol` with 501.
        if values(headers, ":protocol").any(|value| !value.eq_ignore_ascii_case(b"websocket")) {
            return reject(501, vec![], "unsupported :protocol");
        }
        if !is_version_13(headers) {
            return reject(400, vec![version()], "unsupported WebSocket version");
        }
    } else {
        // A 426 response names the protocol to upgrade to (RFC 9110
        // Section 15.5.22).
        let upgrade = || {
            vec![
                ("upgrade", "websocket".to_owned()),
                ("connection", "Upgrade".to_owned()),
            ]
        };
        if !has_token(headers, "upgrade", b"websocket")
            || !has_token(headers, "connection", b"upgrade")
        {
            return reject(426, upgrade(), "not a WebSocket upgrade request");
        }
        let mut keys = values(headers, "sec-websocket-key");
        let (Some(key), None) = (keys.next(), keys.next()) else {
            return reject(400, vec![], "missing or repeated Sec-WebSocket-Key");
        };
        if !is_key(key) {
            return reject(400, vec![], "invalid Sec-WebSocket-Key");
        }
        // RFC 6455 Section 4.2.2: 426 and the version this server speaks.
        if !is_version_13(headers) {
            let mut headers = upgrade();
            headers.push(version());
            return reject(426, headers, "unsupported WebSocket version");
        }
        response.extend(upgrade());
        response.push(("sec-websocket-accept", accept_key(key)));
    }

    let offered: Vec<&[u8]> = tokens(headers, "sec-websocket-protocol").collect();
    let subprotocol = options
        .subprotocols
        .iter()
        .find(|subprotocol| offered.contains(&subprotocol.as_bytes()))
        .cloned();
    if let Some(subprotocol) = &subprotocol {
        response.push(("sec-websocket-protocol", subprotocol.clone()));
    }

    let mut negotiated = None;
    if let Some(config) = &options.deflate {
        // Offers are in the client's order of preference; one that cannot
        // be accepted is declined in favour of the next.
        negotiated = tokens(headers, "sec-websocket-extensions").find_map(|offer| {
            let mut parts = offer.split(|byte| *byte == b';');
            (parts.next()?.trim_ascii() == deflate::NAME)
                .then(|| config.accept(parts))
                .flatten()
        });
    }
    let deflate = negotiated.map(|(element, params)| {
        response.push(("sec-websocket-extensions", element));
        params
    });

    Ok(Accepted {
        headers: response,
        subprotocol,
        deflate,
    })
}

/// Builds a client's handshake request.
///
/// # Errors
///
/// A subprotocol is repeated or is not an HTTP token.
///
/// # Panics
///
/// Over HTTP/1.1, when the operating system's random number generator fails
/// to provide the `Sec-WebSocket-Key`.
pub fn client_handshake(options: &HandshakeOptions) -> Result<ClientOffer, LocalProtocolError> {
    let subprotocols = &options.subprotocols;
    for (index, subprotocol) in subprotocols.iter().enumerate() {
        if !is_token(subprotocol.as_bytes()) {
            return Err(LocalProtocolError("subprotocol is not an HTTP token"));
        }
        if subprotocols[..index].contains(subprotocol) {
            return Err(LocalProtocolError("subprotocol is repeated"));
        }
    }
    let mut headers = Vec::new();
    let mut accept = None;
    if !options.extended_connect {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).expect("the operating system provides random bytes");
        let key = base64(&nonce);
        accept = Some(accept_key(key.as_bytes()));
        headers.push(("upgrade", "websocket".to_owned()));
        headers.push(("connection", "Upgrade".to_owned()));
        headers.push(("sec-websocket-key", key));
    }
    headers.push(("sec-websocket-version", "13".to_owned()));
    if !subprotocols.is_empty() {
        headers.push(("sec-websocket-protocol", subprotocols.join(", ")));
    }
    if let Some(deflate) = &options.deflate {
        headers.push(("sec-websocket-extensions", deflate.offer()));
    }
    Ok(ClientOffer {
        headers,
        accept,
        options: options.clone(),
    })
}

/// A client's handshake request and what it takes to check the response.
#[derive(Clone, Debug)]
pub struct ClientOffer {
    headers: Vec<Header>,
    /// The expected `Sec-WebSocket-Accept`, absent for extended CONNECT.
    accept: Option<String>,
    options: HandshakeOptions,
}

impl ClientOffer {
    /// The headers to add to the request. Over HTTP/1.1 that is a GET; for
    /// extended CONNECT the caller also sets `:method` to `CONNECT` and
    /// `:protocol` to `websocket`.
    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    /// Checks the server's response against this offer (RFC 6455 Section
    /// 4.1; RFC 8441 Section 5 for extended CONNECT).
    ///
    /// # Errors
    ///
    /// The response does not complete the handshake: the wrong status, a
    /// missing or wrong `Sec-WebSocket-Accept`, or a subprotocol or extension
    /// that was not offered.
    pub fn verify<N: AsRef<[u8]>, V: AsRef<[u8]>>(
        &self,
        status: u16,
        headers: &[(N, V)],
    ) -> Result<Accepted, InvalidResponse> {
        let invalid = |reason| InvalidResponse { reason };
        if let Some(accept) = &self.accept {
            if status != 101 {
                return Err(invalid("response status is not 101"));
            }
            if !has_token(headers, "upgrade", b"websocket")
                || !has_token(headers, "connection", b"upgrade")
            {
                return Err(invalid("response does not upgrade to WebSocket"));
            }
            let mut accepts = values(headers, "sec-websocket-accept");
            if (accepts.next(), accepts.next()) != (Some(accept.as_bytes()), None) {
                return Err(invalid("missing or incorrect Sec-WebSocket-Accept"));
            }
        } else if !(200..300).contains(&status) {
            return Err(invalid("response status is not 2xx"));
        }

        let mut selected = tokens(headers, "sec-websocket-protocol");
        let subprotocol = match (selected.next(), selected.next()) {
            (None, _) => None,
            (Some(selected), None) => Some(
                self.options
                    .subprotocols
                    .iter()
                    .find(|subprotocol| subprotocol.as_bytes() == selected)
                    .ok_or(invalid("server selected a subprotocol not offered"))?
                    .clone(),
            ),
            _ => return Err(invalid("server selected several subprotocols")),
        };

        let mut deflate = None;
        for extension in tokens(headers, "sec-websocket-extensions") {
            let mut parts = extension.split(|byte| *byte == b';');
            let config = match &self.options.deflate {
                Some(config) if parts.next().map(<[u8]>::trim_ascii) == Some(deflate::NAME) => {
                    config
                }
                _ => return Err(invalid("server selected an extension not offered")),
            };
            if deflate.is_some() {
                return Err(invalid("server selected permessage-deflate twice"));
            }
            deflate = Some(config.confirm(parts).map_err(invalid)?);
        }

        Ok(Accepted {
            headers: Vec::new(),
            subprotocol,
            deflate,
        })
    }
}

/// The values of every header called `name`, without surrounding whitespace.
fn values<'a, N: AsRef<[u8]>, V: AsRef<[u8]>>(
    headers: &'a [(N, V)],
    name: &'static str,
) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter(move |(header, _)| header.as_ref().eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, value)| value.as_ref().trim_ascii())
}

/// The elements of a header that is a comma-separated list, across every
/// header called `name`.
fn tokens<'a, N: AsRef<[u8]>, V: AsRef<[u8]>>(
    headers: &'a [(N, V)],
    name: &'static str,
) -> impl Iterator<Item = &'a [u8]> {
    values(headers, name)
        .flat_map(|value| value.split(|byte| *byte == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|element| !element.is_empty())
}

fn has_token<N: AsRef<[u8]>, V: AsRef<[u8]>>(
    headers: &[(N, V)],
    name: &'static str,
    token: &[u8],
) -> bool {
    tokens(headers, name).any(|element| element.eq_ignore_ascii_case(token))
}

/// Exactly one `Sec-WebSocket-Version`, saying 13.
fn is_version_13<N: AsRef<[u8]>, V: AsRef<[u8]>>(headers: &[(N, V)]) -> bool {
    let mut versions = values(headers, "sec-websocket-version");
    (versions.next(), versions.next()) == (Some(b"13".as_slice()), None)
}

/// Whether `key` is the base64 form of 16 bytes: 22 digits and `==`.
fn is_key(key: &[u8]) -> bool {
    key.len() == 24
        && key.ends_with(b"==")
        && key[..22]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
}

/// RFC 9110 Section 5.6.2.
fn is_token(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
}

// SHA-1 and base64 serve only the handshake keys, which are not secrets, so
// they are written here rather than taken as two more dependencies.

/// FIPS 180-4 Section 6.1.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut message = data.to_vec();
    message.push(0x80);
    message.resize(message.len().next_multiple_of(64), 0);
    if message.len() - data.len() < 9 {
        message.resize(message.len() + 64, 0);
    }
    let bits = (data.len() as u64) * 8;
    let end = message.len();
    message[end - 8..].copy_from_slice(&bits.to_be_bytes());

    for block in message.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A827999),
                1 => (b ^ c ^ d, 0x6ED9EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
        }
        for (state, value) in state.iter_mut().zip([a, b, c, d, e]) {
            *state = state.wrapping_add(value);
        }
    }
    let mut digest = [0; 20];
    for (bytes, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// RFC 4648 Section 4.
fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let group = chunk
            .iter()
            .fold(0u32, |group, byte| group << 8 | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for digit in 0..4 {
            text.push(if digit <= chunk.len() {
                char::from(DIGITS[(group >> (18 - 6 * digit) & 0x3F) as usize])
            } else {
                '='
            });
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn options(subprotocols: &[&str], deflate: bool) -> HandshakeOptions {
        HandshakeOptions {
            extended_connect: false,
            subprotocols: subprotocols.iter().map(|&name| name.to_owned()).collect(),
            deflate: deflate.then(Deflate::default),
        }
    }

    fn request() -> Vec<(&'static str, &'static str)> {
        vec![
            ("Host", "example.com"),
            ("Upgrade", "WebSocket"),
            ("Connection", "keep-alive, Upgrade"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("Sec-WebSocket-Version", "13"),
        ]
    }

    fn without(name: &str) -> Vec<(&'static str, &'static str)> {
        let mut headers = request();
        headers.retain(|(header, _)| !header.eq_ignore_ascii_case(name));
        headers
    }

    #[test]
    fn sha1_matches_the_standard_vectors() {
        // FIPS 180 examples, and lengths around the padding boundary.
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            hex(&sha1(&[b'a'; 55])),
            "c1c8bbdc22796e28c0e15163d20899b65621d65a"
        );
        assert_eq!(
            hex(&sha1(&[b'a'; 64])),
            "0098ba824b5c16427bd7a1122a5a442a25ec644d"
        );
    }

    #[test]
    fn base64_matches_rfc_4648() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in cases {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xFB, 0xFF]), "+/8=");
    }

    #[test]
    fn accept_key_matches_rfc_6455() {
        assert_eq!(
            accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn server_accepts_the_rfc_example() {
        let mut headers = request();
        headers.push(("Sec-WebSocket-Protocol", "chat, superchat"));
        headers.push(("Sec-WebSocket-Extensions", "foo, permessage-deflate; bar"));
        headers.push((
            "sec-websocket-extensions",
            "permessage-deflate; client_max_window_bits",
        ));
        let accepted = server_handshake(&headers, &options(&["superchat", "chat"], true)).unwrap();
        assert_eq!(
            accepted.headers,
            [
                ("upgrade", "websocket".to_owned()),
                ("connection", "Upgrade".to_owned()),
                (
                    "sec-websocket-accept",
                    "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".to_owned()
                ),
                ("sec-websocket-protocol", "superchat".to_owned()),
                ("sec-websocket-extensions", "permessage-deflate".to_owned()),
            ]
        );
        assert_eq!(accepted.subprotocol.as_deref(), Some("superchat"));
        assert_eq!(accepted.deflate, Some(DeflateParams::default()));

        // Nothing in common, nothing configured: no subprotocol, no extension.
        let accepted = server_handshake(&headers, &options(&["other"], false)).unwrap();
        assert_eq!(accepted.headers.len(), 3);
        assert_eq!((accepted.subprotocol, accepted.deflate), (None, None));
    }

    #[test]
    fn server_rejects_invalid_requests() {
        let status = |headers: &[(&str, &str)]| {
            let error = server_handshake(headers, &HandshakeOptions::default()).unwrap_err();
            let names: Vec<_> = error.headers.iter().map(|(name, _)| *name).collect();
            (error.status, names)
        };
        let upgrade = vec!["upgrade", "connection"];
        assert_eq!(status(&without("upgrade")), (426, upgrade.clone()));
        assert_eq!(status(&without("connection")), (426, upgrade.clone()));
        assert_eq!(status(&without("sec-websocket-key")), (400, vec![]));
        assert_eq!(
            status(&without("sec-websocket-version")),
            (426, vec!["upgrade", "connection", "sec-websocket-version"])
        );
        for (name, value) in [
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("Sec-WebSocket-Version", "13"),
        ] {
            let mut repeated = request();
            repeated.push((name, value));
            assert!(matches!(status(&repeated).0, 400 | 426), "{name}");
        }
        for key in [
            "",
            "dGhlIHNhbXBsZSBub25jZQ",
            "dGhlIHNhbXBsZSBub25jZ===",
            "AAAA",
        ] {
            let mut headers = without("sec-websocket-key");
            headers.push(("Sec-WebSocket-Key", key));
            assert_eq!(status(&headers).0, 400, "{key}");
        }
        let mut headers = without("sec-websocket-version");
        headers.push(("Sec-WebSocket-Version", "8"));
        assert_eq!(status(&headers).0, 426);
    }

    #[test]
    fn extended_connect_needs_no_key() {
        let options = HandshakeOptions {
            extended_connect: true,
            ..options(&["chat"], true)
        };
        let headers = [
            (":protocol", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-protocol", "chat"),
            ("sec-websocket-extensions", "permessage-deflate"),
        ];
        let accepted = server_handshake(&headers, &options).unwrap();
        assert_eq!(
            accepted.headers,
            [
                ("sec-websocket-protocol", "chat".to_owned()),
                ("sec-websocket-extensions", "permessage-deflate".to_owned()),
            ]
        );
        let error = server_handshake(&[(":protocol", "webtransport")], &options).unwrap_err();
        assert_eq!(error.status, 501);
        let error = server_handshake(&[(":protocol", "websocket")], &options).unwrap_err();
        assert_eq!(
            (error.status, error.headers),
            (400, vec![("sec-websocket-version", "13".to_owned())])
        );

        let offer = client_handshake(&options).unwrap();
        let names: Vec<_> = offer.headers().iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "sec-websocket-version",
                "sec-websocket-protocol",
                "sec-websocket-extensions"
            ]
        );
        assert!(offer.verify(200, &accepted.headers).is_ok());
        assert!(offer.verify(404, &accepted.headers).is_err());
    }

    #[test]
    fn client_and_server_agree() {
        let options = options(&["chat", "superchat"], true);
        let offer = client_handshake(&options).unwrap();
        let accepted = server_handshake(offer.headers(), &options).unwrap();
        let verified = offer.verify(101, &accepted.headers).unwrap();
        assert_eq!(verified.subprotocol.as_deref(), Some("chat"));
        assert_eq!(verified.deflate, accepted.deflate);
        assert!(verified.deflate.is_some());

        // Each offer has its own key.
        let other = client_handshake(&options).unwrap();
        assert_ne!(other.headers()[2], offer.headers()[2]);
        assert!(other.verify(101, &accepted.headers).is_err());
    }

    #[test]
    fn client_rejects_responses_that_do_not_match() {
        let offer = client_handshake(&options(&["chat"], false)).unwrap();
        let accepted = server_handshake(offer.headers(), &HandshakeOptions::default()).unwrap();
        let verify = |status, extra: &[Header]| {
            let mut headers = accepted.headers.clone();
            headers.extend_from_slice(extra);
            offer.verify(status, &headers)
        };
        assert!(verify(101, &[]).is_ok());
        assert!(verify(200, &[]).is_err());
        assert!(verify(101, &[("sec-websocket-protocol", "other".to_owned())]).is_err());
        assert!(verify(101, &[("sec-websocket-protocol", "chat, chat".to_owned())]).is_err());
        assert!(
            verify(
                101,
                &[("sec-websocket-extensions", "permessage-deflate".to_owned())]
            )
            .is_err()
        );
        assert!(offer.verify(101, &accepted.headers[1..]).is_err());
        assert!(offer.verify(101, &accepted.headers[..2]).is_err());

        let deflate = client_handshake(&options(&[], true)).unwrap();
        let accepted = server_handshake(deflate.headers(), &options(&[], true)).unwrap();
        let mut headers = accepted.headers.clone();
        assert!(deflate.verify(101, &headers).is_ok());
        headers.push(("sec-websocket-extensions", "permessage-deflate".to_owned()));
        assert!(deflate.verify(101, &headers).is_err());
    }

    #[test]
    fn client_validates_its_subprotocols() {
        assert!(client_handshake(&options(&["a b"], false)).is_err());
        assert!(client_handshake(&options(&[""], false)).is_err());
        assert!(client_handshake(&options(&["a", "a"], false)).is_err());
    }
}
