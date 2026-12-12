"""The opening handshake contract of `_core.pyi`: what the binding adds to
`server_handshake()`, `client_handshake()`, `ClientOffer`, `Accepted`,
`Deflate`, `DeflateParams` and the handshake exceptions. The rules of the
handshake are tested in `crates/wsrs/tests/handshake.rs`."""

import base64
import hashlib
from collections.abc import Callable

import pytest
import wsrs
from wsrs import (
    Binary,
    Close,
    Connection,
    Deflate,
    DeflateParams,
    InvalidRequest,
    InvalidResponse,
    Role,
    Text,
)

KEY = b"dGhlIHNhbXBsZSBub25jZQ=="  # RFC 6455 Section 1.3
ACCEPT = b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
UPGRADE = [(b"upgrade", b"websocket"), (b"connection", b"Upgrade")]
Headers = list[tuple[bytes, bytes]]


def request(*extra: tuple[bytes, bytes], without: str = "") -> Headers:
    """The request of RFC 6455 Section 1.3, less the field `without`, plus
    `extra` fields."""
    headers = [
        (b"Host", b"server.example.com"),
        (b"Upgrade", b"websocket"),
        (b"Connection", b"Upgrade"),
        (b"Sec-WebSocket-Key", KEY),
        (b"Origin", b"http://example.com"),
        (b"Sec-WebSocket-Version", b"13"),
    ]
    kept = [field for field in headers if field[0].decode().lower() != without]
    return [*kept, *extra]


def respond(offer: wsrs.ClientOffer, *extra: tuple[bytes, bytes]) -> Headers:
    return [*wsrs.server_handshake(offer.headers).headers, *extra]


def test_the_server_answers_the_request_of_rfc_6455() -> None:
    accepted = wsrs.server_handshake(request())

    assert accepted.headers == [*UPGRADE, (b"sec-websocket-accept", ACCEPT)]
    assert accepted.subprotocol is None
    assert accepted.deflate is None
    assert repr(accepted) == (
        "Accepted(headers=[(b'upgrade', b'websocket'), (b'connection', b'Upgrade'), "
        "(b'sec-websocket-accept', b's3pPLMBiTxaQ9kYGzzhZRbK+xOo=')], "
        "subprotocol=None, deflate=None)"
    )


# RFC 6455 Section 4.2.2, computed here by another implementation of SHA-1
# and base64 than the core's.
def test_the_accept_key_is_the_sha1_of_the_key_and_the_guid() -> None:
    offer = wsrs.client_handshake()
    key = dict(offer.headers)[b"sec-websocket-key"]
    guid = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    accepted = wsrs.server_handshake(offer.headers)

    expected = base64.b64encode(hashlib.sha1(key + guid).digest())
    assert len(base64.b64decode(key, validate=True)) == 16
    assert dict(accepted.headers)[b"sec-websocket-accept"] == expected


@pytest.mark.parametrize(
    "fields",
    [
        lambda headers: headers,
        lambda headers: tuple(headers),
        lambda headers: iter(headers),
        lambda headers: (field for field in headers),
        lambda headers: [(name.decode(), value.decode()) for name, value in headers],
        lambda headers: [(bytearray(n), memoryview(v)) for n, v in headers],
    ],
    ids=["list", "tuple", "iter", "generator", "str", "buffers"],
)
def test_headers_come_in_many_forms(fields: Callable[[Headers], object]) -> None:
    offer = wsrs.client_handshake()
    response = wsrs.server_handshake(offer.headers).headers

    accepted = wsrs.server_handshake(fields(request()))
    verified = offer.verify(101, fields(response))

    assert accepted.headers[2] == (b"sec-websocket-accept", ACCEPT)
    assert verified.headers == []


@pytest.mark.parametrize(
    ("headers", "error"),
    [
        (None, TypeError),
        (5, TypeError),
        ([b"upgrade: websocket"], TypeError),
        ([[b"upgrade", b"websocket"]], TypeError),
        ([(b"upgrade",)], ValueError),
        ([(b"upgrade", b"websocket", b"x")], ValueError),
        ([(1, b"websocket")], TypeError),
        ([(b"upgrade", None)], TypeError),
        ([("ùpgrade", "websocket")], ValueError),
        ([("upgrade", "wébsocket")], ValueError),
    ],
)
def test_headers_must_be_pairs_of_ascii_str_or_buffers(
    headers: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        wsrs.server_handshake(headers)
    with pytest.raises(error):
        wsrs.client_handshake().verify(101, headers)


@pytest.mark.parametrize(
    ("headers", "extended", "status", "reason", "response"),
    [
        (
            request(without="upgrade"),
            False,
            426,
            "not a WebSocket upgrade request",
            UPGRADE,
        ),
        (
            request(without="sec-websocket-key"),
            False,
            400,
            "missing or repeated Sec-WebSocket-Key",
            [],
        ),
        (
            request((b"Sec-WebSocket-Version", b"8"), without="sec-websocket-version"),
            False,
            426,
            "unsupported WebSocket version",
            [*UPGRADE, (b"sec-websocket-version", b"13")],
        ),
        ([(":protocol", "webtransport")], True, 501, "unsupported :protocol", []),
    ],
    ids=["no upgrade", "no key", "version 8", "another :protocol"],
)
def test_a_rejected_request_says_how_to_answer_it(
    headers: Headers, extended: bool, status: int, reason: str, response: Headers
) -> None:
    with pytest.raises(InvalidRequest) as error:
        wsrs.server_handshake(headers, extended_connect=extended)

    assert isinstance(error.value, wsrs.HandshakeError)
    assert (error.value.status, str(error.value)) == (status, reason)
    assert error.value.headers == response


def test_subprotocols_are_a_sequence_of_str() -> None:
    assert wsrs.server_handshake(request(), subprotocols=("a", "b")).subprotocol is None
    with pytest.raises(TypeError):
        wsrs.server_handshake(request(), subprotocols="chat")
    with pytest.raises(TypeError):
        wsrs.server_handshake(request(), subprotocols=[b"chat"])
    with pytest.raises(TypeError):
        wsrs.client_handshake(subprotocols="chat")
    with pytest.raises(TypeError):
        wsrs.server_handshake(request(), ["chat"])


def test_the_client_offer_is_a_list_of_bytes_pairs() -> None:
    offer = wsrs.client_handshake(subprotocols=["chat", "superchat"], deflate=Deflate())

    key = dict(offer.headers)[b"sec-websocket-key"]
    assert all(type(part) is bytes for field in offer.headers for part in field)
    assert offer.headers == [
        *UPGRADE,
        (b"sec-websocket-key", key),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-protocol", b"chat, superchat"),
        (b"sec-websocket-extensions", b"permessage-deflate; client_max_window_bits"),
    ]


@pytest.mark.parametrize(
    ("subprotocols", "message"),
    [
        (["chat", "chat"], "subprotocol is repeated"),
        (["not a token"], "subprotocol is not an HTTP token"),
    ],
    ids=["repeated", "not a token"],
)
def test_a_subprotocol_that_cannot_be_offered_is_a_value_error(
    subprotocols: list[str], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        wsrs.client_handshake(subprotocols=subprotocols)


@pytest.mark.parametrize(
    ("status", "change", "reason"),
    [
        (200, lambda headers: headers, "response status is not 101"),
        (
            101,
            lambda headers: [*headers[:2], (b"sec-websocket-accept", ACCEPT)],
            "missing or incorrect Sec-WebSocket-Accept",
        ),
        (
            101,
            lambda headers: [*headers, (b"sec-websocket-protocol", b"other")],
            "server selected a subprotocol not offered",
        ),
    ],
    ids=["status 200", "accept of another key", "subprotocol not offered"],
)
def test_a_response_that_does_not_match_the_offer_is_an_invalid_response(
    status: int, change: Callable[[Headers], Headers], reason: str
) -> None:
    offer = wsrs.client_handshake(subprotocols=["chat"])

    with pytest.raises(InvalidResponse) as error:
        offer.verify(status, change(respond(offer)))

    assert isinstance(error.value, wsrs.HandshakeError)
    assert str(error.value) == reason


@pytest.mark.parametrize("status", [-101, 100000, 1 << 70])
def test_a_status_of_any_size_is_an_invalid_response(status: int) -> None:
    offer = wsrs.client_handshake()

    with pytest.raises(InvalidResponse, match="response status is not 101"):
        offer.verify(status, respond(offer))


def test_headers_are_a_new_list_on_each_access() -> None:
    offer = wsrs.client_handshake()
    accepted = wsrs.server_handshake(offer.headers)
    response = accepted.headers

    offer.headers.clear()
    accepted.headers.clear()

    assert offer.headers is not offer.headers
    assert accepted.headers is not accepted.headers
    assert accepted.headers == response
    assert offer.verify(101, response).subprotocol is None


def test_deflate_settings_are_validated() -> None:
    Deflate()
    for bits in range(9, 16):
        Deflate(server_max_window_bits=bits, client_max_window_bits=bits)
    for level in range(10):
        Deflate(level=level)
        DeflateParams(level=level)
    for bits in (0, 7, 8, 16):
        for name in ("server_max_window_bits", "client_max_window_bits"):
            with pytest.raises(
                ValueError, match="max_window_bits must be between 9 and 15"
            ):
                Deflate(**{name: bits})
    for bits in (0, 7, 16):
        for name in ("server_max_window_bits", "client_max_window_bits"):
            with pytest.raises(
                ValueError, match="max_window_bits must be between 8 and 15"
            ):
                DeflateParams(**{name: bits})
    for cls in (Deflate, DeflateParams):
        with pytest.raises(ValueError, match="level must be between 0 and 9"):
            cls(level=10)
        with pytest.raises(TypeError):
            cls(15)
        with pytest.raises(TypeError):
            cls(level="6")
        with pytest.raises(TypeError):
            cls(server_max_window_bits=9.0)
        with pytest.raises(TypeError):
            cls(server_no_context_takeover="yes")
    with pytest.raises(TypeError):
        DeflateParams(server_max_window_bits=None)


@pytest.mark.parametrize("cls", [Deflate, DeflateParams])
@pytest.mark.parametrize(
    "setting", [{"level": -1}, {"server_max_window_bits": 256}, {"level": 1 << 40}]
)
def test_any_setting_out_of_range_is_a_value_error(
    cls: type, setting: dict[str, int]
) -> None:
    with pytest.raises(ValueError, match="between"):
        cls(**setting)


def test_deflate_settings_compare_by_value() -> None:
    assert Deflate() == Deflate(level=6)
    assert Deflate() != Deflate(server_no_context_takeover=True)
    assert Deflate() != DeflateParams()


def test_deflate_params_are_values() -> None:
    default = DeflateParams()
    settings = {
        "server_max_window_bits": 8,
        "client_max_window_bits": 9,
        "server_no_context_takeover": True,
        "client_no_context_takeover": True,
        "level": 0,
    }

    params = DeflateParams(**settings)

    assert {name: getattr(params, name) for name in settings} == settings
    assert {name: getattr(default, name) for name in settings} == {
        "server_max_window_bits": 15,
        "client_max_window_bits": 15,
        "server_no_context_takeover": False,
        "client_no_context_takeover": False,
        "level": 6,
    }
    assert params == DeflateParams(**settings)
    assert params != default
    assert default != DeflateParams(level=5)
    assert default != "DeflateParams"
    assert repr(params) == (
        "DeflateParams(server_max_window_bits=8, client_max_window_bits=9, "
        "server_no_context_takeover=True, client_no_context_takeover=True, level=0)"
    )
    with pytest.raises(AttributeError):
        params.level = 1


def test_an_extended_connect_is_asked_for_by_keyword() -> None:
    offer = wsrs.client_handshake(extended_connect=True, deflate=Deflate())
    request = [(b":protocol", b"websocket"), *offer.headers]

    accepted = wsrs.server_handshake(request, extended_connect=True, deflate=Deflate())
    verified = offer.verify(200, accepted.headers)

    assert offer.headers == [
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-extensions", b"permessage-deflate; client_max_window_bits"),
    ]
    assert accepted.headers == [(b"sec-websocket-extensions", b"permessage-deflate")]
    assert verified.deflate == DeflateParams()


def test_the_handshake_configures_both_connections() -> None:
    settings = Deflate(server_max_window_bits=12, client_no_context_takeover=True)
    offer = wsrs.client_handshake(subprotocols=["chat", "superchat"], deflate=settings)
    accepted = wsrs.server_handshake(
        [("Host", "example.com"), *offer.headers],
        subprotocols=["superchat"],
        deflate=Deflate(),
    )
    verified = offer.verify(101, accepted.headers)
    text = "compress me " * 500

    client = Connection(Role.CLIENT, deflate=verified.deflate)
    server = Connection(Role.SERVER, deflate=accepted.deflate)
    small = Connection(Role.SERVER, deflate=accepted.deflate, max_message_size=100)
    client.send_text(text)
    wire = client.data_to_send()
    server.receive_data(wire)
    small.receive_data(wire)
    received = list(server.events())
    server.send_binary(text.encode())
    client.receive_data(server.data_to_send())

    params = DeflateParams(server_max_window_bits=12, client_no_context_takeover=True)
    assert (accepted.subprotocol, accepted.deflate) == ("superchat", params)
    assert (verified.subprotocol, verified.deflate) == ("superchat", params)
    assert "server_max_window_bits=12" in repr(accepted)
    assert len(wire) < 100
    assert received == [Text(text)]
    assert list(client.events()) == [Binary(text.encode())]
    assert list(small.events()) == [Close(1009, "message too big")]
