"""wsrs talking to websockets and wsproto, from the opening handshake to the
closing one, in both roles, with and without permessage-deflate.

The peers do their own HTTP; wsrs is handed header lists, so the few lines
of HTTP/1.1 between them are written and read here.
"""

import random

import pytest
import wsrs
from websockets.client import ClientProtocol
from websockets.extensions.permessage_deflate import (
    ClientPerMessageDeflateFactory,
    ServerPerMessageDeflateFactory,
)
from websockets.frames import Frame, Opcode
from websockets.protocol import State as PeerState
from websockets.server import ServerProtocol
from websockets.uri import parse_uri
from wsproto import ConnectionType, WSConnection
from wsproto import events as wsproto_events
from wsproto.extensions import PerMessageDeflate as WSProtoDeflate

# Empty, short, repeated (for context takeover), compressible beyond a
# 16-bit length, and incompressible beyond the window.
MESSAGES: list[str | bytes] = [
    "",
    "héllo €",
    "héllo €",
    b"",
    b"\x00\xff" * 3,
    "compress me " * 9000,
    random.Random(1).randbytes(70000),
    "compress me " * 9000,
]


def head(data: bytes) -> tuple[bytes, list[tuple[bytes, bytes]]]:
    """The first line and the header fields of an HTTP/1.1 message head."""
    assert data.endswith(b"\r\n\r\n")
    first, *lines = data[:-4].split(b"\r\n")
    fields = [line.split(b":", 1) for line in lines]
    return first, [(name, value.strip()) for name, value in fields]


def http(first: bytes, headers: list[tuple[bytes, bytes]]) -> bytes:
    lines = [first, *(name + b": " + value for name, value in headers)]
    return b"\r\n".join(lines) + b"\r\n\r\n"


def wsrs_events(
    connection: wsrs.Connection, data: bytes
) -> list[wsrs.Text | wsrs.Binary | wsrs.Ping | wsrs.Pong | wsrs.Close]:
    connection.receive_data(data)
    return list(connection.events())


def as_event(message: str | bytes) -> wsrs.Text | wsrs.Binary:
    return wsrs.Text(message) if isinstance(message, str) else wsrs.Binary(message)


# One row per negotiation: the wsrs settings, the websockets settings, and
# the parameters both must end up with, as (server_max_window_bits,
# client_max_window_bits, server_no_context_takeover,
# client_no_context_takeover).
NEGOTIATIONS = {
    "defaults": ({}, {}, (15, 15, False, False)),
    "wsrs limits everything": (
        {
            "server_max_window_bits": 10,
            "client_max_window_bits": 9,
            "server_no_context_takeover": True,
            "client_no_context_takeover": True,
        },
        {},
        (10, 9, True, True),
    ),
    "the peer limits everything": (
        {},
        {
            "server_max_window_bits": 11,
            "client_max_window_bits": 12,
            "server_no_context_takeover": True,
            "client_no_context_takeover": True,
        },
        (11, 12, True, True),
    ),
    "the smaller window wins": (
        {"server_max_window_bits": 13, "client_max_window_bits": 12},
        {"server_max_window_bits": 12, "client_max_window_bits": 14},
        (12, 12, False, False),
    ),
}


def parameters(deflate: wsrs.DeflateParams | None) -> tuple[int, int, bool, bool]:
    assert deflate is not None
    return (
        deflate.server_max_window_bits,
        deflate.client_max_window_bits,
        deflate.server_no_context_takeover,
        deflate.client_no_context_takeover,
    )


def websockets_frames(messages: list[str | bytes]) -> list[Frame]:
    return [
        Frame(Opcode.TEXT, message.encode())
        if isinstance(message, str)
        else Frame(Opcode.BINARY, message)
        for message in messages
    ]


@pytest.mark.parametrize("name", [None, *NEGOTIATIONS])
def test_wsrs_client_with_websockets_server(name: str | None) -> None:
    ours, theirs, agreed = NEGOTIATIONS[name] if name else ({}, {}, None)
    peer = ServerProtocol(
        extensions=[ServerPerMessageDeflateFactory(**theirs)] if name else None,
        subprotocols=["superchat", "chat"],
    )
    offer = wsrs.client_handshake(
        subprotocols=["chat", "superchat"],
        deflate=wsrs.Deflate(**ours) if name else None,
    )
    request = http(b"GET /chat HTTP/1.1", [(b"host", b"example.com"), *offer.headers])
    peer.receive_data(request)
    (received,) = peer.events_received()
    peer.send_response(peer.accept(received))
    assert peer.state is PeerState.OPEN
    status, headers = head(b"".join(peer.data_to_send()))
    verified = offer.verify(int(status.split()[1]), headers)

    # The server's preference decides the subprotocol.
    assert verified.subprotocol == peer.subprotocol == "superchat"
    if agreed:
        assert parameters(verified.deflate) == agreed
        (extension,) = peer.extensions
        assert (
            extension.local_max_window_bits,
            extension.remote_max_window_bits,
            extension.local_no_context_takeover,
            extension.remote_no_context_takeover,
        ) == agreed
    else:
        assert verified.deflate is None
        assert peer.extensions == []

    client = wsrs.Connection(wsrs.Role.CLIENT, deflate=verified.deflate)
    for message in MESSAGES:
        if isinstance(message, str):
            client.send_text(message)
            peer.send_text(message.encode())
        else:
            client.send_binary(message)
            peer.send_binary(message)
    peer.receive_data(client.data_to_send())
    assert peer.events_received() == websockets_frames(MESSAGES)
    sent = b"".join(peer.data_to_send())
    assert wsrs_events(client, sent) == [as_event(message) for message in MESSAGES]
    if agreed:
        assert len(sent) < 80000  # The compressible messages were compressed.

    # A fragmented message around a Ping, each way.
    client.send_text("frag", fin=False)
    client.send_ping(b"ping")
    client.send_text("ment €", fin=True)
    peer.receive_data(client.data_to_send())
    frames = peer.events_received()
    assert [frame.opcode for frame in frames] == [Opcode.TEXT, Opcode.PING, Opcode.CONT]
    assert frames[0].data + frames[2].data == "fragment €".encode()
    assert wsrs_events(client, b"".join(peer.data_to_send())) == [wsrs.Pong(b"ping")]
    peer.send_binary(b"frag", fin=False)
    peer.send_ping(b"gnip")
    peer.send_continuation(b"ment", fin=True)
    assert wsrs_events(client, b"".join(peer.data_to_send())) == [
        wsrs.Ping(b"gnip"),
        wsrs.Binary(b"fragment"),
    ]
    peer.receive_data(client.data_to_send())
    assert peer.events_received() == [Frame(Opcode.PONG, b"gnip")]

    # The client closes; the server answers and ends the transport.
    client.close(1001, "going away")
    peer.receive_data(client.data_to_send())
    assert peer.events_received() == [Frame(Opcode.CLOSE, b"\x03\xe9going away")]
    *written, end = peer.data_to_send()
    assert end == b""  # websockets' mark for closing the transport
    assert wsrs_events(client, b"".join(written)) == [wsrs.Close(1001, "going away")]
    assert client.state is wsrs.State.CLOSING
    client.receive_eof()
    assert client.state is wsrs.State.CLOSED
    assert list(client.events()) == []
    peer.receive_eof()
    assert peer.state is PeerState.CLOSED
    assert peer.close_exc.rcvd.code == 1001
    assert peer.parser_exc is None


@pytest.mark.parametrize("name", [None, *NEGOTIATIONS])
def test_websockets_client_with_wsrs_server(name: str | None) -> None:
    ours, theirs, agreed = NEGOTIATIONS[name] if name else ({}, {}, None)
    if "client_max_window_bits" not in theirs:
        theirs = {**theirs, "client_max_window_bits": True}
    peer = ClientProtocol(
        parse_uri("ws://example.com/chat"),
        extensions=[ClientPerMessageDeflateFactory(**theirs)] if name else None,
        subprotocols=["chat", "superchat"],
    )
    peer.send_request(peer.connect())
    _, headers = head(b"".join(peer.data_to_send()))
    accepted = wsrs.server_handshake(
        headers,
        subprotocols=["superchat", "chat"],
        deflate=wsrs.Deflate(**ours) if name else None,
    )
    peer.receive_data(http(b"HTTP/1.1 101 Switching Protocols", accepted.headers))
    peer.events_received()
    assert peer.state is PeerState.OPEN
    assert peer.handshake_exc is None

    assert accepted.subprotocol == peer.subprotocol == "superchat"
    if agreed:
        assert parameters(accepted.deflate) == agreed
        (extension,) = peer.extensions
        assert (
            extension.remote_max_window_bits,
            extension.local_max_window_bits,
            extension.remote_no_context_takeover,
            extension.local_no_context_takeover,
        ) == agreed
    else:
        assert accepted.deflate is None
        assert peer.extensions == []

    server = wsrs.Connection(wsrs.Role.SERVER, deflate=accepted.deflate)
    for message in MESSAGES:
        if isinstance(message, str):
            server.send_text(message)
            peer.send_text(message.encode())
        else:
            server.send_binary(message)
            peer.send_binary(message)
    peer.receive_data(server.data_to_send())
    assert peer.events_received() == websockets_frames(MESSAGES)
    sent = b"".join(peer.data_to_send())
    assert wsrs_events(server, sent) == [as_event(message) for message in MESSAGES]

    # A Ping behind a message is answered before the reply to that message,
    # here a fragmented one whose last frame is empty.
    peer.send_text(b"question")
    peer.send_ping(b"ping")
    assert wsrs_events(server, b"".join(peer.data_to_send())) == [
        wsrs.Text("question"),
        wsrs.Ping(b"ping"),
    ]
    server.send_text("answer", fin=False)
    server.send_text("", fin=True)
    peer.receive_data(server.data_to_send())
    assert peer.events_received() == [
        Frame(Opcode.PONG, b"ping"),
        Frame(Opcode.TEXT, b"answer", fin=False),
        Frame(Opcode.CONT, b"", fin=True),
    ]

    # The server closes; the client answers, and the server then ends the
    # transport, which the client was waiting for.
    server.close(1000, "done")
    assert server.state is wsrs.State.CLOSING
    peer.receive_data(server.data_to_send())
    assert peer.events_received() == [Frame(Opcode.CLOSE, b"\x03\xe8done")]
    echoed = b"".join(peer.data_to_send())
    assert wsrs_events(server, echoed) == [wsrs.Close(1000, "done")]
    assert server.state is wsrs.State.CLOSED
    assert server.data_to_send() == b""
    peer.receive_eof()
    assert peer.state is PeerState.CLOSED
    assert peer.close_exc.rcvd.code == peer.close_exc.sent.code == 1000
    assert peer.parser_exc is None


def test_websockets_reports_what_wsrs_fails_a_connection_with() -> None:
    peer = ClientProtocol(parse_uri("ws://example.com/"))
    peer.send_request(peer.connect())
    _, headers = head(b"".join(peer.data_to_send()))
    accepted = wsrs.server_handshake(headers)
    peer.receive_data(http(b"HTTP/1.1 101 Switching Protocols", accepted.headers))
    peer.events_received()
    server = wsrs.Connection(wsrs.Role.SERVER, max_message_size=10)

    peer.send_binary(bytes(11))
    reason = "message too big"
    assert wsrs_events(server, b"".join(peer.data_to_send())) == [
        wsrs.Close(1009, reason)
    ]
    assert server.state is wsrs.State.CLOSED
    peer.receive_data(server.data_to_send())
    assert peer.events_received() == [
        Frame(Opcode.CLOSE, b"\x03\xf1" + reason.encode())
    ]
    assert peer.close_rcvd.code == 1009
    assert peer.close_rcvd.reason == reason


def wsproto_messages(peer: WSConnection, data: bytes) -> list[object]:
    """What wsproto makes of `data`: whole messages as wsrs events, anything
    else as the wsproto event."""
    peer.receive_data(data)
    received: list[object] = []
    text, binary = "", b""
    for event in peer.events():
        if isinstance(event, wsproto_events.TextMessage):
            text += event.data
            if event.message_finished:
                received.append(wsrs.Text(text))
                text = ""
        elif isinstance(event, wsproto_events.BytesMessage):
            binary += event.data
            if event.message_finished:
                received.append(wsrs.Binary(binary))
                binary = b""
        else:
            received.append(event)
    return received


def wsproto_send(peer: WSConnection, message: str | bytes) -> bytes:
    if isinstance(message, str):
        return peer.send(wsproto_events.TextMessage(data=message))
    return peer.send(wsproto_events.BytesMessage(data=message))


@pytest.mark.parametrize("compressed", [False, True], ids=["plain", "deflate"])
def test_wsrs_client_with_wsproto_server(compressed: bool) -> None:
    peer = WSConnection(ConnectionType.SERVER)
    offer = wsrs.client_handshake(
        subprotocols=["chat"], deflate=wsrs.Deflate() if compressed else None
    )
    request = http(b"GET /chat HTTP/1.1", [(b"host", b"example.com"), *offer.headers])
    (received,) = wsproto_messages(peer, request)
    assert isinstance(received, wsproto_events.Request)
    assert received.subprotocols == ["chat"]
    response = peer.send(
        wsproto_events.AcceptConnection(
            subprotocol="chat", extensions=[WSProtoDeflate()] if compressed else []
        )
    )
    status, headers = head(response)
    verified = offer.verify(int(status.split()[1]), headers)
    assert verified.subprotocol == "chat"
    assert (verified.deflate is not None) == compressed

    client = wsrs.Connection(wsrs.Role.CLIENT, deflate=verified.deflate)
    wire = b""
    for message in MESSAGES:
        if isinstance(message, str):
            client.send_text(message)
        else:
            client.send_binary(message)
        wire += wsproto_send(peer, message)
    expected = [as_event(message) for message in MESSAGES]
    assert wsproto_messages(peer, client.data_to_send()) == expected
    assert wsrs_events(client, wire) == expected

    client.send_ping(b"ping")
    (ping,) = wsproto_messages(peer, client.data_to_send())
    assert isinstance(ping, wsproto_events.Ping)
    assert wsrs_events(client, peer.send(ping.response())) == [wsrs.Pong(b"ping")]

    client.close(1000, "done")
    (close,) = wsproto_messages(peer, client.data_to_send())
    assert isinstance(close, wsproto_events.CloseConnection)
    assert (close.code, close.reason) == (1000, "done")
    assert wsrs_events(client, peer.send(close.response())) == [
        wsrs.Close(1000, "done")
    ]
    client.receive_eof()
    assert client.state is wsrs.State.CLOSED


@pytest.mark.parametrize("compressed", [False, True], ids=["plain", "deflate"])
def test_wsproto_client_with_wsrs_server(compressed: bool) -> None:
    peer = WSConnection(ConnectionType.CLIENT)
    request = peer.send(
        wsproto_events.Request(
            host="example.com",
            target="/chat",
            subprotocols=["chat"],
            extensions=[WSProtoDeflate()] if compressed else [],
        )
    )
    _, headers = head(request)
    accepted = wsrs.server_handshake(
        headers, subprotocols=["chat"], deflate=wsrs.Deflate() if compressed else None
    )
    response = http(b"HTTP/1.1 101 Switching Protocols", accepted.headers)
    (accept,) = wsproto_messages(peer, response)
    assert isinstance(accept, wsproto_events.AcceptConnection)
    assert accept.subprotocol == accepted.subprotocol == "chat"
    assert (accepted.deflate is not None) == compressed

    server = wsrs.Connection(wsrs.Role.SERVER, deflate=accepted.deflate)
    wire = b""
    for message in MESSAGES:
        if isinstance(message, str):
            server.send_text(message)
        else:
            server.send_binary(message)
        wire += wsproto_send(peer, message)
    expected = [as_event(message) for message in MESSAGES]
    assert wsproto_messages(peer, server.data_to_send()) == expected
    assert wsrs_events(server, wire) == expected

    # wsproto closes; wsrs answers by itself and is done.
    closing = peer.send(wsproto_events.CloseConnection(code=1001, reason="bye"))
    assert wsrs_events(server, closing) == [wsrs.Close(1001, "bye")]
    assert server.state is wsrs.State.CLOSED
    (close,) = wsproto_messages(peer, server.data_to_send())
    assert isinstance(close, wsproto_events.CloseConnection)
    assert close.code == 1001
