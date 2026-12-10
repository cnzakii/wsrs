"""The same bytes through wsrs, websockets and wsproto must mean the same.

Each library reads a byte stream as one endpoint and the outcomes are
compared: the messages and control frames delivered, and the close code the
connection ended with. Where the libraries are allowed to differ, the
difference is named in `DIFFERENCES` beside the RFC text that decides it.
"""

import random
from collections.abc import Callable

import pytest
import wsrs
from websockets.extensions.permessage_deflate import PerMessageDeflate
from websockets.frames import Close as PeerClose
from websockets.frames import Opcode
from websockets.protocol import Protocol, Side
from wsproto.connection import Connection as WSProtoConnection
from wsproto.connection import ConnectionType
from wsproto.events import BytesMessage, CloseConnection, TextMessage
from wsproto.events import Ping as WSProtoPing
from wsproto.events import Pong as WSProtoPong
from wsproto.extensions import PerMessageDeflate as WSProtoDeflate

# What a library made of a byte stream: the complete messages and control
# frames in order, and the close code, or None while the connection is open.
Outcome = tuple[list[tuple[str, object]], int | None]

# Outcomes may differ only where the RFCs leave room or a peer is lenient.
# The key is the reason wsrs fails the connection with.
#
# Under these reasons the named peer reads on, so it must only agree with
# wsrs on the events before the failure.
READS_ON = {
    # A control frame's 7-bit length must be at most 125 (RFC 6455 Section
    # 5.5), which wsrs judges before the extended length arrives; websockets
    # reads a 16-bit length below 126.
    "control frame too long": {"websockets"},
    # RFC 6455 Section 8.1 fails the connection when invalid UTF-8 is
    # found; wsrs finds it in the fragment that holds it, while websockets
    # is decoded here at the end of the message, after the control frames
    # in between.
    "invalid UTF-8 in text message": {"websockets"},
    # wsproto has no limit on the size of a message.
    "message too big": {"wsproto"},
}
# Under these reasons the named peer fails too, with another code, or is
# still waiting for the rest of a frame that wsrs judges as it arrives.
OTHER_CODES = {
    # RFC 7692 names no close code for data that is not a DEFLATE stream.
    # wsrs sends 1007, "data within a message that was not consistent with
    # the type of the message" (RFC 6455 Section 7.4.1), as wsproto does;
    # websockets sends 1002.
    "invalid compressed data": {"websockets": {1002, None}},
    # A Close frame with a code that may not be sent and a reason that is
    # not UTF-8 is wrong twice: wsrs reads the code first (1002, RFC 6455
    # Section 7.4), websockets the reason (1007, Section 8.1).
    "invalid close code": {"websockets": {1007}},
    # RFC 6455 Section 5.2: the most significant bit of a 64-bit length
    # "MUST be 0", a protocol error. websockets reads the length and finds
    # it over its limit.
    "payload length above 2^63": {"websockets": {1009}},
}
# Where a peer fails a connection that wsrs reads on, by the peer's reason:
# the peer must agree with wsrs on the events before its failure.
PEER_FAILS_EARLIER = {
    # RFC 6455 Section 5.2: "the minimal number of bytes MUST be used to
    # encode the length". The MUST binds the sender and the value is
    # unambiguous; wsrs reads any encoding, as websockets does.
    "wsproto": "would have sufficed",
}


def read_wsrs(server: bool, wire: bytes, deflate: bool) -> tuple[Outcome, str]:
    connection = wsrs.Connection(
        wsrs.Role.SERVER if server else wsrs.Role.CLIENT,
        deflate=wsrs.DeflateParams() if deflate else None,
    )
    connection.receive_data(wire)
    events: list[tuple[str, object]] = []
    for event in connection.events():
        match event:
            case wsrs.Text(data, True):
                events.append(("text", data))
            case wsrs.Binary(data, True):
                events.append(("binary", data))
            case wsrs.Ping(data):
                events.append(("ping", data))
            case wsrs.Pong(data):
                events.append(("pong", data))
            case wsrs.Close(code, reason):
                return (events, code), reason
    return (events, None), ""


def read_websockets(
    server: bool, wire: bytes, deflate: bool, *, close_inside_message: bool = False
) -> Outcome | None:
    """`close_inside_message` reads a Close frame inside a fragmented message
    as wsrs does, for comparing the rest of the stream."""
    peer = Protocol(Side.SERVER if server else Side.CLIENT)
    if deflate:
        peer.extensions = [PerMessageDeflate(False, False, 15, 15)]
    peer.receive_data(wire)
    if deflate and peer.extensions[0].decoder.eof:
        # A block with BFINAL set ended the DEFLATE stream. RFC 7692
        # Section 7.2.3.4 allows such blocks, and what follows starts a new
        # stream, as wsrs reads it; websockets decodes nothing from then on.
        return None
    events: list[tuple[str, object]] = []
    message, text = b"", False
    for received in peer.events_received():
        if received.opcode is Opcode.PING:
            events.append(("ping", bytes(received.data)))
        elif received.opcode is Opcode.PONG:
            events.append(("pong", bytes(received.data)))
        elif received.opcode is Opcode.CLOSE:
            return events, PeerClose.parse(received.data).code
        else:
            if received.opcode is not Opcode.CONT:
                message, text = b"", received.opcode is Opcode.TEXT
            message += received.data
            if received.fin and text:
                # websockets leaves decoding text to the layer above its
                # Sans-I/O protocol, which fails the connection with 1007
                # (RFC 6455 Section 8.1) as this does.
                try:
                    events.append(("text", message.decode()))
                except UnicodeDecodeError:
                    return events, 1007
            elif received.fin:
                events.append(("binary", message))
    refused = str(peer.parser_exc) == "incomplete fragmented message"
    if close_inside_message and refused and peer.close_rcvd:
        # websockets refuses a Close frame inside a fragmented message.
        # RFC 6455 Section 5.4 lets control frames, which a Close frame is,
        # into the middle of one, so wsrs reports the peer's code, as
        # wsproto does.
        return events, peer.close_rcvd.code
    return events, peer.close_sent.code if peer.close_sent else None


def read_wsproto(server: bool, wire: bytes, deflate: bool) -> tuple[Outcome, str]:
    extension = WSProtoDeflate()
    if deflate and server:
        extension.accept("")
    elif deflate:
        extension.finalize("")
    peer = WSProtoConnection(
        ConnectionType.SERVER if server else ConnectionType.CLIENT, [extension]
    )
    peer.receive_data(wire)
    events: list[tuple[str, object]] = []
    text, binary = "", b""
    for received in peer.events():
        if isinstance(received, TextMessage):
            text += received.data
            if received.message_finished:
                events.append(("text", text))
                text = ""
        elif isinstance(received, BytesMessage):
            binary += received.data
            if received.message_finished:
                events.append(("binary", binary))
                binary = b""
        elif isinstance(received, WSProtoPing):
            events.append(("ping", bytes(received.payload)))
        elif isinstance(received, WSProtoPong):
            events.append(("pong", bytes(received.payload)))
        elif isinstance(received, CloseConnection):
            return (events, int(received.code)), received.reason
    return (events, None), ""


# Input that ends inside a frame leaves a library waiting, and they do not
# all judge a frame from the same prefix. These zeros end any frame of a
# stream, and then mean the same to every library: an unmasked frame, a
# continuation of nothing, or one more empty fragment.
PADDING = bytes(400)


def compare(server: bool, wire: bytes, deflate: bool) -> None:
    wire += PADDING
    (events, code), reason = read_wsrs(server, wire, deflate)
    peers = {
        "websockets": (
            read_websockets(server, wire, deflate, close_inside_message=True),
            "",
        )
    }
    if not deflate:
        # wsproto loses track of a compressed message when a control frame
        # arrives inside it (python-hyper/wsproto pull request 205), so it
        # reads compressed streams in `test_streams_with_a_known_meaning`.
        peers["wsproto"] = read_wsproto(server, wire, deflate)
    for name, (outcome, peer_reason) in peers.items():
        if outcome is None or outcome == (events, code):
            continue
        where = f"{name}, server={server}, deflate={deflate}, wire={wire.hex()}"
        peer_events, peer_code = outcome
        if name in PEER_FAILS_EARLIER and PEER_FAILS_EARLIER[name] in peer_reason:
            assert events[: len(peer_events)] == peer_events, where
        elif name in READS_ON.get(reason, ()):
            assert peer_events[: len(events)] == events, where
        else:
            assert peer_events == events, where
            assert peer_code in OTHER_CODES.get(reason, {}).get(name, ()), where


def stream(
    rng: random.Random,
    frame: Callable[..., bytes],
    deflate: Callable[..., list[bytes]],
    server: bool,
    compressed: bool,
) -> bytes:
    """A few frames a peer might send, mostly valid, sometimes damaged."""
    mask = (lambda: rng.randbytes(4)) if server else (lambda: None)
    text = "".join(rng.choice("aé€😀\x00 ") for _ in range(rng.randrange(8)))
    payloads = [text.encode(), rng.randbytes(rng.randrange(200))]
    if compressed:
        payloads = deflate(*payloads)
    rsv1 = 0x40 if compressed else 0
    parts = []
    for _ in range(rng.randrange(1, 6)):
        kind = rng.randrange(12)
        if kind < 2:
            parts.append(frame(0x81 + kind | rsv1, payloads[kind], mask=mask()))
        elif kind < 4:
            payload = payloads[kind - 2]
            cut = rng.randrange(len(payload) + 1)
            parts.append(frame(kind - 1 | rsv1, payload[:cut], mask=mask()))
            if rng.random() < 0.3:
                parts.append(frame(0x89, b"mid", mask=mask()))
            parts.append(frame(0x80, payload[cut:], mask=mask()))
        elif kind < 6:
            parts.append(frame(0x85 + kind, rng.randbytes(rng.randrange(5))))
            parts[-1] = frame(0x85 + kind, parts[-1][6:], mask=mask())
        elif kind == 6:
            code = rng.choice([1000, 1001, 1005, 1006, 1011, 1015, 2999, 3000, 4999])
            parts.append(frame(0x88, code.to_bytes(2) + b"bye", mask=mask()))
        elif kind == 7:
            parts.append(frame(0x88, rng.randbytes(rng.randrange(4)), mask=mask()))
        elif kind == 8:
            # Any first byte: unknown opcodes, reserved bits, fragmented
            # control frames, continuations out of place.
            parts.append(frame(rng.randrange(256), b"x", mask=mask()))
        elif kind == 9:
            parts.append(frame(0x81, rng.randbytes(rng.randrange(1, 6)), mask=mask()))
        elif kind == 10:
            wide = rng.choice([2, 8])
            parts.append(frame(0x82, b"wide", mask=mask(), wide=wide))
        else:
            # The masking direction reversed.
            parts.append(frame(0x82, b"mask", mask=None if server else b"abcd"))
    wire = bytearray(b"".join(parts))
    damage = rng.random()
    if damage < 0.15:
        wire[rng.randrange(len(wire))] ^= 1 << rng.randrange(8)
    elif damage < 0.25:
        del wire[rng.randrange(len(wire)) :]
    return bytes(wire)


@pytest.mark.parametrize("compressed", [False, True], ids=["plain", "deflate"])
@pytest.mark.parametrize("server", [True, False], ids=["server", "client"])
@pytest.mark.parametrize("seed", range(10))
def test_random_streams_mean_the_same_to_every_library(
    frame: Callable[..., bytes],
    deflate: Callable[..., list[bytes]],
    seed: int,
    server: bool,
    compressed: bool,
) -> None:
    rng = random.Random(seed)
    for _ in range(300):
        wire = stream(rng, frame, deflate, server, compressed)
        compare(server, wire, compressed)


def known_streams(
    frame: Callable[..., bytes], deflate: Callable[..., list[bytes]]
) -> dict[str, tuple[bool, bytes, Outcome, Outcome | None, Outcome]]:
    """Streams and what wsrs, websockets and wsproto make of each, for a
    server; the second field says whether permessage-deflate is in use."""
    (hello,) = deflate(b"Hello")
    close = frame(0x88, b"\x03\xe8")
    big = bytes((1 << 20) + 1)
    return {
        # RFC 6455 Section 5.2: "the minimal number of bytes MUST be used".
        # wsproto enforces it; wsrs and websockets read the length anyway.
        "length in 16 bits that fits 7": (
            False,
            frame(0x82, b"wide", wide=2) + close,
            ([("binary", b"wide")], 1000),
            ([("binary", b"wide")], 1000),
            ([], 1002),
        ),
        "length in 64 bits that fits 7": (
            False,
            frame(0x82, b"wide", wide=8) + close,
            ([("binary", b"wide")], 1000),
            ([("binary", b"wide")], 1000),
            ([], 1002),
        ),
        # RFC 6455 Section 5.4: control frames may be injected into a
        # fragmented message. websockets makes an exception of Close.
        "close inside a fragmented message": (
            False,
            frame(0x01, b"a") + frame(0x88, b"\x03\xe9"),
            ([], 1001),
            ([], 1002),
            ([], 1001),
        ),
        # RFC 6455 Section 8.1. wsrs and wsproto fail at the invalid byte;
        # websockets, decoded at the end of the message, saw the Ping first.
        "invalid UTF-8 is found in its fragment": (
            False,
            frame(0x01, b"\xff") + frame(0x89, b"") + frame(0x80, b""),
            ([], 1007),
            ([("ping", b"")], 1007),
            ([], 1007),
        ),
        # wsproto has no size limit.
        "message over 1 MiB": (
            False,
            frame(0x82, big),
            ([], 1009),
            ([], 1009),
            ([("binary", big)], None),
        ),
        # 1014 is registered with IANA (Bad Gateway) though RFC 6455 does
        # not define it. wsproto does not know it.
        "close code 1014": (
            False,
            frame(0x88, b"\x03\xf6"),
            ([], 1014),
            ([], 1014),
            ([], 1002),
        ),
        # RFC 7692 names no code for this; see OTHER_CODES.
        "data that is not DEFLATE": (
            True,
            frame(0xC1, b"\xff\xff\xff\xff"),
            ([], 1007),
            ([], 1002),
            ([], 1007),
        ),
        # RFC 7692 Section 6.1: RSV1 marks the first frame only.
        "RSV1 on a continuation frame": (
            True,
            frame(0x41, hello[:3]) + frame(0xC0, hello[3:]),
            ([], 1002),
            ([], 1002),
            ([], 1002),
        ),
        "RSV1 on a control frame": (
            True,
            frame(0xC9),
            ([], 1002),
            ([], 1002),
            ([], 1002),
        ),
        # RFC 7692 Section 6: a message without RSV1 is not compressed.
        "uncompressed message beside the extension": (
            True,
            frame(0x81, b"plain") + frame(0xC1, hello),
            ([("text", "plain"), ("text", "Hello")], None),
            ([("text", "plain"), ("text", "Hello")], None),
            ([("text", "plain"), ("text", "Hello")], None),
        ),
        # RFC 7692 Section 7.2.3.4: a block with BFINAL set, here the RFC's
        # own example, ends the DEFLATE stream and the next message starts
        # another. Only wsrs reads on: websockets decodes nothing more and
        # wsproto fails.
        "message after a BFINAL block": (
            True,
            frame(0xC1, bytes.fromhex("f348cdc9c9070000")) + frame(0xC1, hello),
            ([("text", "Hello"), ("text", "Hello")], None),
            None,
            ([("text", "Hello")], 1007),
        ),
        # RFC 6455 Section 5.4 again, with RFC 7692. wsproto forgets that
        # the message is compressed (python-hyper/wsproto pull request 205).
        "ping inside a compressed message": (
            True,
            frame(0x41, hello[:3]) + frame(0x89) + frame(0x80, hello[3:]),
            ([("ping", b""), ("text", "Hello")], None),
            ([("ping", b""), ("text", "Hello")], None),
            ([("ping", b"")], 1007),
        ),
    }


@pytest.mark.parametrize(
    "name",
    [
        "length in 16 bits that fits 7",
        "length in 64 bits that fits 7",
        "close inside a fragmented message",
        "invalid UTF-8 is found in its fragment",
        "message over 1 MiB",
        "close code 1014",
        "data that is not DEFLATE",
        "RSV1 on a continuation frame",
        "RSV1 on a control frame",
        "uncompressed message beside the extension",
        "message after a BFINAL block",
        "ping inside a compressed message",
    ],
)
def test_streams_with_a_known_meaning(
    frame: Callable[..., bytes], deflate: Callable[..., list[bytes]], name: str
) -> None:
    streams = known_streams(frame, deflate)
    assert len(streams) == 12
    compressed, wire, expected, websockets, wsproto = streams[name]
    assert read_wsrs(True, wire, compressed)[0] == expected
    assert read_websockets(True, wire, compressed) == websockets
    assert read_wsproto(True, wire, compressed)[0] == wsproto


@pytest.mark.parametrize("code", [*range(990, 1020), 2999, 3000, 4999, 5000, 65535])
def test_every_library_accepts_the_same_close_codes(
    frame: Callable[..., bytes], code: int
) -> None:
    wire = frame(0x88, code.to_bytes(2))
    (_, received), _ = read_wsrs(True, wire, False)
    # RFC 6455 Section 7.4: 1000 to 1003 and 1007 to 1011 are defined for
    # the wire, 1012 to 1014 were registered later, 3000 to 4999 are for
    # libraries and applications; 1005, 1006 and 1015 "MUST NOT be set as a
    # status code in a Close control frame", and the rest is reserved.
    valid = code in {*range(1000, 1004), *range(1007, 1015), *range(3000, 5000)}
    assert received == (code if valid else 1002)
    assert read_websockets(True, wire, False) == ([], received)
    if code != 1014:  # See "close code 1014" above.
        assert read_wsproto(True, wire, False)[0] == ([], received)
