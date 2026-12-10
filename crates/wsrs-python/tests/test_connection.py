"""The `Connection` contract of `_core.pyi`: what the binding adds to the
core. That is conversions, exceptions, enums, value classes and the lazy
iterator of events; the protocol rules are tested in `crates/wsrs/tests`."""

import array
import enum
import importlib.metadata
import inspect
import pickle
import subprocess
import sys
from collections.abc import Callable

import pytest
import wsrs
from wsrs import (
    Binary,
    Close,
    Connection,
    DeflateParams,
    LocalProtocolError,
    Ping,
    Pong,
    Role,
    State,
    Text,
)

Frame = Callable[..., bytes]


def server(**options: object) -> Connection:
    return Connection(Role.SERVER, **options)


def test_the_package_exports_what_the_stub_declares() -> None:
    names = [
        "Accepted",
        "Binary",
        "ClientOffer",
        "Close",
        "Connection",
        "Deflate",
        "DeflateParams",
        "HandshakeError",
        "InvalidRequest",
        "InvalidResponse",
        "LocalProtocolError",
        "Ping",
        "Pong",
        "ProtocolError",
        "Role",
        "State",
        "Text",
        "__version__",
        "client_handshake",
        "server_handshake",
    ]

    assert sorted(wsrs.__all__) == sorted(names)
    assert all(getattr(wsrs, name) is getattr(wsrs._core, name) for name in names)


def test_the_version_is_that_of_the_distribution() -> None:
    assert wsrs.__version__ == importlib.metadata.version("wsrs")


@pytest.mark.parametrize(
    ("cls", "members"),
    [
        (Role, [("CLIENT", 1), ("SERVER", 2)]),
        (State, [("OPEN", 1), ("CLOSING", 2), ("CLOSED", 3)]),
    ],
    ids=["Role", "State"],
)
def test_enums_are_real_enums(
    cls: type[enum.Enum], members: list[tuple[str, int]]
) -> None:
    assert issubclass(cls, enum.Enum)
    assert [(member.name, member.value) for member in cls] == members
    assert (cls.__module__, cls.__qualname__) == ("wsrs", cls.__name__)


@pytest.mark.parametrize("member", [*Role, *State], ids=lambda member: member.name)
def test_enum_members_are_singletons(member: enum.Enum) -> None:
    assert type(member)(member.value) is member
    assert pickle.loads(pickle.dumps(member)) is member


def test_the_state_is_a_member_of_the_enum() -> None:
    connection = server()

    opened = connection.state
    connection.close()
    closing = connection.state
    connection.receive_eof()
    closed = connection.state

    assert opened is State.OPEN
    assert closing is State.CLOSING
    assert closed is State.CLOSED


def test_exceptions_form_the_documented_hierarchy() -> None:
    assert wsrs.ProtocolError.__bases__ == (Exception,)
    assert LocalProtocolError.__bases__ == (wsrs.ProtocolError,)
    assert wsrs.HandshakeError.__bases__ == (wsrs.ProtocolError,)
    assert wsrs.InvalidRequest.__bases__ == (wsrs.HandshakeError,)
    assert wsrs.InvalidResponse.__bases__ == (wsrs.HandshakeError,)
    for cls in (wsrs.ProtocolError, LocalProtocolError, wsrs.HandshakeError):
        assert cls.__module__ == "wsrs"


@pytest.mark.parametrize(
    "cls",
    [
        Connection,
        Text,
        Binary,
        Ping,
        Pong,
        Close,
        wsrs.Deflate,
        DeflateParams,
        wsrs.Accepted,
        wsrs.ClientOffer,
    ],
)
def test_classes_are_final(cls: type) -> None:
    with pytest.raises(TypeError, match="not an acceptable base type"):
        type("Sub", (cls,), {})


def test_events_compare_by_value() -> None:
    assert Text("a") == Text("a", True) == Text(data="a", finished=True)
    assert Text("a") != Text("a", False)
    assert Text("a") != Text("b")
    assert Binary(b"a") == Binary(bytearray(b"a")) == Binary(memoryview(b"xa")[1:])
    assert Binary(b"a") != Binary(b"a", False)
    assert Ping() == Ping(b"") == Ping(data=bytearray())
    assert Pong(b"x") == Pong(memoryview(b"x"))
    assert Ping(b"x") != Pong(b"x")
    assert Close(1000) == Close(1000, "") == Close(code=1000, reason="")
    assert Close(1000) != Close(1001)
    assert Close(1000, "a") != Close(1000, "b")
    # Events of different types are never equal, whatever they carry.
    assert Text("") != Binary(b"")
    assert Text("a") != "a"


def test_events_hold_what_they_were_made_with() -> None:
    assert (Text("a").data, Text("a").finished) == ("a", True)
    assert (Binary(b"a", False).data, Binary(b"a", False).finished) == (b"a", False)
    assert type(Binary(bytearray(b"a")).data) is bytes
    assert type(Ping(memoryview(b"a")).data) is bytes
    assert (Close(4000, "why").code, Close(4000, "why").reason) == (4000, "why")


def test_events_can_be_matched_by_position() -> None:
    assert Text.__match_args__ == Binary.__match_args__ == ("data", "finished")
    assert Ping.__match_args__ == Pong.__match_args__ == ("data",)
    assert Close.__match_args__ == ("code", "reason")
    match Close(1001, "away"):
        case Close(code, reason):
            assert (code, reason) == (1001, "away")
        case _:
            raise AssertionError


def test_events_print_as_they_are_built() -> None:
    assert repr(Text("é", False)) == "Text(data='é', finished=False)"
    assert repr(Binary(b"\x00")) == "Binary(data=b'\\x00', finished=True)"
    assert repr(Ping()) == "Ping(data=b'')"
    assert repr(Pong(b"a")) == "Pong(data=b'a')"
    assert repr(Close(1005)) == "Close(code=1005, reason='')"


@pytest.mark.parametrize(
    ("event", "attribute"),
    [
        (Text("a"), "data"),
        (Text("a"), "finished"),
        (Binary(b"a"), "data"),
        (Ping(b"a"), "data"),
        (Pong(b"a"), "data"),
        (Close(1000), "code"),
        (Close(1000), "reason"),
    ],
)
def test_events_are_immutable(event: object, attribute: str) -> None:
    with pytest.raises(AttributeError):
        setattr(event, attribute, getattr(event, attribute))


@pytest.mark.parametrize(
    ("cls", "arguments"),
    [
        (Text, (b"bytes",)),
        (Text, ()),
        (Binary, ("text",)),
        (Binary, (1,)),
        (Ping, ("text",)),
        (Pong, (1,)),
        (Close, ("1000",)),
        (Close, ()),
        (Close, (1000, b"reason")),
    ],
)
def test_events_reject_the_wrong_types(
    cls: type, arguments: tuple[object, ...]
) -> None:
    with pytest.raises(TypeError):
        cls(*arguments)


@pytest.mark.parametrize(
    "arguments",
    [(), ("server",), (1,), (None,), (State.OPEN,)],
)
def test_role_must_be_a_role(arguments: tuple[object, ...]) -> None:
    with pytest.raises(TypeError):
        Connection(*arguments)


def test_settings_are_keyword_only_and_typed() -> None:
    with pytest.raises(TypeError):
        Connection(Role.SERVER, None)
    with pytest.raises(TypeError, match="DeflateParams"):
        server(deflate=wsrs.Deflate())
    with pytest.raises(TypeError):
        server(partial_messages=1)
    with pytest.raises(TypeError):
        server(max_message_size="1")


@pytest.mark.parametrize("option", ["max_message_size", "max_fragments"])
def test_limits_are_non_negative(option: str) -> None:
    with pytest.raises(ValueError, match="size limit"):
        server(**{option: -1})
    with pytest.raises(TypeError):
        server(**{option: "1"})
    # An int beyond any memory is no limit.
    server(**{option: 1 << 70})


def test_none_lifts_a_limit(frame: Frame) -> None:
    connection = server(max_message_size=None, max_fragments=None)
    # More fragments and more bytes than the defaults allow.
    wire = frame(0x02, b"") + frame(0x00, b"") * 20000 + frame(0x80, bytes(2 << 20))

    connection.receive_data(wire)

    assert list(connection.events()) == [Binary(bytes(2 << 20))]


def test_messages_cross_in_both_directions() -> None:
    client, peer = Connection(Role.CLIENT), server()

    client.send_text("héllo")
    client.send_binary(b"frag", fin=False)
    client.send_ping(b"p")
    client.send_binary(b"ment", fin=True)
    peer.receive_data(client.data_to_send())
    received = list(peer.events())
    peer.send_text("")
    client.receive_data(peer.data_to_send())

    assert received == [Text("héllo"), Ping(b"p"), Binary(b"fragment")]
    assert list(client.events()) == [Pong(b"p"), Text("")]


def test_arguments_have_the_documented_defaults() -> None:
    connection = server()

    connection.send_text("a")
    connection.send_binary(b"b")
    connection.send_ping()
    connection.send_pong()
    connection.close()

    # Final frames, empty payloads, and the code 1000 without a reason.
    assert (
        connection.data_to_send()
        == b"\x81\x01a\x82\x01b\x89\x00\x8a\x00\x88\x02\x03\xe8"
    )


# The signature spells these defaults in a text_signature, which stubtest
# compares with the stub; this compares it with the limit the core applies.
@pytest.mark.parametrize(
    ("option", "message"),
    [
        ("max_message_size", lambda frame, size: frame(0x82, bytes(size))),
        (
            "max_fragments",
            lambda frame, count: frame(0x02) + frame(0x00) * (count - 2) + frame(0x80),
        ),
    ],
)
def test_a_limit_defaults_to_the_value_in_its_signature(
    option: str, message: Callable[[Frame, int], bytes], frame: Frame
) -> None:
    limit = inspect.signature(Connection).parameters[option].default
    at_limit, over_limit = server(), server()

    at_limit.receive_data(message(frame, limit))
    over_limit.receive_data(message(frame, limit + 1))

    assert [type(event) for event in at_limit.events()] == [Binary]
    assert [event.code for event in over_limit.events()] == [1009]


@pytest.mark.parametrize(
    "wrap",
    [
        bytes,
        bytearray,
        memoryview,
        lambda data: memoryview(bytearray(data)),
        lambda data: memoryview(b"\x00" + data)[1:],
        # Not contiguous: every other byte of the buffer.
        lambda data: memoryview(bytes(b for byte in data for b in (byte, 0)))[::2],
        lambda data: array.array("B", data),
    ],
    ids=["bytes", "bytearray", "memoryview", "writable", "slice", "strided", "array"],
)
def test_every_buffer_is_accepted(wrap: Callable[[bytes], object]) -> None:
    client, peer = Connection(Role.CLIENT), server()

    client.send_binary(wrap(b"binary"))
    client.send_ping(wrap(b"ping"))
    client.send_pong(wrap(b"pong"))
    wire = client.data_to_send()
    peer.receive_data(wrap(wire))

    assert type(wire) is bytes
    assert list(peer.events()) == [Binary(b"binary"), Ping(b"ping"), Pong(b"pong")]
    assert Binary(wrap(b"x")) == Binary(b"x")
    assert Ping(wrap(b"x")) == Ping(b"x")


# https://github.com/advisories/GHSA-2mhh-w6q8-5hxw (CVE-2016-10518): in
# Node's ws, ping(50) sent 50 bytes of uninitialised memory.
@pytest.mark.parametrize("data", ["text", 50, None, [1, 2], object()])
def test_a_buffer_is_required(data: object) -> None:
    connection = server()

    for method in (
        connection.receive_data,
        connection.send_binary,
        connection.send_ping,
        connection.send_pong,
    ):
        if data is None and method in (connection.send_ping, connection.send_pong):
            continue  # None stands for the default, an empty payload.
        with pytest.raises(TypeError):
            method(data)

    assert connection.data_to_send() == b""
    assert connection.state is State.OPEN


# https://github.com/advisories/GHSA-58qx-3vcg-4xpx (CVE-2026-45736): in
# Node's ws, close(1000, new Float32Array(20)) disclosed memory in the reason.
@pytest.mark.parametrize("reason", [50, b"bytes", bytearray(20), None])
def test_a_close_reason_must_be_a_str(reason: object) -> None:
    connection = server()

    with pytest.raises(TypeError):
        connection.close(1000, reason)

    assert connection.data_to_send() == b""
    assert connection.state is State.OPEN


def test_text_must_be_a_str() -> None:
    connection = server()

    with pytest.raises(TypeError):
        connection.send_text(b"bytes")

    assert connection.data_to_send() == b""


def test_text_must_be_encodable() -> None:
    connection = server()

    with pytest.raises(UnicodeEncodeError):
        connection.send_text("\ud800")

    assert connection.data_to_send() == b""


def test_frames_are_parsed_as_their_events_are_taken(frame: Frame) -> None:
    connection = server()
    connection.receive_data(frame(0x89, b"payload"))

    before = connection.data_to_send()
    events = list(connection.events())
    after = connection.data_to_send()

    assert (before, events, after) == (b"", [Ping(b"payload")], b"\x8a\x07payload")


def test_events_iterate_lazily(frame: Frame) -> None:
    connection = server()
    connection.receive_data(frame(0x81, b"a") + frame(0x81, b"b"))

    events = connection.events()
    first = next(events)

    assert iter(events) is events
    assert first == Text("a")
    # What one iterator left behind, the next one returns.
    assert list(connection.events()) == [Text("b")]
    assert list(events) == []


def test_a_pong_precedes_the_reply_to_a_later_message(frame: Frame) -> None:
    connection = server()
    connection.receive_data(frame(0x89, b"ping") + frame(0x81, b"question"))

    for event in connection.events():
        if isinstance(event, Text):
            connection.send_text("answer")

    assert connection.data_to_send() == b"\x8a\x04ping\x81\x06answer"


def test_a_message_that_arrives_with_the_close_can_be_answered(
    frame: Frame,
) -> None:
    # Each event is parsed as it is taken, so the Close frame behind the
    # message is not seen yet (Autobahn 3.2, 4.1.3 and 5.15).
    connection = server()
    connection.receive_data(frame(0x81, b"question") + frame(0x88, b"\x03\xe8"))

    events = connection.events()
    first, state = next(events), connection.state
    connection.send_text("answer")
    rest = list(events)

    assert (first, state, rest) == (Text("question"), State.OPEN, [Close(1000)])
    assert connection.state is State.CLOSED
    assert connection.data_to_send() == b"\x81\x06answer\x88\x02\x03\xe8"


def test_partial_messages_come_as_unfinished_events() -> None:
    client = Connection(Role.CLIENT)
    peer = server(partial_messages=True)
    client.send_text("a€", fin=False)
    client.send_text("b", fin=True)
    wire = client.data_to_send()

    # The first read ends inside the three bytes of "€".
    peer.receive_data(wire[:9])
    first = list(peer.events())
    peer.receive_data(wire[9:])
    rest = list(peer.events())

    assert first == [Text("a", finished=False)]
    assert rest == [Text("€", finished=False), Text("b", finished=True)]


def test_the_end_of_input_is_reported_as_1006() -> None:
    connection = server()

    connection.receive_eof()

    assert connection.state is State.CLOSED
    assert list(connection.events()) == [Close(1006, "")]
    assert connection.data_to_send() == b""  # 1006 is never sent.


@pytest.mark.parametrize(
    ("wire", "close"),
    [
        (b"\x81\x01a", Close(1002, "unmasked frame from a client")),
        (b"\x83\x80\x00\x00\x00\x00", Close(1002, "unknown opcode")),
        (
            b"\x81\x81\x00\x00\x00\x00\xff",
            Close(1007, "invalid UTF-8 in text message"),
        ),
        # 65535 bytes announced.
        (b"\x82\xfe\xff\xff\x00\x00\x00\x00", Close(1009, "message too big")),
    ],
    ids=["unmasked", "unknown opcode", "invalid UTF-8", "too big"],
)
@pytest.mark.parametrize("step", [None, 1], ids=["whole", "bytewise"])
def test_a_peers_error_is_an_event_and_never_raises(
    wire: bytes, close: Close, step: int | None
) -> None:
    connection = server(max_message_size=1000)
    events = []

    for start in range(0, len(wire), step or len(wire)):
        connection.receive_data(wire[start : start + (step or len(wire))])
        events.extend(connection.events())

    payload = close.code.to_bytes(2) + close.reason.encode()
    assert events == [close]
    assert connection.state is State.CLOSED
    assert connection.data_to_send() == bytes([0x88, len(payload)]) + payload


CLOSE_CODE = "close code must be 1000-1003, 1007-1014 or 3000-4999"
MISUSE: dict[str, tuple[Callable[[Connection], object], str]] = {
    "ping over 125 bytes": (
        lambda connection: connection.send_ping(bytes(126)),
        "control frame payload is longer than 125 bytes",
    ),
    "pong over 125 bytes": (
        lambda connection: connection.send_pong(bytes(126)),
        "control frame payload is longer than 125 bytes",
    ),
    "reason over 123 bytes": (
        lambda connection: connection.close(1000, "é" * 62),
        "close reason is longer than 123 bytes",
    ),
    "reason without a code": (
        lambda connection: connection.close(1005, "reason"),
        CLOSE_CODE,
    ),
    # An int of any size is a close code that may not be sent, not an
    # overflow.
    **{
        f"close code {code}": (
            lambda connection, code=code: connection.close(code),
            CLOSE_CODE,
        )
        for code in (-1, 0, 1006, 65535, 65536, 1 << 70)
    },
}


@pytest.mark.parametrize("name", MISUSE)
def test_misuse_raises_and_leaves_the_connection_unchanged(name: str) -> None:
    misuse, message = MISUSE[name]
    connection = server()

    with pytest.raises(LocalProtocolError) as error:
        misuse(connection)

    assert str(error.value) == message
    assert connection.state is State.OPEN
    assert connection.data_to_send() == b""


@pytest.mark.parametrize("closed", [False, True], ids=["closing", "closed"])
def test_sending_on_a_connection_that_is_not_open_is_misuse(closed: bool) -> None:
    connection = server()
    connection.close()
    if closed:
        connection.receive_eof()
    message = "the connection is closed" if closed else "the connection is closing"

    with pytest.raises(LocalProtocolError) as error:
        connection.send_text("late")

    assert str(error.value) == message
    assert connection.data_to_send() == b"\x88\x02\x03\xe8"


# Run in a process of its own: the peak memory of this one is whatever an
# earlier test took it to.
BOMB = """
import resource, zlib, wsrs
compressor = zlib.compressobj(wbits=-15)
bomb = b"".join(compressor.compress(bytes(1 << 20)) for _ in range(256))
bomb += compressor.flush(zlib.Z_SYNC_FLUSH)[:-4]
connection = wsrs.Connection(wsrs.Role.SERVER, deflate=wsrs.DeflateParams())
before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
connection.receive_data(b"\\xc2\\xff" + len(bomb).to_bytes(8) + bytes(4) + bomb)
assert list(connection.events()) == [wsrs.Close(1009, "message too big")]
print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before)
"""


# The limit is tested in `protocol.rs`; the memory is measured here, where a
# process can be asked for its peak.
# https://github.com/python-websockets/websockets/pull/407 (CVE-2018-1000518,
# https://github.com/advisories/GHSA-6g87-ff9q-v847): websockets 4.0 did not
# apply max_size while decompressing.
# https://github.com/advisories/GHSA-hf5h-hh56-3vrg (CVE-2016-10544): uws
# checked the compressed length; the inflated message crashed it.
# https://github.com/faye/permessage-deflate-node/security/advisories/GHSA-67p7-xj24-jfm9:
# about 1000 times the wire size was allocated on inflate.
# https://github.com/netty/netty/pull/15005 and
# https://github.com/advisories/GHSA-mm9x-g8pc-w292 (CVE-2020-11612): the zlib
# decoder behind the extension had no allocation limit.
@pytest.mark.skipif(sys.platform == "win32", reason="resource is Unix-only")
def test_a_decompression_bomb_does_not_take_the_memory_it_expands_to() -> None:
    # 256 MiB of zeros in a quarter of a megabyte, against the default limit
    # of 1 MiB.
    result = subprocess.run(
        [sys.executable, "-c", BOMB], check=True, capture_output=True, text=True
    )

    unit = 1 if sys.platform == "darwin" else 1024  # ru_maxrss: bytes or KiB.
    assert int(result.stdout) * unit < 16 << 20


@pytest.mark.skipif(
    sys.version_info < (3, 12), reason="__buffer__ in Python needs PEP 688"
)
def test_one_connection_cannot_be_entered_twice() -> None:
    # "A connection is not thread-safe": a second use while one is running
    # raises instead of corrupting it. Reached here without threads, from a
    # buffer whose export calls back into the connection.
    connection = server()

    class Reentrant(bytearray):
        def __buffer__(self, flags: int) -> memoryview:
            list(connection.events())
            return super().__buffer__(flags)

    with pytest.raises(RuntimeError, match="[Aa]lready borrowed"):
        connection.receive_data(Reentrant(b"x"))

    assert list(connection.events()) == []
