import enum
from collections.abc import Iterable, Iterator, Sequence
from typing import ClassVar, TypeAlias, final

from _typeshed import ReadableBuffer as _Buffer

__version__: str

_HeaderInput: TypeAlias = Iterable[tuple[_Buffer | str, _Buffer | str]]

class Role(enum.Enum):
    """Which end of the connection this is.

    It decides the masking direction: a client masks every frame it sends and
    a server requires that (RFC 6455 Section 5.1).

    Attributes:
        CLIENT (Role): The endpoint that sent the opening handshake request.
        SERVER (Role): The endpoint that accepted it.
    """

    CLIENT = 1
    SERVER = 2

class State(enum.Enum):
    """Where a connection is in its life.

    `CLOSED` describes the WebSocket connection, not the transport: it tells
    the I/O layer to close the transport now. (In the `websockets` library
    `CLOSED` means that the TCP connection is already gone.)

    Attributes:
        OPEN (State): Messages flow both ways.
        CLOSING (State): A Close frame was sent or received and the
            connection is not over yet. Nothing more can be sent. A client
            also stays here after the closing handshake until the server
            closes the transport, reported with `Connection.receive_eof()`,
            as RFC 6455 Section 7.1.1 asks; give that wait a timeout.
        CLOSED (State): The WebSocket connection is over. Write what
            `Connection.data_to_send()` still holds, then close the
            transport. A server gets here when the closing handshake
            completes, and either end when the transport ends or when it
            fails the connection because the peer broke the protocol.
    """

    OPEN = 1
    CLOSING = 2
    CLOSED = 3

class ProtocolError(Exception):
    """The base of the errors wsrs raises: `LocalProtocolError` and
    `HandshakeError`."""

class LocalProtocolError(ProtocolError):
    """The caller used a connection in a way the protocol does not allow:
    sending while the connection is closing or closed, an invalid close code
    or a close reason over 123 bytes, a control frame payload over 125 bytes,
    or a fragment of the other type inside a fragmented message.

    It is raised at once and the connection is unchanged.
    """

class HandshakeError(ProtocolError):
    """The opening handshake failed. The base of `InvalidRequest` and
    `InvalidResponse`."""

class InvalidRequest(HandshakeError):
    """A handshake request that `server_handshake()` cannot accept, with the
    response to send instead.

    Attributes:
        status (int): The status of the response: 400, or over HTTP/1.1
            426 when the request is not a WebSocket upgrade or asks for a
            version other than 13, or 501 for an extended CONNECT to another
            protocol.
        headers (list[tuple[bytes, bytes]]): Headers the response must carry,
            such as `sec-websocket-version: 13`.
    """

    status: int
    headers: list[tuple[bytes, bytes]]

class InvalidResponse(HandshakeError):
    """A handshake response that `ClientOffer.verify()` cannot accept. There
    is nothing to answer: close the transport or reset the stream."""

@final
class Deflate:
    """What an endpoint is willing to negotiate for permessage-deflate
    (RFC 7692).

    It is immutable and holds no per-connection state, so one instance can
    serve every handshake on every thread. The parameter names are those of
    RFC 7692 Section 7.1. `client_handshake()` sends the settings as its
    offer; `server_handshake()` applies them on top of what the client
    offered. The negotiation produces a `DeflateParams` per connection.

    Construct one as:

    ```text
    Deflate(
        *,
        server_max_window_bits=None,
        client_max_window_bits=None,
        server_no_context_takeover=False,
        client_no_context_takeover=False,
        level=6,
    )
    ```

    `server_max_window_bits` and `client_max_window_bits` limit the LZ77
    window of that side to `2 ** bits` bytes; each is `None` for no limit or
    an int from 9 to 15. A smaller window saves memory and compresses less.
    8 is not offered because zlib cannot compress with a 256-byte window. A
    server can limit the client's window only if the client's offer says it
    supports that; wsrs clients always do.

    `server_no_context_takeover` and `client_no_context_takeover` make that
    side compress every message on its own, without reference to earlier
    ones, which saves memory between messages and compresses less.

    `level` is the zlib level this endpoint compresses with, 0 to 9.

    Raises:
        ValueError: A setting is out of range.
    """

    def __new__(
        cls,
        *,
        server_max_window_bits: int | None = None,
        client_max_window_bits: int | None = None,
        server_no_context_takeover: bool = False,
        client_no_context_takeover: bool = False,
        level: int = 6,
    ) -> Deflate: ...

@final
class DeflateParams:
    """The permessage-deflate parameters two endpoints agreed on, which
    configure one `Connection`.

    The handshake functions return it as `Accepted.deflate`. Construct one
    yourself only when the negotiation happened elsewhere:

    ```text
    DeflateParams(
        *,
        server_max_window_bits=15,
        client_max_window_bits=15,
        server_no_context_takeover=False,
        client_no_context_takeover=False,
        level=6,
    )
    ```

    Window bits are from 8 to 15. A side that must compress with 8, which
    zlib cannot do, sends stored blocks instead: valid, but not smaller.

    Raises:
        ValueError: A value is out of range.
    """

    def __new__(
        cls,
        *,
        server_max_window_bits: int = 15,
        client_max_window_bits: int = 15,
        server_no_context_takeover: bool = False,
        client_no_context_takeover: bool = False,
        level: int = 6,
    ) -> DeflateParams: ...
    @property
    def server_max_window_bits(self) -> int:
        """Base-2 logarithm of the server's largest LZ77 window."""
    @property
    def client_max_window_bits(self) -> int:
        """Base-2 logarithm of the client's largest LZ77 window."""
    @property
    def server_no_context_takeover(self) -> bool:
        """Whether the server compresses each message with a fresh window."""
    @property
    def client_no_context_takeover(self) -> bool:
        """Whether the client compresses each message with a fresh window."""
    @property
    def level(self) -> int:
        """The zlib level this endpoint compresses with."""

@final
class Accepted:
    """The result of a successful opening handshake.

    Attributes:
        headers (list[tuple[bytes, bytes]]): From `server_handshake()`, the
            headers of the response to send, with lowercase names. Empty
            from `ClientOffer.verify()`.
        subprotocol (str | None): The subprotocol in use, if any.
        deflate (DeflateParams | None): The agreed permessage-deflate
            parameters, to pass to `Connection(role, deflate=...)`, or `None`
            when the extension is not in use.
    """

    @property
    def headers(self) -> list[tuple[bytes, bytes]]:
        """The response headers for a server to send, as a new list on each
        access."""
    @property
    def subprotocol(self) -> str | None:
        """The subprotocol in use, if any."""
    @property
    def deflate(self) -> DeflateParams | None:
        """The agreed permessage-deflate parameters, if any."""

@final
class ClientOffer:
    """A client's handshake request and what it takes to check the response.

    Attributes:
        headers (list[tuple[bytes, bytes]]): The headers to add to the
            request, with lowercase names. Over HTTP/1.1 the request is a
            GET and these include `upgrade`, `connection` and a random
            `sec-websocket-key`. For extended CONNECT the caller also sets
            the pseudo-headers, `:method` to `CONNECT` and `:protocol` to
            `websocket`.
    """

    @property
    def headers(self) -> list[tuple[bytes, bytes]]:
        """The headers to add to the request, as a new list on each access."""
    def verify(self, status: int, headers: _HeaderInput) -> Accepted:
        """Check the server's response against this offer (RFC 6455 Section
        4.1; RFC 8441 Section 5 for extended CONNECT).

        The status must be 101, or 2xx for extended CONNECT. Over HTTP/1.1
        the `Upgrade`, `Connection` and `Sec-WebSocket-Accept` fields must
        match. The subprotocol and the extension must be among those offered.

        Raises:
            InvalidResponse: The response does not complete the handshake.
        """

def server_handshake(
    headers: _HeaderInput,
    *,
    extended_connect: bool = False,
    subprotocols: Sequence[str] = (),
    deflate: Deflate | None = None,
) -> Accepted:
    """Validate a client's handshake request and build the server's answer.

    `headers` are the request's `(name, value)` fields; names compare without
    regard to case. wsrs parses no HTTP: before calling, check what the
    header list does not show, that the request is a GET on HTTP/1.1 or
    newer, or an extended CONNECT. Checking `Origin` is the caller's too.

    Send `Accepted.headers` with status 101, or 200 for extended CONNECT,
    then create the `Connection`.

    Args:
        headers: The request's header fields.
        extended_connect: The request is an extended CONNECT (RFC 8441 over
            HTTP/2, RFC 9220 over HTTP/3) rather than an HTTP/1.1 Upgrade.
            `Upgrade`, `Connection` and `Sec-WebSocket-Key` are not used, and
            a `:protocol` field, if passed, must say `websocket`.
        subprotocols: Supported subprotocols, most preferred first. The first
            one the client offers is selected. Without a match the handshake
            still succeeds with `Accepted.subprotocol` as `None`: reject it
            yourself if the application needs a subprotocol.
        deflate: permessage-deflate settings, or `None` to leave the
            extension off. The first of the client's offers that the
            settings can accept is used.

    Raises:
        InvalidRequest: The request is not a valid handshake. It carries the
            status and headers of the response to send.
    """

def client_handshake(
    *,
    extended_connect: bool = False,
    subprotocols: Sequence[str] = (),
    deflate: Deflate | None = None,
) -> ClientOffer:
    """Build a client's handshake request.

    Send `ClientOffer.headers` with the request, then pass the response to
    `ClientOffer.verify()`.

    Args:
        extended_connect: The request is an extended CONNECT (RFC 8441 over
            HTTP/2, RFC 9220 over HTTP/3) rather than an HTTP/1.1 Upgrade.
        subprotocols: Subprotocols to offer, most preferred first.
        deflate: permessage-deflate settings to offer, or `None` to leave
            the extension off.

    Raises:
        ValueError: A subprotocol is repeated or is not an HTTP token.
    """

@final
class Text:
    """A text message, or with `partial_messages=True` the next piece of one.

    Every piece is a valid `str` by itself: a character whose bytes are split
    across pieces of the payload is held back until it is complete.

    Attributes:
        data (str): The text.
        finished (bool): Whether the message ends here. Always true unless
            the connection delivers partial messages.
    """

    __match_args__: ClassVar[tuple[str, str]] = ("data", "finished")
    def __new__(cls, data: str, finished: bool = True) -> Text: ...
    @property
    def data(self) -> str:
        """The text."""
    @property
    def finished(self) -> bool:
        """Whether the message ends here."""

@final
class Binary:
    """A binary message, or with `partial_messages=True` the next piece of
    one.

    Attributes:
        data (bytes): The bytes.
        finished (bool): Whether the message ends here. Always true unless
            the connection delivers partial messages.
    """

    __match_args__: ClassVar[tuple[str, str]] = ("data", "finished")
    def __new__(cls, data: _Buffer, finished: bool = True) -> Binary: ...
    @property
    def data(self) -> bytes:
        """The bytes."""
    @property
    def finished(self) -> bool:
        """Whether the message ends here."""

@final
class Ping:
    """A Ping from the peer, which the connection answers by itself.

    Attributes:
        data (bytes): The payload, at most 125 bytes.
    """

    __match_args__: ClassVar[tuple[str]] = ("data",)
    def __new__(cls, data: _Buffer = b"") -> Ping: ...
    @property
    def data(self) -> bytes:
        """The payload."""

@final
class Pong:
    """A Pong from the peer, an answer to a Ping or an unsolicited heartbeat.

    Attributes:
        data (bytes): The payload, at most 125 bytes.
    """

    __match_args__: ClassVar[tuple[str]] = ("data",)
    def __new__(cls, data: _Buffer = b"") -> Pong: ...
    @property
    def data(self) -> bytes:
        """The payload."""

@final
class Close:
    """The connection ended. This is always the last event, and it comes
    once.

    Attributes:
        code (int): The peer's close code. 1005 means its Close frame
            carried none, and 1006 that the transport ended without a Close
            frame. When this endpoint failed the connection, the code it
            sent instead: 1002 for a protocol error, 1007 for invalid UTF-8
            or compressed data, 1009 for a message over a limit.
        reason (str): The peer's close reason, or what this endpoint sent
            when it failed the connection.
    """

    __match_args__: ClassVar[tuple[str, str]] = ("code", "reason")
    def __new__(cls, code: int, reason: str = "") -> Close: ...
    @property
    def code(self) -> int:
        """The close code."""
    @property
    def reason(self) -> str:
        """The close reason."""

_Event: TypeAlias = Text | Binary | Ping | Pong | Close

@final
class Connection:
    """A Sans-I/O WebSocket connection, from the end of the opening handshake
    on. It runs unchanged over an HTTP/1.1 Upgrade, an HTTP/2 stream (RFC
    8441) or an HTTP/3 stream (RFC 9220).

    The loop is: pass what the transport delivers to `receive_data()`, take
    `events()`, then write `data_to_send()`. Each event is parsed when it is
    taken, and the replies the connection makes by itself are queued then: a
    Pong for each Ping, and a Close for the peer's Close. What the caller
    sends while handling an event goes out before those later replies, so an
    answer to a message that arrived with the peer's Close still goes out.
    Past 60 Pongs not yet taken by `data_to_send()`, only the last Ping is
    answered, so a flood of Pings cannot grow the output without bound.
    There are no timers: heartbeats and the closing timeout belong to the
    I/O layer.

    Construct a connection as:

    ```text
    Connection(
        role,
        *,
        deflate=None,
        max_message_size=1048576,
        max_fragments=16384,
        partial_messages=False,
    )
    ```

    `role` is the local end. `deflate` is `Accepted.deflate` from the
    handshake; with it, data messages are sent compressed and may arrive
    compressed. `max_message_size` limits each received message, in bytes
    after decompression, and `max_fragments` the frames it may be split
    into; `None` lifts a limit. A peer over a limit is failed with code
    1009, for a compressed message as soon as inflating it passes the limit.

    With `partial_messages=True` a message is delivered piece by piece as
    its bytes arrive, as `Text` and `Binary` events whose `finished` is false
    until the last piece, instead of being assembled first.

    A peer that breaks the protocol never makes a method raise. The
    connection sends the matching Close frame, becomes `State.CLOSED`, and
    reports it as a `Close` event with the code it sent.

    A connection is not thread-safe: use it from one thread at a time.

    Attributes:
        state (State): Where the connection is in its life.
    """

    def __new__(
        cls,
        role: Role,
        *,
        deflate: DeflateParams | None = None,
        max_message_size: int | None = 1048576,
        max_fragments: int | None = 16384,
        partial_messages: bool = False,
    ) -> Connection: ...
    def receive_data(self, data: _Buffer) -> None:
        """Add bytes received from the transport.

        Empty `data` means that nothing was received, not that the transport
        ended: HTTP/2 and HTTP/3 deliver empty DATA frames. Call `events()`
        after each call, since unparsed input only accumulates.

        This never raises for what the peer sent. Input after the `Close`
        event or after `receive_eof()` is discarded.
        """
    def receive_eof(self) -> None:
        """Report that the transport delivered its last byte: TCP EOF, an
        HTTP/2 END_STREAM or RST_STREAM, an HTTP/3 FIN or reset.

        The state becomes `State.CLOSED`. The events of the input already
        received still come; unless they end with a `Close`, `Close(1006)`
        follows.
        """
    def events(self) -> Iterator[_Event]:
        """Iterate over the events of the input received so far, in order.

        Each step parses just enough input for the next event, so stop
        iterating to leave the rest for later. The iterator ends when more
        input is needed and once the `Close` event has been returned.
        """
    def send_text(self, data: str, *, fin: bool = True) -> None:
        """Send a text message.

        With `fin=False` this sends the next fragment of a message, which
        the call with `fin=True` ends. Control frames may be sent in between,
        other messages may not.

        Raises:
            LocalProtocolError: The connection is not open, or a fragmented
                binary message is being sent.
        """
    def send_binary(self, data: _Buffer, *, fin: bool = True) -> None:
        """Send a binary message.

        With `fin=False` this sends the next fragment of a message, which
        the call with `fin=True` ends. Control frames may be sent in between,
        other messages may not.

        Raises:
            LocalProtocolError: The connection is not open, or a fragmented
                text message is being sent.
        """
    def send_ping(self, data: _Buffer = b"") -> None:
        """Send a Ping. The peer answers with a Pong carrying the same data.

        Raises:
            LocalProtocolError: The connection is not open, or `data` is
                longer than 125 bytes.
        """
    def send_pong(self, data: _Buffer = b"") -> None:
        """Send an unsolicited Pong, a one-way heartbeat. Pings are answered
        without it.

        Raises:
            LocalProtocolError: The connection is not open, or `data` is
                longer than 125 bytes.
        """
    def close(self, code: int = 1000, reason: str = "") -> None:
        """Start the closing handshake by sending a Close frame.

        The state becomes `State.CLOSING`. Messages the peer sent before its
        own Close frame are still delivered. Once a Close frame was sent or
        the connection is over, this does nothing.

        Args:
            code: 1000 to 1003, 1007 to 1014, or 3000 to 4999. 1005, the
                code that stands for "no code", sends a Close frame without
                one, which the peer also reports as 1005.
            reason: At most 123 bytes of UTF-8, and empty with 1005.

        Raises:
            LocalProtocolError: The code or the reason is not allowed.
        """
    def data_to_send(self) -> bytes:
        """Take the bytes to write to the transport, in order. Empty when
        there is nothing to write."""
    @property
    def state(self) -> State:
        """Where the connection is in its life."""
