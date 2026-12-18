<h1 align="center">wsrs</h1>

<p align="center">
  <strong>A fast, typed <a href="https://sans-io.readthedocs.io/">Sans-I/O</a> WebSocket engine with a Rust core and Python API.</strong>
</p>

<p align="center">
  <a href="https://github.com/cnzakii/wsrs/actions/workflows/ci.yml"><img src="https://github.com/cnzakii/wsrs/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://codecov.io/gh/cnzakii/wsrs"><img src="https://codecov.io/gh/cnzakii/wsrs/graph/badge.svg" alt="codecov"></a>
  <a href="https://codspeed.io/cnzakii/wsrs"><img src="https://img.shields.io/endpoint?url=https://codspeed.io/badge.json" alt="CodSpeed"></a>
  <a href="https://pypi.org/project/wsrs/"><img src="https://img.shields.io/pypi/v/wsrs.svg" alt="PyPI"></a>
  <a href="https://crates.io/crates/wsrs"><img src="https://img.shields.io/crates/v/wsrs.svg" alt="Crates.io"></a>
  <a href="https://docs.rs/wsrs"><img src="https://docs.rs/wsrs/badge.svg" alt="docs.rs"></a>
  <a href="https://github.com/cnzakii/wsrs/blob/main/crates/wsrs-python/pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%20to%203.15-3776AB?logo=python&amp;logoColor=white" alt="Python 3.11–3.15"></a>
  <a href="https://github.com/cnzakii/wsrs/blob/main/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.88%2B-000000?logo=rust&amp;logoColor=white" alt="Rust 1.88+"></a>
  <a href="https://github.com/cnzakii/wsrs/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

Build WebSocket clients, servers, and proxies on the transport and runtime you
already use. `wsrs` turns received bytes into typed events and your calls
into bytes to send; your code decides how and when those bytes move.

> `wsrs` is currently alpha software. Its public API may change before the
> first stable release.

## Why wsrs

- **Fast.** `wsrs` echoes 3–9× as many messages per second as
  [websockets][websockets] and 5–19× as many as [wsproto][wsproto] in the
  [measured scenarios](#performance).
- **Conformant.** It passes every case of the
  [Autobahn|TestSuite][autobahn], the conformance suite for WebSocket
  implementations, as a server and as a client, compression included. A
  peer that breaks the protocol never makes a call raise: the connection
  sends the matching Close frame and reports it as an event.
- **Python-native and typed.** Immutable events with readable `repr()`,
  `match` support, Python exceptions, and precise stubs for editors and type
  checkers.
- **Fits any transport.** `wsrs` never opens sockets or starts an event
  loop, and the same connection runs over an HTTP/1.1 Upgrade, an HTTP/2
  stream ([RFC 8441][rfc8441]) or an HTTP/3 stream ([RFC 9220][rfc9220]),
  with `asyncio`, threads, Trio, or in-memory tests.

## Installation

```console
python -m pip install wsrs
```

Or add it to a [uv](https://docs.astral.sh/uv/) project:

```console
uv add wsrs
```

`wsrs` supports CPython 3.11 through 3.15, including free-threaded 3.14t
and 3.15t. Wheels are published for Linux (glibc and musl), macOS, and
Windows.

The protocol core is also a Rust crate with its own [API docs][rust-api]:

```console
cargo add wsrs
```

## Example

A client and a server complete the opening handshake and exchange one
message in memory. A real program sends the handshake headers with its HTTP
library, writes each returned `bytes` object to its socket, and passes the
bytes it reads to `receive_data()`.

```python
import wsrs

offer = wsrs.client_handshake(subprotocols=["chat"], deflate=wsrs.Deflate())
accepted = wsrs.server_handshake(
    offer.headers, subprotocols=["chat"], deflate=wsrs.Deflate()
)
verified = offer.verify(101, accepted.headers)

client = wsrs.Connection(wsrs.Role.CLIENT, deflate=verified.deflate)
server = wsrs.Connection(wsrs.Role.SERVER, deflate=accepted.deflate)

client.send_text("Hello!")
client.close()
server.receive_data(client.data_to_send())
for event in server.events():
    print(event)

client.receive_data(server.data_to_send())
for event in client.events():
    print(event)
print(server.state, client.state)
```

```text
Text(data='Hello!', finished=True)
Close(code=1000, reason='')
Close(code=1000, reason='')
State.CLOSED State.CLOSING
```

The server answers the Close frame by itself and is done once it writes that
answer; the client waits in `CLOSING` until the server closes the transport,
which it reports with `receive_eof()`.

## Usage

### Running a connection

After the opening handshake, one loop drives a connection in either role:
pass what the transport delivers to `receive_data()`, or call
`receive_eof()` once it ends; handle `events()`; write `data_to_send()`.
This echo handler runs on `asyncio` streams:

```python
import asyncio

import wsrs


async def echo(
    connection: wsrs.Connection,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    while connection.state is not wsrs.State.CLOSED:
        data = await reader.read(65536)
        if data:
            connection.receive_data(data)
        else:
            connection.receive_eof()
        for event in connection.events():
            match event:
                case wsrs.Text(data=text):
                    connection.send_text(text)
                case wsrs.Binary(data=payload):
                    connection.send_binary(payload)
        writer.write(connection.data_to_send())
        await writer.drain()
    writer.close()
```

The connection answers Pings and the peer's Close frame by itself. The loop
ends at `State.CLOSED`: a server reaches it when the closing handshake
completes, a client when the server then closes the transport, so give a
client's reads a timeout. Heartbeats are `send_ping()` calls on your own
timer.

### Accepting a handshake

`wsrs` reads and writes header lists; your HTTP library parses the request
and sends the response. Over HTTP/2 or HTTP/3, pass
`extended_connect=True` and answer 200 instead of 101.

```python
def accept(
    request_headers: list[tuple[bytes, bytes]],
) -> tuple[int, list[tuple[bytes, bytes]], wsrs.Connection | None]:
    """The response status and headers, and the connection to run."""
    try:
        accepted = wsrs.server_handshake(
            request_headers, subprotocols=["chat"], deflate=wsrs.Deflate()
        )
    except wsrs.InvalidRequest as error:
        return error.status, error.headers, None
    connection = wsrs.Connection(wsrs.Role.SERVER, deflate=accepted.deflate)
    return 101, accepted.headers, connection


status, headers, _ = accept([(b"host", b"example.com")])
print(status, headers)
```

```text
426 [(b'upgrade', b'websocket'), (b'connection', b'Upgrade')]
```

A client sends `client_handshake().headers` with its request and passes the
response to `ClientOffer.verify()`, which raises `InvalidResponse` if the
server did not accept; then close the transport.

### Errors and limits

- Calling a method the protocol does not allow, such as sending after
  `close()`, raises `LocalProtocolError` at once and leaves the connection
  unchanged.
- A peer that breaks the protocol never makes a call raise. The connection
  queues the matching Close frame, becomes `State.CLOSED`, and reports a
  `Close` event with the code it sent: 1002 for a protocol error, 1007 for
  invalid UTF-8, 1009 for a message over a limit.
- `max_message_size` (1 MiB, counted after decompression) and
  `max_fragments` (16384) limit each received message; `None` lifts a
  limit.
- `partial_messages=True` delivers each message piece by piece as it
  arrives: `Text` and `Binary` events with `finished=False` until the last
  piece.

## What wsrs handles

Each `Connection` is one endpoint of a WebSocket connection ([RFC
6455][rfc6455]), in the client or server role: framing and masking,
fragmented messages delivered whole or piece by piece, UTF-8 validation,
answering Pings, the closing handshake, and permessage-deflate ([RFC
7692][rfc7692]). The opening handshake works on header lists: it computes
`Sec-WebSocket-Accept` and negotiates the subprotocol and the extension.
Messages have size and fragment limits, also enforced while decompressing.

Your application owns HTTP, sockets, TLS, `Origin` checks, timeouts, and
heartbeats. Calls are synchronous and never block on I/O. Drive each
`Connection` from one thread or task at a time; separate connections can run
in parallel, including on free-threaded CPython.

The Python API is documented in its [type stub][python-api], the Rust API on
[docs.rs][rust-api].

## Performance

[`crates/wsrs-python/benchmarks/compare.py`][benchmark-script] runs a client
and a server of the same library in memory on one core, so the numbers are
what the protocol work costs, without sockets, TLS, or an event loop. The
scenarios follow the performance cases of the Autobahn|TestSuite: messages
echoed one at a time and 100 at once, and 1 MiB messages each way. Timing
follows pyperf's guidance. Each table compares one dimension; the last
columns are how many times better wsrs does, or the named library where
it does better.

<!-- benchmark:start -->

**Messages per second** (higher is better)

|  | wsrs | websockets | wsproto | vs websockets | vs wsproto |
|---|---:|---:|---:|---:|---:|
| echo, 16 B text | 796,101 | 172,589 | 82,215 | 4.6× | 9.7× |
| echo, 1 KiB text | 631,023 | 147,436 | 63,028 | 4.3× | 10.0× |
| echo, 1 KiB text, compressed | 202,869 | 65,819 | 41,354 | 3.1× | 4.9× |
| echo, 16 B text, 100 at once | 1,942,273 | 219,956 | 100,308 | 8.8× | 19.4× |

**Bulk transfer, Gbit/s** (higher is better)

|  | wsrs | websockets | wsproto | vs websockets | vs wsproto |
|---|---:|---:|---:|---:|---:|
| 1 MiB binary, client to server | 70.1 | 61.0 | 4.76 | 1.1× | 14.7× |
| 1 MiB binary, server to client | 85.4 | 110 | 39.2 | websockets 1.3× | 2.2× |
| 1 MiB text, client to server | 56.2 | 50.7 | 4.61 | 1.1× | 12.2× |

<details>
<summary>Echo latency and memory</summary>

**Echo latency, µs** (lower is better)

|  | wsrs | websockets | wsproto | vs websockets | vs wsproto |
|---|---:|---:|---:|---:|---:|
| P50, echo, 16 B text | 1.29 | 5.71 | 11.8 | 4.4× | 9.1× |
| P99, echo, 16 B text | 1.54 | 5.96 | 12.1 | 3.9× | 7.9× |
| P50, echo, 1 KiB text | 1.58 | 6.83 | 15.5 | 4.3× | 9.8× |
| P99, echo, 1 KiB text | 1.83 | 7.13 | 16.0 | 3.9× | 8.7× |
| P50, echo, 1 KiB text, compressed | 4.75 | 13.9 | 22.8 | 2.9× | 4.8× |
| P99, echo, 1 KiB text, compressed | 11.7 | 49.6 | 59.1 | 4.2× | 5.0× |

**Memory per idle connection, KiB** (lower is better)

|  | wsrs | websockets | wsproto | vs websockets | vs wsproto |
|---|---:|---:|---:|---:|---:|
| WebSocket | 0.956 | 1.38 | 1.89 | 1.4× | 2.0× |

</details>

_Environment: wsrs 0.1.0 · websockets 17.4 · wsproto 1.3.2 · CPython 3.13.12 · Apple M4 · Darwin arm64 · 2026-12-09_

<!-- benchmark:end -->

These are protocol-layer measurements. End-to-end gains depend on how much of
your program's time goes to WebSocket processing rather than sockets, TLS,
and application work.

## Related projects

[h11r](https://github.com/cnzakii/h11r) (HTTP/1.1), [ngh2](https://github.com/cnzakii/ngh2) (HTTP/2) and
[ngquic](https://github.com/cnzakii/ngquic) (QUIC and HTTP/3) are the Sans-I/O
protocol libraries for Python in this family that `wsrs` runs over.

## Contributing

See [CONTRIBUTING.md][contributing-guide] for development and testing, and
[RELEASING.md][releasing-guide] for releases.

## License

MIT

[autobahn]: https://github.com/crossbario/autobahn-testsuite
[benchmark-script]: https://github.com/cnzakii/wsrs/blob/main/crates/wsrs-python/benchmarks/compare.py
[contributing-guide]: https://github.com/cnzakii/wsrs/blob/main/CONTRIBUTING.md
[releasing-guide]: https://github.com/cnzakii/wsrs/blob/main/RELEASING.md
[python-api]: https://github.com/cnzakii/wsrs/blob/main/crates/wsrs-python/python/wsrs/_core.pyi
[rfc6455]: https://www.rfc-editor.org/rfc/rfc6455
[rfc7692]: https://www.rfc-editor.org/rfc/rfc7692
[rfc8441]: https://www.rfc-editor.org/rfc/rfc8441
[rfc9220]: https://www.rfc-editor.org/rfc/rfc9220
[rust-api]: https://docs.rs/wsrs
[websockets]: https://websockets.readthedocs.io/
[wsproto]: https://python-hyper.github.io/wsproto/
