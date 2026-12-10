# wsrs Repository Guidance

## Product Boundary

- `wsrs` is a Sans-I/O WebSocket protocol library (RFC 6455, RFC 7692
  permessage-deflate) with a Rust core, the `wsrs` crate, and a Python
  package, a PyO3 binding over that crate.
- The core owns framing, masking, message assembly, UTF-8 validation, the
  closing handshake, compression and the header-level parts of the opening
  handshake (accept key, subprotocol and extension negotiation).
- HTTP parsing, sockets, TLS, async runtimes, timers, heartbeats, clients and
  servers stay outside. Callers pass received bytes in and send what comes
  out, over an HTTP/1.1 Upgrade, an HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220)
  stream alike.
- RFCs and their errata are authority. websockets, wsproto, tungstenite,
  Go's gorilla and coder/websocket, Node's ws and uWebSockets are observed
  practice, evidence about interoperability rather than specification.

## Design Rules

- The Python API comes first; the Rust API stays idiomatic Rust.
- Dependencies point one way: the binding builds on the core, which depends
  neither on PyO3 nor on I/O, and the binding adds no protocol rules.
- Peer misbehaviour never raises from `receive_data`: the connection queues
  the right close frame and reports it as an event. Caller misuse raises at
  once and leaves the connection unchanged.
- Public API grows only for a caller who needs it, in both languages.

## Native Code Rules

- Both crates forbid `unsafe` code. Speed comes from safe code that the
  compiler vectorizes; profile before reaching for anything else.
- Python docstrings live in `crates/wsrs-python/python/wsrs/_core.pyi`.
- The extension runs without the GIL on free-threaded CPython. Event and value
  classes are `frozen`; enums return cached members so `is` works and reads
  allocate nothing.
- Binding changes must pass rustfmt and Clippy, compile, and run the Rust and
  Python tests.

## Working Rules

- Read the affected code, its callers, tests, exports and stubs before
  editing.
- A Python contract changes in its runtime code, exports, stub and tests
  together; a Rust contract in its code, rustdoc and tests.
- Report exactly which checks ran and their results. Never claim that a check
  passed without running it.
- Keep generated output, local environments and temporary reports out of the
  repository.
