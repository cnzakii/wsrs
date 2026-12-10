# wsrs

A Sans-I/O WebSocket protocol library (RFC 6455, RFC 7692). It does no I/O:
callers feed received bytes in, read events out, and write the bytes it
produces. The same connection runs over an HTTP/1.1 Upgrade, HTTP/2 (RFC 8441)
or HTTP/3 (RFC 9220) stream.

It covers framing, masking, message assembly, UTF-8 validation, the closing
handshake, permessage-deflate, and the parts of the opening handshake that
work on header lists. Parsing HTTP, sockets and timers are the caller's.

## Usage

The opening handshake takes and returns header lists; an HTTP library carries
them.

```rust
use wsrs::{Deflate, HandshakeOptions, client_handshake, server_handshake};

let mut options = HandshakeOptions::default();
options.deflate = Some(Deflate::default());

// Client: send these headers with a GET request.
let offer = client_handshake(&options)?;
// Server: answer 101 with `accepted.headers`, or with the status and headers
// of the `InvalidRequest` error.
let accepted = server_handshake(offer.headers(), &options)?;
// Client: check the response.
let verified = offer.verify(101, &accepted.headers)?;
assert_eq!(verified.deflate, accepted.deflate);
# Ok::<(), Box<dyn std::error::Error>>(())
```

A connection then turns received bytes into events and messages into bytes to
send. Pings are answered and the closing handshake is completed without the
caller; a peer that breaks the protocol is reported as a `Close` event with
the code that was sent to it.

```rust
use wsrs::{Config, Connection, Event, Role, State};

let mut client = Connection::new(Role::Client, Config::default());
let mut server = Connection::new(Role::Server, Config::default());

client.send_text("hello")?;
client.close(1000, "done")?;

// What a transport would carry.
let wire: Vec<u8> = client.data_to_send().collect();
server.receive_data(&wire);

while let Some(event) = server.next_event() {
    match event {
        Event::Text { data, .. } => assert_eq!(data, "hello"),
        Event::Binary { .. } | Event::Ping(_) | Event::Pong(_) => {}
        Event::Close { code, reason } => assert_eq!((code, reason), (1000, "done")),
    }
}
// The answering Close frame is queued; once it is written, a server closes
// the transport.
assert_eq!(server.state(), State::Closed);
assert!(!server.data_to_send().as_slice().is_empty());
# Ok::<(), wsrs::LocalProtocolError>(())
```
