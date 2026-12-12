# WebSocket fuzzing

The targets use the public Rust API and separate four properties:

- `wsrs_receive`: arbitrary peer bytes never panic. States only move forward,
  exactly one `Close` event ends the connection and nothing follows it, and
  the output is Pongs that echo received Pings, then at most one Close frame
  that matches the event.
- `wsrs_split`: where the transport cuts the input, an EOF before the first
  poll and `partial_messages` do not change the messages, the frames sent or
  the final state.
- `wsrs_roundtrip`: what one role sends (fragments, control frames in
  between, every permessage-deflate setting) the other role receives as sent,
  and it accepts the replies; calls the API refuses leave no trace.
- `wsrs_handshake`: arbitrary header fields never panic `server_handshake`
  or `ClientOffer::verify`, and what they produce is well formed. A wsrs
  client and a wsrs server always agree on the extension parameters, and
  connections built from them understand each other.

CI runs a deterministic budget for every target, with a fixed `-seed`, the
checked-in seeds of `fuzz/seeds/<target>` and the token dictionary
`fuzz/wsrs.dict`:

```console
make fuzz
```

New inputs go to the untracked `fuzz/corpus/<target>`. When the CI job fails,
it uploads `fuzz/artifacts` as the `fuzz-artifacts` artifact; reproduce a
crash with `cargo +nightly fuzz run <target> <artifact file>`.

Give a target a longer time budget when changing the parser:

```console
cargo +nightly fuzz run wsrs_split fuzz/corpus/wsrs_split fuzz/seeds/wsrs_split \
  -- -dict=fuzz/wsrs.dict -max_total_time=600
```

A seed file is the exact input of its target:

- `wsrs_receive`, `wsrs_split`: a control byte, then wire bytes. In the
  control byte `0x80` selects small limits, `0x40` the client role, `0x20`
  permessage-deflate, `0x10` partial messages; the low four bits set the
  size of the reads.
- `wsrs_roundtrip`: a flags byte (`0x20` permessage-deflate, `0x10` partial
  messages, low four bits the compression level), a byte of deflate
  parameters, then operations of an opcode byte, a length byte and a payload.
- `wsrs_handshake`: a control byte, two bytes of window bits, then header
  lines.

Convert a confirmed minimized crash into the smallest deterministic
regression test.
