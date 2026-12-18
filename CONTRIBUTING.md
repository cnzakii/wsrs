# Contributing to wsrs

Bug fixes, tests, documentation, API feedback, performance improvements, and
changes that simplify the implementation are welcome. Please open an issue
before adding public API or a dependency, changing protocol behavior, or
making a substantial design change. Report vulnerabilities through
[the security policy ↗](https://github.com/cnzakii/wsrs/blob/main/SECURITY.md),
not a public issue. Participation is governed by the
[Code of Conduct ↗](https://github.com/cnzakii/wsrs/blob/main/CODE_OF_CONDUCT.md).

## Development Setup

You need Git, uv, Make, Rust 1.88 or newer installed with rustup, and a C
compiler and linker supported by Rust:

```console
git clone https://github.com/cnzakii/wsrs.git
cd wsrs
rustup component add rustfmt clippy
uv sync --locked
uv run --locked pre-commit install
```

`.python-version` sets the development interpreter. Run what CI runs before
you push:

```console
make check
uv build --package wsrs
```

`make check` runs the pre-commit hooks (`make lint`), the Rust tests
(`make test-rust`), the Python tests (`make test-python`, which first builds
the extension in release mode) and `make stubtest`. To check free-threaded
support, select the interpreter explicitly, and use `3.15t` the same way:

```console
uv sync --locked --python 3.14t
UV_PYTHON=3.14t make test-python
```

Two more checks need tools of their own:

- `make fuzz` runs every fuzz target for a fixed budget; it needs nightly
  Rust and `cargo install cargo-fuzz`. See
  [fuzz/README.md ↗](https://github.com/cnzakii/wsrs/blob/main/fuzz/README.md).
- `make autobahn` runs the Autobahn|TestSuite in Docker against a wsrs echo
  server and a wsrs echo client, each with whole and with partial messages,
  and fails unless every case ends OK or INFORMATIONAL. It is
  `pytest -m autobahn`, which a plain `pytest` leaves out; the reports land in
  `crates/wsrs-python/tests/autobahn-reports`.

CI also runs the Python tests on every supported Python (CPython 3.11
through 3.15, free-threaded 3.14t and 3.15t) on Linux x86_64, and on the
development interpreter on Linux, macOS and Windows, each on x86_64 and
Arm64, and in Alpine for the musllinux wheels; the Rust tests on stable and
on the minimum Rust version; and the tests on a wheel built from the sdist.
The coverage floors, `fail_under` in `pyproject.toml` and
`--fail-under-lines` in the Makefile's `coverage` target, are 95%; Codecov
fails a pull request that lowers the total by more than one point or whose
changed lines are less than 95% covered. Aim for 100%: a line left uncovered
should be one no test can reach.

## Design

- wsrs is a Sans-I/O WebSocket protocol library: RFC 6455, and RFC 7692
  permessage-deflate. The Rust core, the `wsrs` crate, owns framing, masking,
  message assembly, UTF-8 validation, the closing handshake, compression and
  the header-level parts of the opening handshake (accept key, subprotocol
  and extension negotiation).
- HTTP parsing, sockets, TLS, async runtimes, timers, heartbeats, clients and
  servers stay outside and are not accepted. Callers pass received bytes in
  and send what comes out, over an HTTP/1.1 Upgrade, an HTTP/2 (RFC 8441) or
  HTTP/3 (RFC 9220) stream alike.
- The Python API comes first; the Rust API stays idiomatic Rust. Public API
  grows only for a caller who needs it, in both languages. Offer one way to
  do each thing; before 1.0, an incorrect design is replaced directly,
  without compatibility aliases or shims.
- Dependencies point one way: the Python package is a PyO3 binding over the
  core, which depends neither on PyO3 nor on I/O. The binding converts
  inputs, outputs, and errors into natural Python and adds no protocol rules.
- Validate once, where data enters: arguments of public methods and bytes
  received from the peer. Inside, trust validated values; do not add checks
  that restate types.
- Prefer the standard library and existing dependencies; add a dependency
  only for a current need.
- Public names follow each language's conventions and describe WebSocket
  behavior, not implementation mechanics.
- A peer that breaks the protocol never makes a method raise: the connection
  queues the right Close frame and reports it as a `Close` event with the
  code it sent. `LocalProtocolError` means the caller asked for something
  the protocol or the current state forbids; it is raised at once and leaves
  the connection unchanged. `InvalidRequest` and `InvalidResponse` reject an
  opening handshake; all three derive from `ProtocolError`. A message names
  the rule that was broken, so the caller can act on it.

## Native Code

- Both crates forbid `unsafe` code. Speed comes from safe code the compiler
  vectorizes; profile before reaching for anything else, and measure a
  change that claims to be faster.
- The extension runs without the GIL on free-threaded CPython. Event and
  value classes are `frozen`; enums return cached members so `is` works and
  reads allocate nothing.
- The Python docstrings live in the stub
  `crates/wsrs-python/python/wsrs/_core.pyi`, because the compiled extension
  carries signatures only. `make stubtest` (mypy's stubtest; mypy is not the
  type checker here, ty is) compares the stub with the runtime signatures. A
  name the stub leaves out on purpose goes in
  `crates/wsrs-python/stubtest-allowlist.txt` with the reason.
- PyO3 renders a default that is not a plain literal, such as `Int(6)`, as
  `...`, so such a parameter carries a `text_signature` that spells the
  default as the stub does. Keep the Rust default, the `text_signature` and
  the stub in step; stubtest checks only the last two.
- The Rust API is documented by rustdoc on docs.rs, with
  `crates/wsrs/README.md` as its front page and doctest. The top-level
  `README.md` is the PyPI page; its examples must run as written.
- Separate the logical steps of a function with a single blank line.
  Comments state what the code does, or why when the code cannot show it,
  not alternatives or history; docstrings state the contract: what a method
  returns, raises and owns.

## Specifications

Decide protocol behavior from RFC 6455, RFC 7692, RFC 8441 and RFC 9220, with
their errata, and the IANA WebSocket registries for close codes, subprotocols
and extensions. wsrs exists to talk to other implementations, so
interoperability weighs as much as the letter of the RFC. Implementations are
evidence about interoperability, never authority: compare websockets and
wsproto (Python), tungstenite (Rust), gorilla and coder/websocket (Go), ws
(Node.js) and uWebSockets (C++).

- Where following an RFC strictly does not hurt interoperability, follow it.
- Where a rule binds the sender and what a peer sends is still unambiguous,
  accept it if most implementations do, such as a payload length that is not
  minimally encoded. Never relax a rule that would let two endpoints
  disagree about where a frame or a message ends.
- Where an RFC leaves behavior open or optional, follow what most
  implementations do, such as answering each Ping by itself.
- Where they disagree, choose, and write down the survey and the reason
  beside the code or the test. Add an option only for a caller who needs
  both behaviors.

Cite the RFC section beside the code or test that implements a rule, and name
the implementations compared in the pull request.

## Tests

- A test states one claim about a contract the code owns (a public
  docstring, an RFC requirement, a lifecycle promise, or an error the caller
  can act on) and fails on a plausible wrong implementation; if no realistic
  bug fails it, do not write it. Never add guards, `isinstance` checks or
  fallbacks to the implementation so that a test passes with an impossible
  input.
- Take edge cases from the input domain and the defined states: length and
  limit boundaries, every connection state, arbitrary transport
  segmentation, and what real peers send. A bug another WebSocket library
  has had goes where its rule is tested, named after the rule, with a
  comment citing the report.
- Put a test where its claim comes from:
  - `crates/wsrs/tests/conformance.rs` for an RFC requirement on frames,
    messages, closing or compression, and `handshake.rs` for the opening
    handshake, each with a comment citing the section;
  - `crates/wsrs/tests/protocol.rs` for engine behavior: segmentation,
    partial messages, limits, the order of what is sent, the end of input;
  - `crates/wsrs-python/tests/test_connection.py` and `test_handshake.py`
    for the Python API and its conversions; a protocol rule is tested again
    in Python only where the binding could break it;
  - `test_differential.py` for bytes that must mean the same to wsrs,
    websockets and wsproto: every legitimate difference is a row in its
    tables with the RFC section, never a looser comparison; `test_interop.py`
    for whole exchanges with them;
  - `test_readme.py` for the README's Python examples, which print what the
    README shows, and its echo loop over a socket; `test_autobahn.py` for
    the Autobahn|TestSuite; `fuzz/` for properties that must hold on any
    input.
- Name the test as its claim, such as
  `a_message_that_arrives_with_the_close_can_be_answered`. Separate arrange,
  act and assert with single blank lines, and assert the whole observable
  result with equality where possible, such as the complete list of events
  or the wire bytes sent.
- Use `pytest.raises` with the specific exception and a `match` on the part
  the caller relies on, and `pytest.mark.parametrize` with readable ids for
  one rule over many inputs.
- Feed received bytes both whole and one byte at a time when framing is
  involved; transport boundaries carry no protocol meaning.
- For a contract whose failure is costly, such as framing or limits, break
  the code once by hand and confirm that a test fails.

## Benchmarks

CodSpeed measures `crates/wsrs-python/benchmarks/test_codspeed.py`, the wsrs
side of the published scenarios, on every pull request against `main`:

```console
uv run --locked --group benchmark pytest crates/wsrs-python/benchmarks/test_codspeed.py --codspeed
```

`crates/wsrs-python/benchmarks/compare.py` runs wsrs against websockets and
wsproto, a client and a server of one library joined in memory: protocol work
on one core, without sockets or an event loop. Its module docstring lists the
terms the libraries are held to and the sources the scenarios follow.
`--readme` writes the README's tables between `<!-- benchmark:start -->` and
`<!-- benchmark:end -->`; never edit them by hand. Measure a committed
checkout on an otherwise idle machine, with a release build:

```console
uv sync --locked --group benchmark
uv --directory crates/wsrs-python run --no-sync maturin develop --release
uv run --no-sync python crates/wsrs-python/benchmarks/compare.py --readme
```

On Linux, run `uv run --no-sync python -m pyperf system tune` first, and read
pyperf's warnings before publishing. `--quick`, `--stack` and `--only` give
fast, partial runs while iterating. `environment.py` records the environment
beside the results and never records host or user names, paths or the kernel
release. A pull request that claims a performance change includes before and
after measurements.

## Pull Requests

A pull request does one thing and fills in the pull request template. A
contract changes in one pull request: for Python, its runtime code, exports,
stub, tests, and the README and documentation where it shows; for Rust, its
code, rustdoc, tests and `crates/wsrs/README.md`; and an entry under
`## [Unreleased]` in CHANGELOG.md for a user-visible change, a line or two
each. History and before/after comparisons go in the changelog, commits and
pull requests, not in the README, docstrings or comments.

Releases are described in
[RELEASING.md ↗](https://github.com/cnzakii/wsrs/blob/main/RELEASING.md). By
contributing, you agree that your contribution is licensed under the
project's [MIT License ↗](https://github.com/cnzakii/wsrs/blob/main/LICENSE).
