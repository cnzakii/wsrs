# Contributing to wsrs

Bug fixes, tests, documentation, API feedback, performance improvements, and
changes that simplify the implementation are welcome. wsrs is a Sans-I/O
WebSocket protocol library; work outside that scope, such as HTTP parsing,
sockets, timers or heartbeats, is not accepted. Please open an issue before
adding public API, changing protocol behavior, or making a substantial design
change. Report vulnerabilities through
[the security policy ↗](https://github.com/cnzakii/wsrs/blob/main/SECURITY.md),
not a public issue. Participation is governed by the
[Code of Conduct ↗](https://github.com/cnzakii/wsrs/blob/main/CODE_OF_CONDUCT.md).

## Development Setup

You need Git, uv, Make, Rust 1.88 or newer installed with rustup, with its
`rustfmt` and `clippy` components, and a C compiler and linker supported by
Rust:

```console
git clone https://github.com/cnzakii/wsrs.git
cd wsrs
rustup component add rustfmt clippy
uv sync --locked
uv run --locked pre-commit install
```

`.python-version` sets the development interpreter. `make test-python` builds
the extension in release mode with maturin before it runs the Python tests.

## Checks

Run the same static checks as the pre-commit hook, then the tests and both
distribution formats:

```console
uv run --locked pre-commit run --all-files
make test-rust test-python stubtest
uv build --package wsrs
```

`make check` runs the hooks (`make lint`), both test suites and
`make stubtest`. To check
free-threaded support locally, select the interpreter explicitly, and use
`3.15t` the same way:

```console
uv sync --locked --python 3.14t
UV_PYTHON=3.14t make test-python
```

Two more checks need tools of their own:

- `make fuzz` runs every fuzz target for a fixed budget; it needs nightly
  Rust and `cargo install cargo-fuzz`. See
  [fuzz/README.md ↗](https://github.com/cnzakii/wsrs/blob/main/fuzz/README.md).
- `make autobahn` runs the Autobahn|TestSuite in Docker against a wsrs echo
  server and a wsrs echo client, each once with whole messages and once with
  partial ones. It fails unless every case ends OK or INFORMATIONAL; the
  reports land in
  `crates/wsrs-python/tests/autobahn-reports`. It is `pytest -m autobahn`; a
  plain `pytest` leaves these tests out.

CI runs all of these and adds what a laptop cannot: the tests on every
supported Python (CPython 3.11 through 3.15, free-threaded 3.14t and 3.15t)
on Linux x86_64, and on the development interpreter on Linux, macOS and
Windows, each on x86_64 and Arm64, in Alpine for the musllinux wheels, the
Rust tests on stable and on the minimum supported Rust version, coverage
floors for Rust and Python, and a wheel rebuilt from the sdist. Changes to
the build or the version also build and test every release wheel.

The coverage floors, `fail_under` in `pyproject.toml` for the Python package
and `--fail-under-lines` in the Makefile's `coverage` target for Rust, are
95%. Aim for 100%: a line left uncovered should be one no test can reach.
Codecov fails a pull request that lowers the total by more than one point
from its base, or whose changed lines are less than 95% covered.

Add or update tests for observable behavior changes. Keep public exports,
type stubs, documentation and native behavior synchronized.

## Documentation

The Python docstrings live in the type stub
`crates/wsrs-python/python/wsrs/_core.pyi`, because the compiled extension
carries signatures only. The Rust API is documented by the crate's rustdoc on
docs.rs, with `crates/wsrs/README.md` as its front page and doctest. The
top-level `README.md` is the PyPI page; its examples must run as written.

## Code Conventions

### Protocol Decisions

Decide protocol behavior from the specifications: RFC 6455 for the protocol,
RFC 7692 for permessage-deflate, RFC 8441 and RFC 9220 for WebSocket over
HTTP/2 and HTTP/3, with their errata, and the IANA WebSocket registries for
close codes, subprotocols and extensions. wsrs exists to talk to other
implementations, so interoperability weighs as much as the letter of the
RFC. Implementations are evidence about interoperability, never authority:
compare websockets and wsproto (Python), tungstenite (Rust), gorilla and
coder/websocket (Go), ws (Node.js) and uWebSockets (C++).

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

### Boundaries

- Protocol state, framing, compression and the header-level handshake live
  in the Rust core, which depends neither on PyO3 nor on I/O. The Python
  layer converts inputs, outputs, and errors into natural Python and adds no
  protocol rules of its own.
- Validate once, where data enters: arguments of public methods and bytes
  received from the peer. Inside, trust validated values; do not add checks
  that restate types.
- Offer one way to do each thing. Before 1.0, an incorrect design is replaced
  directly, without compatibility aliases or shims.
- Prefer the standard library and existing dependencies. Add a dependency
  only for a current need.
- Both crates forbid `unsafe` code. Speed comes from safe code the compiler
  vectorizes; profile before reaching for anything else, and measure a change
  that claims to be faster.

### Naming and Errors

- Public names follow each language's conventions and describe WebSocket
  behavior, not implementation mechanics.
- A peer that breaks the protocol never makes a method raise: the connection
  queues the right Close frame and reports it as a `Close` event with the
  code it sent.
- `LocalProtocolError` means the caller asked for something the protocol or
  the current state forbids. It is raised at once and leaves the connection
  unchanged. `InvalidRequest` and `InvalidResponse` reject an opening
  handshake; all three derive from `ProtocolError`. A message names the rule
  that was broken, so the caller can act on it.

### Native Code

- The extension runs without the GIL on free-threaded CPython. Event and
  value classes are `frozen`; enums return cached members so `is` works and
  reads allocate nothing.
- A Python contract changes in its runtime code, exports, stub and tests
  together; a Rust contract in its code, rustdoc and tests.

### Style

- Ruff formats and lints Python, ty checks types, and rustfmt and Clippy
  check Rust; the pre-commit hooks run them all. mypy is not a type checker
  here: it only provides stubtest, which `make stubtest` runs against a fresh
  build to compare `_core.pyi` with the extension's runtime signatures. A name
  the stub leaves out on purpose goes in
  `crates/wsrs-python/stubtest-allowlist.txt` with the reason.
- PyO3 renders a default that is not a plain literal, such as `Int(6)`, as
  `...`, so such a parameter carries a `text_signature` that spells the
  default as the stub does. Keep the Rust default, the `text_signature` and
  the stub in step; stubtest checks only the last two.
- Separate the logical steps of a function with a single blank line.
- Comments state what the code does, or why when the code cannot show it.
  They do not discuss alternatives or history. Docstrings state the
  contract: what a method returns, raises and owns.
- History and before/after comparisons go in CHANGELOG.md, commits and pull
  requests, not in the README, docstrings or comments. A changelog entry is
  a line or two per user-visible change.

## Tests

A test states one claim about a contract and fails when that claim breaks.

### What to Test

- Start from a contract the code owns: a public docstring, an RFC
  requirement the library is responsible for, a lifecycle promise, or an
  error the caller can act on.
- Name the plausible wrong implementation the test would catch; if no
  realistic bug fails it, do not write it.
- Take edge cases from the input domain and the defined states: length and
  limit boundaries, every connection state, arbitrary transport
  segmentation, and what real peers send. A bug another WebSocket library has
  had is a good source; cite its report in the test.
- Match the evidence to the claim: focused tests for behavior,
  interoperability and differential tests for real peers, Autobahn for the
  protocol as a whole, and fuzzing for hostile input and state exploration.

### Tests Never Justify Defensive Code

Do not add guards, `isinstance` checks or fallback branches to the
implementation so that a test passes with an impossible input.

### How to Write a Test

- Name the test as its claim, such as
  `a_message_that_arrives_with_the_close_can_be_answered`.
- Put a test where its claim comes from:
  - `crates/wsrs/tests/conformance.rs` for an RFC requirement on frames,
    messages, closing or compression, with a comment citing the section;
  - `crates/wsrs/tests/protocol.rs` for engine behavior: segmentation,
    partial messages, limits, the order of what is sent, the end of input;
  - `crates/wsrs/tests/handshake.rs` for the opening handshake, with the
    RFC section likewise;
  - `crates/wsrs-python/tests/test_connection.py` and `test_handshake.py`
    for the Python API and its conversions; a protocol rule is tested again
    in Python only where the binding could break it;
  - `test_differential.py` for bytes that must mean the same to wsrs,
    websockets and wsproto, and `test_interop.py` for whole exchanges with
    them;
  - `test_readme.py` for the README's Python examples: each runs and
    prints what the README shows, and the echo loop works over a socket;
  - `test_autobahn.py` for the Autobahn|TestSuite, which `make autobahn`
    runs;
  - `fuzz/` for properties that must hold on any input.
- A bug another library has had goes where its rule is tested; the test is
  named after the rule and a comment cites the report.
- Separate arrange, act and assert with single blank lines, and assert the
  whole observable result with equality where possible, such as the complete
  list of events or the wire bytes sent.
- Use `pytest.raises` with the specific exception and a `match` on the part
  the caller relies on, and `pytest.mark.parametrize` with readable ids for
  one rule over many inputs.
- Feed received bytes both whole and one byte at a time when framing is
  involved; transport boundaries carry no protocol meaning.
- `test_differential.py` feeds the same bytes to wsrs, websockets and wsproto
  and requires them to agree; every legitimate difference is listed in its
  tables with the RFC section, so add a row, never loosen the comparison.
- Warnings are errors. For a contract whose failure is costly, such as
  framing or limits, break the code once by hand and confirm that a test
  fails.

## Benchmarks

CodSpeed measures the benchmarks in
`crates/wsrs-python/benchmarks/test_codspeed.py`, the wsrs side of the
published scenarios, on every pull request and reports changes against
`main`. Run them locally with:

```console
uv run --locked --group benchmark pytest crates/wsrs-python/benchmarks/test_codspeed.py --codspeed
```

The comparison the README publishes,
`crates/wsrs-python/benchmarks/compare.py`, runs wsrs against websockets
and wsproto: a client and a server of one library joined in memory, so the
numbers are protocol work on one core, without sockets or an event loop. It
measures echoed messages per second with their latency, bulk transfer and
memory per idle connection, timed with pyperf; its module docstring lists
the terms the libraries are held to and the sources the scenarios follow.

`compare.py --readme` writes the README's tables and environment line
between `<!-- benchmark:start -->` and `<!-- benchmark:end -->`; never edit
them by hand. Measure a committed checkout on an otherwise idle machine, with
the extension built in release mode:

```console
uv sync --locked --group benchmark
uv --directory crates/wsrs-python run --no-sync maturin develop --release
uv run --no-sync python crates/wsrs-python/benchmarks/compare.py --readme
```

`crates/wsrs-python/benchmarks/environment.py` records the environment with
the results: the CPU model, the operating system and architecture, the Python
version and implementation and whether it is free-threaded, the measured
libraries' versions and the date. It never records host or user names, paths,
the interpreter's location or the kernel release, and `--readme` refuses a
partial run.

On Linux, run `uv run --no-sync python -m pyperf system tune` first, and read
pyperf's warnings before publishing. `--quick`, `--stack` and `--only` give
fast, partial runs while iterating. Refresh the results for each release, and
include before and after measurements in a pull request that claims a
performance change.

## Releases

wsrs publishes final releases as `X.Y.Z`: increment `X` for incompatible
public changes after 1.0, `Y` for backward-compatible functionality (and,
before 1.0, intentional incompatible changes), and `Z` for fixes for bugs,
security issues, installation and packaging failures, or faults in published
artifacts. Documentation, tests, CI, and internal tooling changes do not by
themselves trigger a release.

The Rust crate and the Python package share the version in `Cargo.toml`
under `[workspace.package]`; every release updates it and `Cargo.lock`. Its
CHANGELOG section, headed `## [X.Y.Z] - YYYY-MM-DD` with the release's UTC
date, opens the GitHub release notes, above the list of
pull requests, so write it for users;
`python3 .github/scripts/release_notes.py X.Y.Z` prints the notes as they
will appear, and the release stops before publishing if the section is
missing. Release pull requests build and test every wheel and the source
distribution without publishing. Tag the merge commit on `main` only after
the required checks have passed and no release-blocking issue is known; the
release stops if the tag is not on `main`:

```console
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

The tag runs `make check`, builds and tests every wheel, then, after approval
of the `release` environment, publishes the wheels and source distribution to
PyPI and the crate to crates.io through Trusted Publishing, and creates the
GitHub release. Afterwards, verify the PyPI files and installation, the crate
on crates.io and docs.rs, and the GitHub release.

Wheels are built for 64-bit CPython on Linux (manylinux and musllinux),
macOS and Windows, each on x86_64 and Arm64: an abi3 wheel for CPython 3.11
and later, a free-threaded 3.14t wheel, and an abi3t wheel for 3.15 and later
on both builds. 32-bit (i686, win32) wheels are not built.

### Recovering a Partial Release

Registry files are immutable. If a release fails after either PyPI or
crates.io accepts the version:

1. Keep the original tag and artifacts. Do not rebuild or replace files under
   the same version.
2. Use **Re-run failed jobs** on the original GitHub Actions run, not **Re-run
   all jobs**, so a successful publish job is not repeated. The CLI equivalent
   is `gh run rerun RUN_ID --failed`.
3. If both registries contain the version but the GitHub release is missing,
   re-run the `github-release` job, which writes its notes from the
   changelog.
4. If a registry contains an incomplete or incorrect release, yank it where
   supported and publish a new version. Never reuse an uploaded filename.

By contributing, you agree that your contribution is licensed under the
project's
[MIT License ↗](https://github.com/cnzakii/wsrs/blob/main/LICENSE).
