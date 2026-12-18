# wsrs Agent Guide

This file is an entry point. [CONTRIBUTING.md](CONTRIBUTING.md) is the guide
for every change: read its Design, Native Code, Specifications, Tests, and
Pull Requests sections before editing, and its Benchmarks section before
optimizing. [RELEASING.md](RELEASING.md) covers releases.

`wsrs` is a Sans-I/O WebSocket protocol library (RFC 6455, RFC 7692):
`crates/wsrs` is the Rust core, `crates/wsrs-python` the PyO3 binding, with
the Python package and its `_core.pyi` stub under `python/wsrs`, its tests
and benchmarks. `fuzz/` holds the cargo-fuzz targets.

## Rules for agents

- Ask before adding public API or a dependency, changing protocol behavior,
  or making a substantial design change; bring the RFC section and what the
  implementations named in CONTRIBUTING.md do.
- Never loosen an assertion, delete a test, widen `test_differential.py`'s
  comparison, or lower a coverage floor to make a check pass.
- Iterate with `make test-rust` or `make test-python`, then run
  `make check`.
