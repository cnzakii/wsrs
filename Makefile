.DEFAULT_GOAL := check

# shortcut: rustc's bundled llvm-strip leaves __LINKEDIT misaligned, and macOS 27
# dyld refuses to load such a library built with the macOS 27 SDK; local builds
# skip stripping. Remove once stable Rust ships LLVM commit 18c1cbce.
export CARGO_PROFILE_RELEASE_STRIP := false

.PHONY: check lint test-rust develop test-python stubtest fuzz autobahn coverage

check: lint test-rust test-python stubtest

# The hooks in .pre-commit-config.yaml are the one definition of lint.
lint:
	uv run --locked pre-commit run --all-files

test-rust:
	cargo test --workspace --all-features --locked

# The targets below import the extension, so they build it first rather than
# trust whatever build is installed; make runs this once per invocation.
develop:
	uv sync --locked
	uv --directory crates/wsrs-python run --locked maturin develop --release

test-python: develop
	uv run --locked pytest

# stubtest checks _core.pyi against the extension's runtime signatures.
stubtest: develop
	uv run --locked python -m mypy.stubtest wsrs._core --allowlist crates/wsrs-python/stubtest-allowlist.txt

# A bounded, reproducible run of every fuzz target; fuzz/README.md has more.
fuzz:
	host="$$(rustc +nightly -vV | sed -n 's/^host: //p')"; \
	for target in wsrs_receive wsrs_split wsrs_roundtrip wsrs_handshake; do \
		mkdir -p "fuzz/corpus/$$target"; \
		cargo +nightly fuzz run --target "$$host" "$$target" "fuzz/corpus/$$target" "fuzz/seeds/$$target" -- -seed=1 -runs=100000 -max_len=4096 -dict=fuzz/wsrs.dict || exit 1; \
	done

# Autobahn|TestSuite against a wsrs echo server and a wsrs echo client; needs
# Docker. Fails unless every case passes; the reports are in
# crates/wsrs-python/tests/autobahn-reports.
autobahn: develop
	uv run --locked pytest -m autobahn

# Use one LLVM environment for Cargo tests and the PyO3 extension build so the
# Rust report includes both execution paths. Python's floor is fail_under in
# pyproject.toml.
coverage:
	set -e; \
	eval "$$(cargo llvm-cov show-env --sh)"; \
	cargo llvm-cov clean --workspace; \
	cargo test --workspace --all-features --locked; \
	uv --directory crates/wsrs-python run --locked maturin develop; \
	uv run --locked coverage run -m pytest; \
	uv run --locked coverage xml; \
	uv run --locked coverage report; \
	cargo llvm-cov report --fail-under-lines 95; \
	cargo llvm-cov report --lcov --output-path rust.lcov; \
	awk -F'[:,]' -f .github/scripts/drop-pymethods-lines.awk rust.lcov > rust.lcov.tmp; \
	mv rust.lcov.tmp rust.lcov
