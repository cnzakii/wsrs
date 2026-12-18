# Releasing

This applies only to maintainers preparing and publishing a release.

## Versions

wsrs publishes final releases as `X.Y.Z`: increment `X` for incompatible
public changes after 1.0, `Y` for backward-compatible functionality (and,
before 1.0, intentional incompatible changes), and `Z` for fixes for bugs,
security issues, installation and packaging failures, or faults in published
artifacts. Documentation, tests, CI, and internal tooling changes do not by
themselves trigger a release.

The Rust crate and the Python package share the version in `Cargo.toml`
under `[workspace.package]`. The minimum Rust version is `rust-version` in
the same file; when changing it, update the minimum-Rust job in
`.github/workflows/ci.yml` and the Rust version in
[CONTRIBUTING.md](CONTRIBUTING.md#development-setup).

## Prepare

Release from `main`, in a release pull request that:

1. sets the workspace version and updates `Cargo.lock`;
2. refreshes the README benchmark results with `compare.py --readme`, as
   [CONTRIBUTING.md](CONTRIBUTING.md#benchmarks) describes;
3. moves the `## [Unreleased]` changelog entries under a
   `## [X.Y.Z] - YYYY-MM-DD` section, with the release's UTC date, and keeps
   an empty `## [Unreleased]` section for later changes.

That changelog section opens the GitHub release notes, above the list of
pull requests, so write it for users; preview them with:

```console
python3 .github/scripts/release_notes.py X.Y.Z
```

The **Release** workflow (`.github/workflows/release.yml`) runs on pull
requests that change the build or the version, and builds and tests every
wheel and the source distribution without publishing.

## Publish

Tag the merge commit on `main` only after its required checks have passed on
`main` and no release-blocking issue is known:

```console
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

The tag run stops unless the tag matches the version, is on `main`, and has
a changelog section. It runs `make check`, builds and tests every wheel,
then, after approval of the `release` environment, publishes the wheels and
source distribution to PyPI and the crate to crates.io through Trusted
Publishing, so no token is stored, and creates the GitHub release. Renaming
the workflow file or the environment breaks publishing until both registries
are updated. Afterwards, verify the PyPI files and installation, the crate on
crates.io and docs.rs, and the GitHub release.

Wheels are built for 64-bit CPython on Linux (manylinux and musllinux),
macOS and Windows, each on x86_64 and Arm64: an abi3 wheel for CPython 3.11
and later, a free-threaded 3.14t wheel, and an abi3t wheel for 3.15 and later
on both builds. 32-bit (i686, win32) wheels are not built.

## Recovering a Partial Release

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
