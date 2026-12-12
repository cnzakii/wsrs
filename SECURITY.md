# Security Policy

## Supported Versions

Security fixes are provided for the latest released version of wsrs. Reports
that affect the current `main` branch are also accepted, including issues not
yet present in a release. Older releases are not maintained separately.

## Scope

wsrs is a protocol engine without network I/O. Report a vulnerability when
peer input makes wsrs crash, panic or loop; take memory beyond a documented
limit, for example through a decompression bomb, a fragment flood or a Ping
flood; deliver data that does not match the frames received, such as invalid
UTF-8 as text or bytes from outside a message; or accept an opening handshake
that RFC 6455 requires it to reject. Masking keys that a peer could predict
are in scope too.

wsrs bounds each received message and its fragment count with its configured
limits, checks them as compressed data is inflated, and answers a Ping flood
with a bounded number of Pongs. Callers own HTTP parsing, `Origin` checks,
timeouts and heartbeats, read back-pressure, connection and concurrency
limits, TLS, and application policy.

## Reporting a Vulnerability

Please report suspected vulnerabilities through
[GitHub private vulnerability reporting ↗](https://github.com/cnzakii/wsrs/security/advisories/new).

Do not open a public issue or pull request for a suspected vulnerability.

Include the affected version, a minimal reproducer, and the potential impact.
Please allow reasonable time for investigation and a fix before public
disclosure.
