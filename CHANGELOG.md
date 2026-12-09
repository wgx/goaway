# Changelog

## v0.2.0

- Add opt-in rolling detection of malformed request lines from verified clients.
- Record the protocol of the request that creates a ban, including scans shared across HTTP and Gemini.

## v0.1.0

- Add HTTP middleware and a protocol-independent API for Gemini.
- Support IPv4 and IPv6 CIDR rules, distinct missing-path tracking, and configurable malicious-path detection.
- Add separate escalation policies, cross-protocol bans, and bounded in-memory state.
- Use wall-clock deadlines for VM suspension and resumption, with deterministic tests.
- Add structured events, statistics, optional cleanup, and integration examples.
