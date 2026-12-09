# GoAway implementation checklist

#### Chunk 1 — Project foundation

- [x] Inspect the repository and existing files.
- [x] Create `SPEC.md`.
- [x] Create `TODO.md`.
- [x] Initialise the Go module.
- [x] Establish the public package API.
- [x] Implement configuration and sensible defaults.
- [x] Implement configuration validation.
- [x] Establish injectable clock support for deterministic testing.
- [x] Create initial README.
- [x] Run tests.
- [x] Centralise wall-clock time and define clock adjustment behaviour.

#### Chunk 2 — IP identity and static blocking

- [x] Implement IPv4 and IPv6 parsing.
- [x] Normalise IPv4-mapped IPv6 addresses.
- [x] Implement static CIDR blocklists.
- [x] Implement optional trusted-IP allowlists.
- [x] Implement injectable client-IP resolution.
- [x] Test CIDR matching and invalid configurations.
- [x] Test spoofed or invalid client-IP scenarios.
- [x] Run tests.

#### Chunk 3 — Distinct missing-path detection

- [x] Implement rolling-window tracking.
- [x] Implement distinct-path counting.
- [x] Implement query-string exclusion.
- [x] Implement default excluded paths.
- [x] Implement configurable additional and replacement exclusions.
- [x] Implement separate HTTP and Gemini tracking.
- [x] Test repeated broken bookmarks.
- [x] Test rolling-window boundaries.
- [x] Test legitimate browser behaviour.
- [x] Run tests.
- [x] Test 14 missing paths followed by a two-minute or 30-second suspension and another missing path.

#### Chunk 4 — Dynamic bans

- [x] Implement temporary IP bans.
- [x] Implement ban expiry.
- [x] Implement escalating ban durations.
- [x] Implement offence history retention.
- [x] Implement shared bans across protocols.
- [x] Ensure blocked requests do not extend bans.
- [x] Test all ban lifecycle scenarios.
- [x] Run tests.
- [x] Test 10-minute and 24-hour bans across suspension.
- [x] Test retained and expired offence history across suspension.
- [x] Test forward and backward wall-clock adjustments and nonnegative remaining durations.

#### Chunk 5 — Known exploit detection

- [x] Implement conservative built-in exploit rules.
- [x] Implement configurable exploit rules and profiles.
- [x] Implement immediate rejection of known exploit requests.
- [x] Implement distinct exploit-path tracking.
- [x] Implement separate exploit-related ban escalation.
- [x] Test interactions with general missing-path detection.
- [x] Test legitimate paths against exploit rules.
- [x] Run tests.
- [x] Apply wall-clock expiration to exploit observations and offence history.

#### Chunk 6 — HTTP middleware

- [x] Implement standard `net/http` middleware.
- [x] Implement early rejection of blocked clients.
- [x] Implement response status observation.
- [x] Preserve relevant `http.ResponseWriter` capabilities.
- [x] Implement empty 403 responses.
- [x] Implement empty 429 responses with `Retry-After`.
- [x] Test middleware compatibility.
- [x] Test concurrent requests.
- [x] Run tests.
- [x] Verify Retry-After uses the remaining duration after suspension.

#### Chunk 7 — Gemini integration API

- [x] Implement protocol-independent request evaluation.
- [x] Support Gemini status 51 observations.
- [x] Support Gemini exploit detection.
- [x] Support status 44 temporary rejection.
- [x] Support immediate connection closure for confirmed malicious clients.
- [x] Create Gemini integration example.
- [x] Test cross-protocol behaviour.
- [x] Run tests.

#### Chunk 8 — Memory management and concurrency

- [x] Implement bounded tracking structures.
- [x] Implement bounded ban and offence histories.
- [x] Implement stale-entry cleanup.
- [x] Implement capacity exhaustion behaviour.
- [x] Implement lifecycle and shutdown handling.
- [x] Review locking and concurrency.
- [x] Test high-cardinality client traffic.
- [x] Run race-detector tests.
- [x] Verify expiry with background cleanup disabled.
- [x] Verify GoAway generates no external network or keepalive traffic.

#### Chunk 9 — Logging and statistics

- [x] Implement structured security events.
- [x] Implement configurable logging callbacks.
- [x] Implement aggregate rejection counters.
- [x] Implement statistics snapshots.
- [x] Ensure repeated blocked requests do not produce excessive logs.
- [x] Test logging and statistics.
- [x] Run tests.

#### Chunk 10 — Performance and security review

- [x] Benchmark successful requests.
- [x] Benchmark exploit detection.
- [x] Benchmark already-banned requests.
- [x] Review memory allocation.
- [x] Review denial-of-service risks within GoAway itself.
- [x] Review client-IP trust boundaries.
- [x] Review false-positive risks.
- [x] Run the complete test suite.
- [x] Run race-detector tests.
- [x] Run `go vet`.

#### Chunk 11 — Documentation and release readiness

- [x] Complete README.
- [x] Complete configuration documentation.
- [x] Complete HTTP integration examples.
- [x] Complete Gemini integration examples.
- [x] Document Fly.io integration.
- [x] Document limitations.
- [x] Document private module installation if applicable.
- [x] Prepare initial changelog.
- [x] Review every item in `SPEC.md`.
- [x] Verify that `TODO.md` accurately reflects implementation status.
- [x] Prepare the repository for a v0.1.0 release.
- [x] Document suspension, resumption, restart and OS wall-clock limitations.

#### Chunk 12 — Consumer integration

This chunk requires access to the consuming applications' repositories. Do not fabricate or assume access to them.

- [x] Inspect Gemlogger.
- [x] Inspect Gemstash.
- [x] Identify existing security logic.
- [x] Identify appropriate HTTP integration points.
- [x] Identify appropriate Gemini integration points.
- [x] Configure trusted client-IP resolution.
- [x] Migrate existing exploit rules without losing protection.
- [x] Integrate GoAway into Gemlogger.
- [x] Integrate GoAway into Gemstash.
- [x] Run consumer application tests.
- [x] Document integration changes.

If the consuming repositories are unavailable, leave Chunk 12 unchecked and provide integration instructions instead. This must not prevent completion of the standalone library.

## Crawler regression, malformed Gemini requests and Gemlogger export

- [x] Review both consumers, GoAway tracking and Gemlogger's retained log.
- [x] Stage 1. Exercise GET and HEAD exclusions, successful crawling, missing scans and exploit detection.
- [x] Stage 2 library. Verify malformed-request defaults, rolling window, shared limits, trusted IPs and expiry.
- [x] Stage 2. Enable the policy in Gemlogger and verify the Gemini burst and rejection behavior.
- [x] Stage 3. Serialize the triggering protocol in Gemlogger security logs.
- [x] Stage 3 library. Verify HTTP, Gemini, shared exploit tracking and unknown protocol.
- [x] Stage 4. Export retained records by time range, report coverage and configure bounded capacity.
- [x] Stage 5. Document changes and run full suites, race suites and vet in GoAway and Gemlogger.
- [x] Verify HTTP 403/429, Gemini 44 and connection closure, event callbacks and idle operation with background cleanup off.
- [x] Publish the GoAway dependency and verify Gemlogger with the released module.
- [x] Verify all Gemstash source packages against v0.2.0 using a temporary module file.

The old 4 MiB per-segment cap could lose part of a busy day. Gemlogger now defaults to 16 MiB per segment and reports when the requested start predates available records. Live peak-day volume still needs to be measured after rollout.

## Decisions and outstanding work

- GoAway requires Go 1.26. The inspected Gemlogger module declares Go 1.26.0 and Gemstash declares Go 1.27.4.
- Absolute wall-clock deadlines and lazy expiry are authoritative. Observed time cannot move backwards within a guard. The README describes the trade-off during clock corrections and temporary guest-clock inaccuracy.
- The default uses bounded opportunistic cleanup. Optional background cleanup only sweeps in-memory tables. Its test traps standard outbound HTTP and DNS activity, and a source audit verified that the production code opens no sockets or sends requests.
- The complete suite, repeated tests, benchmarks, race detector, gofmt and go vet passed on Windows amd64. The race run used a checksum-verified temporary LLVM-MinGW compiler. A Linux amd64 build passed with cgo disabled.
- GoAway uses the MIT licence. The first public module version is v0.1.0.
- Both consumers initially integrated v0.1.0. Staging verified that public requests traverse the
  trusted proxy and private peers cannot reach the application listeners.
  Production smoke checks passed for both consumers after deployment.
