# GoAway — project and implementation specification

## 1. Your assignment

Build a standalone, reusable Go security library called **GoAway**.

Repository and module name:

```text
github.com/wgx/goaway
```

Package name:

```text
goaway
```

Tagline:

**Tell those nasty bots to go away.**

GoAway provides lightweight application-level protection against automated vulnerability scanners, malicious requests and abusive clients.

Its initial consumers will be two existing Go applications:

- Gemlogger
- Gemstash

Both are hosted on Fly.io and support HTTP and/or the Gemini protocol.

However, GoAway must be an independent, general-purpose, potentially open-source Go library. It must not contain application-specific dependencies or be architecturally coupled to Gemlogger, Gemstash, Fly.io or Gemini.

It is a library that can be imported into existing applications, not a standalone server, microservice or reverse proxy.

---

## 2. Implementation process — important

Do not attempt to implement the entire project in one unstructured pass.

Work through the implementation in discrete, sequential chunks.

Before writing implementation code, create a `TODO.md` file in the repository containing the implementation checklist below.

For each chunk:

1. Review the relevant requirements in this specification.
2. Implement the functionality.
3. Write the corresponding tests.
4. Run the tests.
5. Fix any failures.
6. Review the implementation for security, simplicity and correctness.
7. Update `TODO.md`, marking completed tasks with checked Markdown checkboxes.
8. Record any outstanding issues or architectural decisions.
9. Proceed to the next chunk.

Do not mark a task as complete merely because code has been written. It must have been tested and verified.

Keep `TODO.md` updated throughout development, not just at the end.

If work is interrupted or the context window is exhausted, a subsequent Codex session should be able to read `TODO.md`, inspect the repository and resume development without repeating completed work.

Also create a `SPEC.md` containing this specification, so the original requirements remain available throughout development.

Work autonomously through the chunks where possible. Do not pause for confirmation after each chunk unless there is a significant unresolved architectural decision or blocker.

Do not silently omit requirements. Record any deviations from the specification and explain the reasons.

### Implementation checklist

#### Chunk 1 — Project foundation

- [ ] Inspect the repository and existing files.
- [ ] Create `SPEC.md`.
- [ ] Create `TODO.md`.
- [ ] Initialise the Go module.
- [ ] Establish the public package API.
- [ ] Implement configuration and sensible defaults.
- [ ] Implement configuration validation.
- [ ] Establish injectable clock support for deterministic testing.
- [ ] Create initial README.
- [ ] Run tests.

#### Chunk 2 — IP identity and static blocking

- [ ] Implement IPv4 and IPv6 parsing.
- [ ] Normalise IPv4-mapped IPv6 addresses.
- [ ] Implement static CIDR blocklists.
- [ ] Implement optional trusted-IP allowlists.
- [ ] Implement injectable client-IP resolution.
- [ ] Test CIDR matching and invalid configurations.
- [ ] Test spoofed or invalid client-IP scenarios.
- [ ] Run tests.

#### Chunk 3 — Distinct missing-path detection

- [ ] Implement rolling-window tracking.
- [ ] Implement distinct-path counting.
- [ ] Implement query-string exclusion.
- [ ] Implement default excluded paths.
- [ ] Implement configurable additional and replacement exclusions.
- [ ] Implement separate HTTP and Gemini tracking.
- [ ] Test repeated broken bookmarks.
- [ ] Test rolling-window boundaries.
- [ ] Test legitimate browser behaviour.
- [ ] Run tests.

#### Chunk 4 — Dynamic bans

- [ ] Implement temporary IP bans.
- [ ] Implement ban expiry.
- [ ] Implement escalating ban durations.
- [ ] Implement offence history retention.
- [ ] Implement shared bans across protocols.
- [ ] Ensure blocked requests do not extend bans.
- [ ] Test all ban lifecycle scenarios.
- [ ] Run tests.

#### Chunk 5 — Known exploit detection

- [ ] Implement conservative built-in exploit rules.
- [ ] Implement configurable exploit rules and profiles.
- [ ] Implement immediate rejection of known exploit requests.
- [ ] Implement distinct exploit-path tracking.
- [ ] Implement separate exploit-related ban escalation.
- [ ] Test interactions with general missing-path detection.
- [ ] Test legitimate paths against exploit rules.
- [ ] Run tests.

#### Chunk 6 — HTTP middleware

- [ ] Implement standard `net/http` middleware.
- [ ] Implement early rejection of blocked clients.
- [ ] Implement response status observation.
- [ ] Preserve relevant `http.ResponseWriter` capabilities.
- [ ] Implement empty 403 responses.
- [ ] Implement empty 429 responses with `Retry-After`.
- [ ] Test middleware compatibility.
- [ ] Test concurrent requests.
- [ ] Run tests.

#### Chunk 7 — Gemini integration API

- [ ] Implement protocol-independent request evaluation.
- [ ] Support Gemini status 51 observations.
- [ ] Support Gemini exploit detection.
- [ ] Support status 44 temporary rejection.
- [ ] Support immediate connection closure for confirmed malicious clients.
- [ ] Create Gemini integration example.
- [ ] Test cross-protocol behaviour.
- [ ] Run tests.

#### Chunk 8 — Memory management and concurrency

- [ ] Implement bounded tracking structures.
- [ ] Implement bounded ban and offence histories.
- [ ] Implement stale-entry cleanup.
- [ ] Implement capacity exhaustion behaviour.
- [ ] Implement lifecycle and shutdown handling.
- [ ] Review locking and concurrency.
- [ ] Test high-cardinality client traffic.
- [ ] Run race-detector tests.

#### Chunk 9 — Logging and statistics

- [ ] Implement structured security events.
- [ ] Implement configurable logging callbacks.
- [ ] Implement aggregate rejection counters.
- [ ] Implement statistics snapshots.
- [ ] Ensure repeated blocked requests do not produce excessive logs.
- [ ] Test logging and statistics.
- [ ] Run tests.

#### Chunk 10 — Performance and security review

- [ ] Benchmark successful requests.
- [ ] Benchmark exploit detection.
- [ ] Benchmark already-banned requests.
- [ ] Review memory allocation.
- [ ] Review denial-of-service risks within GoAway itself.
- [ ] Review client-IP trust boundaries.
- [ ] Review false-positive risks.
- [ ] Run the complete test suite.
- [ ] Run race-detector tests.
- [ ] Run `go vet`.

#### Chunk 11 — Documentation and release readiness

- [ ] Complete README.
- [ ] Complete configuration documentation.
- [ ] Complete HTTP integration examples.
- [ ] Complete Gemini integration examples.
- [ ] Document Fly.io integration.
- [ ] Document limitations.
- [ ] Document private module installation if applicable.
- [ ] Prepare initial changelog.
- [ ] Review every item in `SPEC.md`.
- [ ] Verify that `TODO.md` accurately reflects implementation status.
- [ ] Prepare the repository for a v0.1.0 release.

#### Chunk 12 — Consumer integration

This chunk requires access to the consuming applications' repositories. Do not fabricate or assume access to them.

- [ ] Inspect Gemlogger.
- [ ] Inspect Gemstash.
- [ ] Identify existing security logic.
- [ ] Identify appropriate HTTP integration points.
- [ ] Identify appropriate Gemini integration points.
- [ ] Configure trusted client-IP resolution.
- [ ] Migrate existing exploit rules without losing protection.
- [ ] Integrate GoAway into Gemlogger.
- [ ] Integrate GoAway into Gemstash.
- [ ] Run consumer application tests.
- [ ] Document integration changes.

If the consuming repositories are unavailable, leave Chunk 12 unchecked and provide integration instructions instead. This must not prevent completion of the standalone library.

---

## 3. Design principles

GoAway must be:

- Reusable across unrelated Go applications.
- Easy to import and configure.
- Useful with its default configuration.
- Dependency-free, using only the Go standard library.
- Lightweight in CPU and memory consumption.
- Safe for concurrent use by multiple goroutines.
- Protocol-independent at its core.
- Conservative about banning legitimate visitors.
- Configurable without requiring consumers to understand its internals.
- Small enough to be understood and maintained easily.

Avoid unnecessary abstractions and framework-specific dependencies.

Do not require Redis, an external database, a third-party service or a separate running process.

The ideal HTTP integration should look approximately like this:

```go
import "github.com/wgx/goaway"

guard, err := goaway.New(goaway.DefaultConfig())
if err != nil {
    log.Fatal(err)
}

defer guard.Close()

handler = guard.Middleware(handler)
```

The exact public API may differ, but it must remain comparably simple.

---

## 4. Background and threat model

Gemlogger has experienced repeated automated vulnerability scans involving hundreds of HTTP requests in very short periods.

One incident on 5 December 2026 involved approximately 617 requests in 37 seconds from one IP address.

The requests probed for nonexistent files, backup archives, database dumps and other potential vulnerabilities.

Gemlogger already has exploit-path detection logic that rejects recognised malicious requests with HTTP 403 responses.

However, attackers can continue sending hundreds or thousands of requests after individual requests have been rejected.

GoAway should recognise this behaviour, automatically ban the offending IP and reject subsequent requests before invoking normal application logic.

A simple counter of HTTP 404 responses is insufficient because legitimate users may:

- Repeatedly reload a broken bookmark.
- Visit a page containing broken links.
- Use browsers that automatically request missing favicons.
- Use browsers that request missing Apple touch icons.
- Use legitimate crawlers and feed readers.

GoAway must therefore count **distinct missing paths within a rolling time window**, rather than merely counting unsuccessful requests.

---

## 5. Request-processing architecture

The intended processing order is:

```text
Incoming request
       |
       v
Resolve trusted client IP
       |
       v
Check static CIDR blocklist
       |
       v
Check active dynamic bans
       |
       v
Check known exploit paths
       |
       v
Execute normal application handler
       |
       v
Observe response status
       |
       v
Update missing-path tracking
       |
       v
Create temporary ban if necessary
```

Static blocks, existing bans and recognised exploit requests must be handled before expensive application operations such as:

- Database queries
- Authentication
- Session lookups
- Template rendering
- Content retrieval
- Disk access

Ordinary missing-path detection necessarily occurs after the application has established that a resource does not exist.

The goal is to minimise the work performed for malicious clients.

---

## 6. Default configuration

### General missing-path detection

| Setting | Default |
|---|---|
| Distinct missing paths | 15 |
| Rolling window | 60 seconds |
| First ban | 10 minutes |
| Second ban | 1 hour |
| Third and subsequent bans | 24 hours |
| Offence history retention | 30 days after ban expiry |

### Known exploit detection

| Setting | Default |
|---|---|
| Distinct exploit paths | 3 |
| Rolling window | 60 seconds |
| First ban | 24 hours |
| Second ban | 7 days |
| Third and subsequent bans | 30 days |
| Offence history retention | 30 days after ban expiry |

All values must be configurable.

These are starting defaults informed by the Gemlogger traffic analysis, not universally optimal thresholds for every possible application.

Do not implement a blanket requests-per-second limit in the initial version.

The primary detection mechanism should be suspicious behaviour rather than traffic volume alone.

---

## 7. Static IP and CIDR blocking

Support both IPv4 and IPv6 using Go's standard `net/netip` package.

Example:

```go
cfg.BlockedCIDRs = []string{
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
}
```

These sample ranges are reserved for documentation.

They are application configuration, not universal GoAway defaults.

Requirements:

- Static blocklist must be empty by default.
- Support `/32` IPv4 addresses.
- Support `/128` IPv6 addresses.
- Support arbitrary valid CIDR prefixes.
- Parse and validate prefixes during initialisation.
- Do not parse configured CIDRs on every request.
- Normalise IPv4-mapped IPv6 addresses.
- Return useful errors for invalid configuration.
- Support an optional explicit trusted-IP/CIDR allowlist.
- Document precedence when an address appears in both lists.
- Make static rejection inexpensive.

Do not perform reverse DNS, ASN or WHOIS lookups in the request-processing path.

Do not embed third-party threat intelligence or hard-coded hosting provider blocklists in the library.

---

## 8. Distinct missing-path detection

An IP requesting 15 distinct nonexistent paths within any rolling 60-second period should receive a temporary ban.

### Repeated requests

These requests contribute only one distinct missing path:

```text
GET /broken-bookmark → 404
GET /broken-bookmark → 404
GET /broken-bookmark → 404
```

Even 100 reloads of the same broken bookmark must not independently cause a ban.

These requests contribute three distinct missing paths:

```text
GET /missing-page-1 → 404
GET /missing-page-2 → 404
GET /missing-page-3 → 404
```

### Path identity

- Ignore URL query strings.
- Ignore URL fragments.
- Use the parsed URL path.
- Preserve path case unless explicitly configured otherwise.
- Treat identical paths across different hostnames within the same application as one distinct path by default.
- Avoid aggressive path normalisation that could change routing semantics.
- Keep security-oriented exploit matching separate from ordinary path identity.

For example, these all represent the same missing path:

```text
/missing-page
/missing-page?foo=1
/missing-page?foo=2
/missing-page?cachebust=12345
```

### Rolling window

Implement a genuine rolling window, not a counter that resets at fixed one-minute intervals.

Track the most recent observation time of each distinct missing path.

When the same path is observed again, refresh its observation time without increasing the distinct-path count.

Expired observations must no longer contribute towards the threshold.

Trigger the ban when the number of distinct paths reaches the threshold, not when it exceeds it.

### Successful requests

Successful requests must not reset the missing-path counter.

Scanners may intersperse successful requests with unsuccessful ones.

Successful requests must not contribute towards the counter either.

### When the threshold is reached

- Create a temporary ban.
- Clear the relevant tracking state.
- Record a security event.
- Reject subsequent requests.

The request that triggered the ban may retain its original 404 response. Do not attempt to rewrite an already committed HTTP response.

---

## 9. Default path exclusions

Include a built-in exclusion list for commonly requested browser, operating system and crawler assets.

The following missing paths must not contribute towards general missing-path detection:

```text
/favicon.ico
/favicon.png
/favicon.svg
/favicon.txt
/apple-touch-icon.png
/apple-touch-icon-precomposed.png
/robots.txt
/sitemap.xml
/sitemap_index.xml
/sitemap-index.xml
/manifest.json
/manifest.webmanifest
/site.webmanifest
```

Also support narrowly defined patterns for automatically requested Apple touch icon variants, such as:

```text
/apple-touch-icon-120x120.png
/apple-touch-icon-152x152.png
/apple-touch-icon-180x180.png
/apple-touch-icon-180x180-precomposed.png
```

Requirements:

- Default exclusions must work without consumer configuration.
- Support additional exact-path exclusions.
- Support replacing or removing built-in exclusions.
- Support narrowly scoped exclusion patterns where appropriate.
- Avoid broad exclusions covering entire file extensions.
- Do not exclude every PNG, ICO, XML, JSON or static asset request.

Exclusions affect missing-path accounting only.

An excluded path must not bypass:

- A static CIDR block.
- An active temporary ban.
- A recognised exploit rule.

---

## 10. Known exploit-path detection

Maintain a separate, higher-confidence detection mechanism for recognised exploit attempts.

Relevant categories include:

- WordPress vulnerability probes.
- PHP web shells.
- Exposed Git repositories.
- Sensitive environment files.
- Exposed configuration files.
- Database dumps.
- Sensitive backup archives.
- Known administrative vulnerability probes.

Gemlogger already contains exploit-path detection code. If that repository becomes available, inspect its existing implementation and migrate suitable reusable rules into GoAway.

If it is unavailable, implement conservative generic rules and provide a configurable mechanism for adding the existing application rules later.

### Generic versus application-specific rules

GoAway must be safe to use on unrelated applications.

Do not assume that every PHP endpoint, WordPress route, ZIP archive or administrative page is malicious on every server.

Provide conservative generic defaults and configurable rule profiles.

For example, Gemlogger and Gemstash do not use PHP. They may therefore enable a stricter profile rejecting all PHP requests.

An unrelated application that legitimately serves PHP paths must be able to use GoAway without those paths being automatically rejected.

### Exploit detection behaviour

The first recognised exploit attempt should be rejected immediately.

Three distinct recognised exploit paths within a rolling 60-second window should trigger an exploit-related ban.

Repeated attempts at the same exploit path should be rejected individually but should not inflate the distinct-path counter.

Recognised exploit requests may also contribute towards the general missing-path policy, despite returning HTTP 403 rather than HTTP 404.

Ordinary authentication and authorisation failures must never be interpreted as confirmed exploit attempts.

If one request triggers both detection policies, apply the stricter ban and emit one ban event.

Avoid double-counting requests between protocol adapters and the core engine.

---

## 11. Dynamic bans and escalation

Maintain separate offence histories for:

- General missing-path violations.
- Confirmed exploit-scanning episodes.

Escalation is based on separate qualifying episodes, not on the number of requests received during a ban.

For example:

```text
First general violation:  10 minutes
Second general violation: 1 hour
Third general violation:  24 hours
```

After a ban expires, the client is evaluated normally again.

A subsequent qualifying episode triggers the next escalation level.

Reset offence history after the configured retention period has elapsed following the previous ban's expiry.

Do not escalate indefinitely beyond the maximum configured duration.

### Requests during an active ban

Requests from an already-banned client must:

- Be rejected immediately.
- Not invoke normal application logic.
- Not extend the existing ban.
- Not increment the offence count.
- Not allocate new tracking records.
- Not generate individual security log entries.

The hot path for an already-banned client should be extremely inexpensive.

---

## 12. HTTP middleware

Provide standard Go `net/http` middleware.

Illustrative consumer API:

```go
cfg := goaway.DefaultConfig()

guard, err := goaway.New(cfg)
if err != nil {
    log.Fatal(err)
}

defer guard.Close()

protectedHandler := guard.Middleware(existingHandler)

http.ListenAndServe(":8080", protectedHandler)
```

GoAway must:

1. Resolve the client IP.
2. Check static and dynamic bans.
3. Evaluate exploit-path rules.
4. Reject immediately when necessary.
5. Otherwise invoke the existing application handler.
6. Observe the final response status.
7. Update relevant detection counters.

### Rejection behaviour

| Reason | Response |
|---|---|
| Static CIDR block | Empty HTTP 403 |
| Recognised exploit request | Empty HTTP 403 |
| Active exploit-related ban | Empty HTTP 403 |
| Active general missing-path ban | Empty HTTP 429 with Retry-After |

Return no response body for rejected HTTP requests.

For example:

```go
w.WriteHeader(http.StatusForbidden)
return
```

For a general temporary ban:

```go
w.Header().Set("Retry-After", remainingSeconds)
w.WriteHeader(http.StatusTooManyRequests)
return
```

Calculate `Retry-After` from the remaining ban duration, rounding up to a whole second.

### Why not silently drop HTTP requests?

GoAway operates at application level, often behind a reverse proxy such as Fly.io's proxy.

By the time a request reaches GoAway, the connection has already been established and much of the associated processing has occurred.

A minimal HTTP response is inexpensive, predictable and protocol-compliant.

Aborting HTTP connections may encourage automatic retries or cause the reverse proxy to generate upstream errors.

Do not use `panic(http.ErrAbortHandler)` as the default rejection mechanism.

Never deliberately hold a connection open without responding.

Do not implement tarpitting.

### ResponseWriter compatibility

If wrapping `http.ResponseWriter` to observe status codes:

- Correctly handle implicit HTTP 200 responses.
- Correctly handle repeated calls to `WriteHeader`.
- Correctly handle informational responses.
- Preserve relevant underlying response-writer capabilities.
- Support flushing, streaming and connection hijacking where supported by the underlying writer.
- Support unwrapping for `http.ResponseController`.
- Do not falsely advertise optional interfaces that the underlying writer does not support.
- Do not buffer complete response bodies.

Inspect and test compatibility carefully.

---

## 13. Gemini protocol support

GoAway's core engine must not depend on HTTP.

Gemini does not use HTTP middleware or HTTP response codes.

Provide a small protocol-independent public API allowing Gemini handlers to:

- Check whether a client IP is banned.
- Retrieve the reason for a rejection.
- Retrieve the remaining duration of a temporary ban.
- Evaluate a requested path against exploit rules.
- Record a missing-resource outcome.
- Record a confirmed exploit attempt.

The consumer should not need to recreate GoAway's internal detection logic.

### Gemini status mapping

Treat Gemini status 51 (Not Found) as equivalent to HTTP 404 for missing-path detection.

For general behavioural bans, use:

```text
44 600\r\n
```

The number represents the remaining ban duration in seconds.

For confirmed malicious clients and statically blocked IP addresses, prefer immediate connection closure, without sending a response.

Where the application architecture makes the actual client IP available before TLS negotiation, reject already-banned malicious clients before starting the TLS handshake.

For an individual recognised exploit request that has not yet triggered a ban, permit the consumer to close the connection or send an appropriate permanent-failure response.

GoAway should return the relevant decision to the consuming application rather than implementing or owning the Gemini listener itself.

### Counter separation

By default:

- Maintain separate general missing-path counters for HTTP and Gemini.
- Share confirmed exploit detection across protocols within one GoAway instance.
- Apply active bans across both protocols.

For example, a client banned for confirmed HTTP vulnerability scanning must not be able to bypass the ban by switching to Gemini.

Gemlogger and Gemstash may use the same library but will have separate instances and independent runtime state.

---

## 14. Client-IP resolution

Correct client identification is security-critical.

The portable HTTP default should use the connection's remote address.

Provide an injectable client-IP resolver so applications can integrate with trusted reverse proxies.

Do not blindly trust headers such as:

```text
X-Forwarded-For
X-Real-IP
Fly-Client-IP
```

Only use proxy-provided information when the application's deployment architecture establishes a trusted boundary.

For Fly.io deployments, inspect the existing application and its networking configuration to determine the correct source of the real client IP.

For Gemini, use the actual connection address or correctly configured trusted PROXY protocol handling.

Do not accidentally use a shared internal proxy address as the identity of every client.

If a valid client IP cannot be resolved:

- Handle the condition explicitly.
- Do not group all unidentified clients into a shared tracking bucket.
- Produce bounded diagnostic logging.
- Continue applying path-based exploit rejection where possible.

Support IPv4 and IPv6 consistently throughout the library.

---

## 15. Configuration API

Provide a `DefaultConfig()` function with useful defaults.

Consumers must be able to override individual settings.

Illustrative example:

```go
cfg := goaway.DefaultConfig()

cfg.BlockedCIDRs = []string{
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
}

cfg.NotFound.Threshold = 15
cfg.NotFound.Window = 60 * time.Second

cfg.Exploits.Threshold = 3
cfg.Exploits.Window = 60 * time.Second

cfg.AdditionalExcludedPaths = []string{
    "/custom-asset.png",
}

guard, err := goaway.New(cfg)
```

These field names are illustrative rather than mandatory.

Configuration must support:

- Static blocked CIDRs.
- Trusted-IP allowlists.
- General missing-path threshold.
- General missing-path rolling window.
- General ban escalation durations.
- Exploit threshold.
- Exploit rolling window.
- Exploit ban escalation durations.
- Offence history retention.
- Additional path exclusions.
- Replacement or removal of default exclusions.
- Additional exploit rules.
- Exploit rule profiles.
- Client-IP resolver.
- Logging callback.
- Memory limits.
- Cleanup interval.

Validate configuration during initialisation.

Disabling a feature should be explicit and not confused with accidentally supplying an omitted or zero-value setting.

Avoid mutable shared default configuration that can cause independent GoAway instances to interfere with one another.

---

## 16. Memory management and concurrency

GoAway must not itself become a denial-of-service vulnerability.

An attacker may deliberately send requests from many IPs or attempt to generate an enormous number of unique paths.

Use bounded, concurrency-safe in-memory data structures.

Requirements:

- Cap the number of tracked IP addresses.
- Cap tracked paths per client.
- Cap stored path identity sizes or use bounded representations.
- Cap active dynamic bans.
- Cap retained offence histories.
- Expire stale entries automatically.
- Prefer eviction of expired and inactive tracking records.
- Avoid evicting active bans unnecessarily.
- Define deterministic behaviour when configured limits are exhausted.
- Report capacity exhaustion through rate-limited events.
- Avoid creating a goroutine per request, client, path or ban.
- Avoid creating independent timers for every tracked entry.
- Avoid expensive operations under locks.
- Never hold a lock while running the consuming application's handler.
- Never hold a lock while invoking a consumer-provided logging callback.

Successful requests should not allocate tracking records unnecessarily.

Avoid unnecessary allocations when checking already-banned clients.

When multiple concurrent requests qualify for the same ban, ensure that only one ban episode is created.

If background cleanup is used, provide a lifecycle API such as `Close()` to stop it cleanly.

Use conservative default memory limits suitable for small applications running on resource-constrained virtual machines.

Document the actual limits selected and the estimated memory implications.

---

## 17. Logging and observability

GoAway must not generate one security log entry for every blocked request.

Log security-relevant state transitions instead.

Example:

```text
goaway: client banned
ip=192.0.2.247
reason=exploit_scan
distinct_paths=3
window=60s
duration=24h
offence=1
```

Maintain aggregate counters for rejected requests.

Example:

```text
goaway: traffic summary
static_blocks=217
dynamic_blocks=601
new_bans=1
active_bans=3
```

Provide structured events or a configurable callback allowing applications to integrate with their existing logging systems.

Do not depend on a particular logging framework.

Avoid retaining or logging query strings, credentials, authentication tokens or unnecessarily large request paths.

### Statistics

Provide a thread-safe statistics snapshot containing at least:

- Total evaluated requests.
- Static CIDR rejections.
- Dynamic ban rejections.
- Individual exploit rejections.
- General bans created.
- Exploit bans created.
- Active bans.
- Tracked clients.
- Excluded missing-path observations.
- Capacity exhaustion events.

It must be possible to retrieve these statistics without exposing internal mutable state.

Existing consumer access logging may still log rejected requests depending on middleware ordering.

Document how to integrate GoAway before expensive access logging where appropriate.

---

## 18. Persistence and Fly.io lifecycle

The initial version should use in-memory state and require no persistent storage.

Fly.io machines may suspend, restart or be replaced.

If the Go process terminates, its in-memory bans and offence histories will be lost.

Document this limitation clearly.

Design the ban representation so optional persistence can be added later without substantially changing the public API.

A future version may persist:

- Active bans.
- Ban expiry timestamps.
- Offence histories.

Do not persist individual rolling-window missing-path observations.

Do not introduce synchronous disk writes into request processing.

Persistence is not required for v0.1.0.

Separate GoAway instances must maintain independent state.

Importing GoAway into multiple applications or running multiple replicas of an application does not automatically share bans across those instances.

Distributed state synchronisation is outside the initial scope.

---

## 19. Suggested repository structure

```text
goaway/
├── go.mod
├── README.md
├── SPEC.md
├── TODO.md
├── CHANGELOG.md
├── config.go
├── guard.go
├── clientip.go
├── blocklist.go
├── tracker.go
├── bans.go
├── exclusions.go
├── exploits.go
├── middleware.go
├── stats.go
├── guard_test.go
├── tracker_test.go
├── bans_test.go
├── middleware_test.go
├── blocklist_test.go
├── exploits_test.go
└── examples/
    ├── http/
    │   └── main.go
    └── gemini/
        └── main.go
```

This is a suggested structure, not a mandatory architecture.

Prefer one straightforward public package.

Avoid excessive package fragmentation.

Check the Go versions used by the consuming applications where available before choosing the minimum supported Go version.

Do not overwrite an existing repository licence. If no licence exists, identify licensing as an outstanding owner decision before public release.

---

## 20. Testing requirements

Use Go's standard testing library.

Provide deterministic clock control so tests do not have to wait for real rolling windows or ban durations.

At minimum, cover these scenarios:

### Missing-path detection

- Same missing path requested 100 times: no ban.
- Same path with 100 different query strings: no ban.
- Fourteen distinct missing paths in 60 seconds: no ban.
- Fifteen distinct missing paths in 60 seconds: ban.
- Fifteen paths sufficiently spread across several minutes: no ban.
- Repeated missing favicon requests: no strikes.
- Repeated missing Apple touch icon requests: no strikes.
- Missing robots.txt and sitemap.xml requests: no strikes.
- Fourteen ordinary missing paths plus excluded paths: no ban.
- Successful request between missing paths: tracking retained.
- Exact rolling-window boundaries: correct behaviour.
- Repeated observations refresh path timestamps correctly.

### Exploit detection

- One recognised exploit request: immediate rejection, no ban yet.
- Three repeated requests for the same exploit path: individual rejection, no distinct-path ban.
- Three different recognised exploit paths within 60 seconds: exploit ban.
- Ordinary authentication-related 403s: no exploit strikes.
- Legitimate application paths: no false exploit matches.
- Excluded paths cannot bypass exploit rules.
- Simultaneous policy triggers produce one appropriate ban.

### Ban lifecycle

- Request during active ban: immediate rejection.
- Excluded path requested during active ban: still rejected.
- Repeated requests during ban: expiry unchanged.
- Repeated requests during ban: offence count unchanged.
- Ban expires: client allowed again.
- Subsequent qualifying episode: escalated duration.
- Maximum escalation duration respected.
- Offence retention expires: escalation resets.
- Concurrent qualifying requests: one ban episode.

### IP handling

- IPv4 CIDR matching.
- IPv6 CIDR matching.
- IPv4-mapped IPv6 normalisation.
- Invalid configuration rejection.
- Trusted-IP allowlist behaviour.
- Spoofed client-IP headers.
- Invalid or unresolved client identities.

### Protocol integration

- HTTP and Gemini missing-path counters remain separate.
- Confirmed exploit detection is shared across protocols.
- Active bans apply across protocols.
- Empty HTTP 403 responses.
- Empty HTTP 429 responses.
- Correct Retry-After calculation.
- Correct Gemini status 51 observation.
- Correct Gemini status 44 recommendation.
- Correct recommendation to close confirmed malicious connections.
- HTTP ResponseWriter compatibility.

### Resource management

- Concurrent requests from one IP.
- Concurrent requests from many IPs.
- Large numbers of tracked clients.
- Large numbers of unique paths.
- Extremely long paths.
- Memory capacity exhaustion.
- Expiry and cleanup.
- Clean shutdown.
- Logging callbacks do not cause deadlocks.
- Repeated rejected requests do not generate excessive logs.

### Verification commands

Run the following before declaring the implementation complete:

```bash
go test ./...
go test -race ./...
go vet ./...
go test -bench=. -benchmem ./...
```

Also verify that all source files are formatted with `gofmt`.

Include benchmarks for:

- Normal successful requests.
- Static CIDR matching.
- Missing-path tracking.
- Exploit detection.
- Already-banned requests.

Record meaningful benchmark results in the documentation without making unsupported performance claims.

---

## 21. Documentation

The README must explain:

- What GoAway does.
- Why it counts distinct missing paths.
- Why repeated broken bookmarks do not trigger bans.
- Installation.
- Minimal HTTP integration.
- Minimal Gemini integration.
- Default configuration.
- Configuration overrides.
- Static CIDR blocking.
- Default excluded paths.
- Exploit profiles.
- Trusted client-IP resolution.
- Logging.
- Statistics.
- Memory and performance considerations.
- Fly.io integration.
- Known limitations.

Use straightforward developer-oriented language.

Avoid exaggerated cybersecurity or marketing claims.

Make clear that GoAway is an application-level protection library, not a replacement for network-level firewalling or DDoS protection.

It cannot prevent:

- Incoming network connections.
- Consumption of inbound network bandwidth.
- Malicious traffic waking suspended Fly.io machines.
- Large-scale distributed attacks that overwhelm infrastructure before requests reach the application.

It can significantly reduce the amount of application work performed for recognised malicious traffic.

---

## 22. Integration with Gemlogger and Gemstash

Once the standalone module is implemented and verified, integrate it into the existing consumers where repository access permits.

For each application:

1. Inspect existing HTTP and Gemini handling.
2. Identify existing IP blocklists.
3. Identify existing exploit-path rules.
4. Identify existing client-IP resolution logic.
5. Identify the earliest appropriate integration points.
6. Configure GoAway.
7. Preserve existing security behaviour.
8. Remove redundant security code only after equivalent GoAway functionality has been verified.
9. Run the application's existing tests.
10. Document the changes.

The same GoAway instance should be used for HTTP and Gemini within each application process.

Use a tagged module release when ready:

```bash
go get github.com/wgx/goaway@v0.1.0
```

If the repository is private, configure private Go module access appropriately.

Do not embed GitHub credentials in source code, Dockerfiles, Docker images or logs.

During local development, a Go workspace or temporary local module replacement may be used.

Do not commit development-only local filesystem replacement paths.

Do not publish releases, push tags or modify unrelated repositories without the appropriate access and authorisation.

---

## 23. Initial scope restrictions

Do not overengineer the first release.

The following are deliberately outside v0.1.0 scope:

- Redis.
- External databases.
- Distributed ban synchronisation.
- Web administration dashboards.
- Machine learning.
- Third-party threat intelligence feeds.
- Automatic ASN blocking.
- Reverse DNS lookups.
- Standalone firewall services.
- General-purpose security rules languages.
- CAPTCHA challenges.
- Browser fingerprinting.
- Blanket traffic-volume rate limiting.
- Tarpitting.

Optional persistent bans are a sensible future enhancement but are not required for the initial implementation.

Maintain simplicity and reusability.

---

## 24. Definition of success

GoAway is complete when:

- A developer can import it into a new Go HTTP application in a few lines of code.
- Useful default protection works without extensive configuration.
- A legitimate visitor can repeatedly reload a broken bookmark without being banned.
- Automatically requested missing favicons, robots.txt, sitemaps and touch icons do not accumulate strikes.
- A scanner requesting hundreds of distinct missing paths is detected after 15 qualifying paths within 60 seconds.
- Recognised exploit attempts are rejected immediately.
- Three distinct exploit probes within 60 seconds trigger an exploit-related ban.
- Existing banned HTTP clients receive minimal empty responses.
- Confirmed malicious Gemini clients can be disconnected immediately.
- Subsequent requests from banned clients do not invoke application handlers.
- CPU and memory consumption remain bounded.
- The library is safe under concurrent access.
- All required tests pass.
- Documentation is complete.
- TODO.md accurately reflects completed and outstanding work.
- Gemlogger, Gemstash and unrelated future Go applications can reuse the same library without duplicating security logic.

At the end of implementation, provide a concise completion report containing:

- Implemented functionality.
- Public API summary.
- Test and race-detector results.
- Benchmark results.
- Outstanding TODO items.
- Known limitations.
- Any deviations from this specification.
- Minimal instructions for integrating GoAway into another application.

Begin with Chunk 1 and proceed sequentially.

---

## Specification addendum — VM suspension and resumption

All initial consuming applications run on Fly.io using aggressive Firecracker VM suspension and resumption. Machines typically suspend after approximately 30 seconds without traffic.

GoAway must work correctly in environments where the running process and its memory are preserved, but execution is suspended for an arbitrary period.

Add the following requirements to SPEC.md and incorporate the associated tasks into TODO.md.

### Timekeeping

- All ban durations, rolling detection windows and offence retention periods must represent elapsed real-world time, including time spent suspended.
- Store absolute wall-clock expiry timestamps rather than relying on countdown timers or monotonic elapsed time.
- When using Go's time.Time, explicitly strip monotonic clock readings where appropriate using time.Now().Round(0), or use Unix timestamps.
- Centralise timekeeping through the existing injectable clock abstraction.
- Handle forward and backward wall-clock adjustments defensively.
- Calculate Retry-After using the remaining actual ban duration.
- Never return negative remaining ban durations.

### Expiration and cleanup

- Check ban expiry at the point of request evaluation.
- Remove expired tracking observations before evaluating a rolling-window threshold.
- Correctness must not depend on a background cleanup goroutine having executed.
- Prefer lazy expiration and bounded, opportunistic cleanup.
- Background cleanup, if implemented, must be optional and must not perform external network activity or prevent application idling.
- Do not implement keepalive requests, heartbeats or other mechanisms that interfere with Fly.io autosuspension.

### State retention

- Preserve existing in-memory state naturally across VM suspension and resumption.
- Do not clear security state merely because the application has been inactive for an extended period.
- Expire individual records according to their configured absolute expiry timestamps.
- Document that full process restarts, deployments, machine replacement and failed snapshot restoration will still result in loss of in-memory state.
- Persistent storage remains outside the initial release scope.

### Portability

These requirements must not introduce a dependency on Fly.io, Firecracker or any platform-specific API.

GoAway must remain a portable, standard-library-only Go module.

Document the limitations of relying on the operating system's wall clock, including temporary clock inaccuracy immediately after VM resumption.

### Additional tests

- [ ] Create a 10-minute ban, simulate three hours of suspension, verify the ban has expired.
- [ ] Create a 24-hour ban, simulate one hour of suspension, verify approximately 23 hours remain.
- [ ] Record 14 distinct missing paths, simulate two minutes of suspension, request another missing path, verify no ban occurs.
- [ ] Record 14 distinct missing paths, simulate 30 seconds of suspension, request another missing path within the original 60-second window, verify a ban occurs.
- [ ] Verify offence history survives simulated suspension when still within its retention period.
- [ ] Verify expired offence history is discarded after extended suspension.
- [ ] Test forward and backward wall-clock adjustments.
- [ ] Verify expiry correctness with background cleanup disabled.
- [ ] Verify no external network activity or keepalive traffic is generated by GoAway.
- [ ] Document suspension, resumption and restart behaviour.

Use the injectable clock to simulate these scenarios deterministically. Do not require actual VM suspension during unit testing.

Continue with the existing implementation plan, incorporating these requirements into the appropriate chunks.
