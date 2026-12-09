# GoAway

**Tell those nasty bots to go away.**

GoAway is a standard-library-only Go library that rejects recognised malicious paths and temporarily bans clients that request many distinct missing resources. Reloading one broken bookmark refreshes a single observation. Missing browser assets such as favicons and touch icons are excluded by default.

## Installation

GoAway requires Go 1.26 or later. Add the module to your application:

```sh
go get github.com/wgx/goaway@v0.2.0
```

For development with adjacent local checkouts, create a temporary Go workspace that includes both modules. For access to a private repository, set `GOPRIVATE=github.com/wgx/goaway` in the build environment and configure Git authentication separately. Keep credentials out of module files, build logs and container images.

## HTTP

Create one guard per process. Wrap the application handler after trusted client-IP resolution and before expensive application work or access logging when rejected requests can be omitted from those logs. See the [tested HTTP example](examples/http/example_test.go).

```go
cfg := goaway.DefaultConfig()
guard, err := goaway.New(cfg)
if err != nil {
    log.Fatal(err)
}
defer guard.Close()

server := &http.Server{Addr: ":8080", Handler: guard.Middleware(existingHandler)}
err = server.ListenAndServe()
```

Static blocks, recognised malicious paths, exploit bans and malformed-request bans return an empty HTTP 403. Active missing-path bans return an empty HTTP 429 with `Retry-After` rounded up to the next whole second. The request that creates a missing-path ban keeps its HTTP 404.

## Gemini

Pass the verified client IP and parsed URL path to the same guard you use for HTTP. The application owns TLS, request parsing and writing the response. See the [tested Gemini example](examples/gemini/example_test.go).

```go
request := goaway.Request{IP: clientIP, Protocol: goaway.Gemini, Path: target.Path}
status, seconds, closeConnection := guard.Evaluate(request).GeminiResponse()
switch {
case closeConnection:
    return // Defer closing the connection in the listener.
case status == 44:
    fmt.Fprintf(conn, "44 %d\r\n", seconds)
case status == 59:
    fmt.Fprint(conn, "59 Bad request\r\n")
default:
    status := serveResource(conn, target)
    guard.ObserveGeminiStatus(request, status)
}
```

Status 51 counts as a missing resource. Call `CheckIP` before TLS when the listener has already obtained a trusted address. Close immediately on a static block or an active exploit or malformed-request ban. A missing-path ban needs a TLS connection to send status 44. Use `ObserveExploit` for an attempt confirmed by application-specific rules, after `Evaluate` has allowed the request.

### Malformed request lines

Malformed-request detection is off by default. To enable it, pass an optional policy when constructing the shared guard.

```go
policy := goaway.DefaultMalformedPolicy()
cfg.Malformed = &policy
```

The opt-in defaults are 10 failures within a rolling 10-second window and a 10-minute ban. After resolving the verified peer address, call `guard.ObserveMalformed(clientIP, goaway.Gemini)` for a request line rejected by the parser. Keep the response for the triggering request. Transport and TLS errors, proxy refusals, and failure statuses generated while handling a valid request should not be observed. The policy counts occurrences per IP across protocols, retains at most the configured threshold of expiry times (configurable up to 1,024), and uses the existing tracking limit. It stores no request contents.

## Defaults and overrides

| Setting | Missing paths | Recognised malicious paths |
|---|---:|---:|
| Distinct paths needed to ban | 15 | 3 |
| Rolling window | 60 seconds | 60 seconds |
| Ban durations | 10 minutes, 1 hour, 24 hours | 24 hours, 7 days, 30 days |
| Offence retention after ban expiry | 30 days | 30 days |

HTTP and Gemini keep separate missing-path windows. Malicious-path observations and all active bans are shared across protocols within a guard. Offence histories are tracked separately by ban reason. Escalation saturates at the final configured duration. `CountExploitsAsMissing` optionally counts a recognised path in the applicable missing-path window, subject to the exclusions. When both path policies trigger, GoAway records one exploit ban with the longer applicable duration.

```go
cfg := goaway.DefaultConfig()
cfg.BlockedCIDRs = []string{"192.0.2.0/24", "2001:db8:1::/48"}
cfg.TrustedCIDRs = []string{"192.0.2.10/32"}
cfg.NotFound.Threshold = 20
cfg.NotFound.Window = 90 * time.Second
cfg.AdditionalExcludedPaths = []string{"/custom-browser-icon.png"}
cfg.AdditionalExploitRules = []string{"/private-backup.sql"}
```

Start with `DefaultConfig` and override individual fields. `New` validates configuration, including IPv4 and IPv6 CIDRs, positive policy values, nondecreasing ban durations, and thresholds within the configured per-client path limit. Set `Policy.Disabled` explicitly to switch off a policy. Explicitly confirmed attempts passed to `ObserveExploit` can still be rejected when automatic exploit detection is disabled.

The blocklist and allowlist start empty. A trusted CIDR takes precedence over blocking and bypasses path checks and tracking. IPv4-mapped IPv6 client addresses are treated as IPv4.

### Missing-path identity and exclusions

Pass the parsed, case-sensitive path, such as `r.URL.Path`. Queries, fragments and hostnames do not contribute to path identity. An escaped question mark or hash within the path remains part of that path. A repeated observation refreshes that path's deadline. Successful requests leave the rolling window intact.

The built-in exclusions cover:

- `/favicon.ico`, `/favicon.png`, `/favicon.svg`, `/favicon.txt`
- `/apple-touch-icon.png`, `/apple-touch-icon-precomposed.png` and numeric size variants such as `/apple-touch-icon-180x180.png`
- `/robots.txt`, `/sitemap.xml`, `/sitemap_index.xml`, `/sitemap-index.xml`
- `/manifest.json`, `/manifest.webmanifest`, `/site.webmanifest`

Set `ReplaceDefaultExclusions` to use only `AdditionalExcludedPaths`. Exclusions affect missing-path counts only.

### Exploit profiles

- `Conservative` is the default. It rejects well-known sensitive locations and filenames, including Git metadata, selected environment files, and specific configuration, backup and database filenames.
- `NoPHP` also rejects path components ending in `.php` or `.phtml`.
- `CustomOnly` applies only `AdditionalExploitRules`. These rules are exact matches after case folding and path cleaning. Use `ObserveExploit` for application-specific conditions such as hostname or more complex matches.

Review the profile on applications that intentionally publish sensitive-looking paths. Ordinary application HTTP 403 or Gemini failure responses do not confirm exploit attempts.

### Trusted client addresses

The default HTTP resolver uses `RemoteAddr`. Behind an isolated trusted proxy, adapt the address upstream or supply a concurrency-safe `ResolveClientIP` callback. Confirm that direct clients cannot forge the address and that the callback rejects ambiguous or invalid input. If no valid address is available, path-based rejection still works and IP tracking is skipped.

### Logging and statistics

Set `Config.Log` to consume structured events. Ban creation reports the client IP, policy, offence level and triggering `Event.Protocol` (`HTTP`, `Gemini`, or zero when unavailable). If a Gemini request completes an exploit scan that began over HTTP, the event reports `Gemini`. A malformed-request ban reports `Occurrences` and leaves `DistinctPaths` at zero. Invalid-address and capacity diagnostics are each limited to one per minute per guard. The callback runs outside the state lock and may be called concurrently. Events omit request paths and queries. `guard.Stats()` reports live counts and cumulative decisions, including `MalformedObservations` and `MalformedBans`. `CheckIP` is a preflight query and does not count an evaluated request.

### Memory and cleanup

Default limits are 2,048 tracking records across protocols and policies, 64 paths per record as the maximum configurable threshold, 128 bytes per inline path, 4,096 bans and 8,192 offence records. Each tracker retains up to its policy threshold. Longer paths use SHA-256 identities. At the default thresholds, inline path bytes alone are capped at about 3.75 MiB, with additional overhead for maps, timestamps, stored bans and offence records. Total heap use varies with traffic, configuration and Go runtime overhead.

When a table fills, GoAway checks a bounded number of records for expiry. If they yield no space, it declines the new record and retains existing live entries. Active bans are never evicted for capacity. A ban can still be created when there is room for it but no room for a new offence record. Recognised malicious requests are still rejected at capacity.

Expiry is checked on use. GoAway reclaims stale records opportunistically on admissions. Background cleanup is off by default. An optional `CleanupInterval` reclaims stale entries in bounded batches and `Close` stops that goroutine. Request processing remains usable after `Close`.

## Fly.io suspension, resumption and restarts

GoAway works with `auto_stop_machines = "suspend"` and has no Fly.io-specific dependency. It creates no network traffic, heartbeats or keepalive requests. For HTTP, use a verified proxy address at the trusted listener boundary. For Gemini with Fly Proxy TCP passthrough, verify the actual remote address or configure PROXY protocol on both ends and isolate the listener from direct clients. [Fly Proxy autostop and autostart](https://docs.fly.io/reference/fly-proxy-autostop-autostart) · [Fly PROXY protocol configuration](https://docs.fly.io/reference/configuration#services-ports-proxy-proto-options)

Bans, rolling windows and offence history use absolute OS wall-clock deadlines. Time spent suspended counts whenever the OS clock reflects it. Snapshot restoration preserves in-memory state and each record expires independently. A full process restart, deployment that replaces the process, machine replacement or failed snapshot restore starts with empty state. Replicas keep separate state.

The wall clock can be temporarily inaccurate after resumption. A forward jump can expire records early. On a backward adjustment, GoAway holds its latest observed time until the clock catches up, which can temporarily pause expiry. Records already expired stay expired. Use the injectable clock for deterministic tests without suspending a VM.

GoAway reduces work in the application. Network connections, inbound bandwidth, traffic that wakes a suspended machine and attacks that overwhelm infrastructure require protection outside the application. Persistent and distributed state are outside the initial release.

## Local benchmark results

Windows amd64, Go 1.27.0, Ryzen AI 7 350. These single-process microbenchmarks exclude real network traffic and consumer work.

| Benchmark | ns/op | B/op | Allocations/op |
|---|---:|---:|---:|
| Successful HTTP request | 110.3 | 24 | 1 |
| Static CIDR rejection | 20.70 | 0 | 0 |
| Missing-path observation | 235.2 | 16 | 1 |
| Recognised malicious path | 334.7 | 16 | 1 |
| Already-banned request | 87.20 | 0 | 0 |

See [SPEC.md](SPEC.md) for the requirements and [TODO.md](TODO.md) for release and consumer integration status.

GoAway is licensed under the [MIT License](LICENSE).
