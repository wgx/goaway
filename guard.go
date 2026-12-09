package goaway

import (
	"net/netip"
	"sync"
	"time"
)

// Protocol identifies the application protocol. Zero means unknown.
type Protocol uint8

const (
	HTTP Protocol = iota + 1
	Gemini
)

// Reason describes why a request was rejected or a ban was created.
type Reason string

const (
	StaticBlock      Reason = "static_block"
	MissingScan      Reason = "missing_scan"
	ExploitRequest   Reason = "exploit_request"
	ExploitScan      Reason = "exploit_scan"
	MalformedRequest Reason = "malformed_request"
)

// Decision is the result of preflight or request evaluation.
type Decision struct {
	Reason    Reason
	Remaining time.Duration
}

// Rejected reports whether to reject this request.
func (d Decision) Rejected() bool { return d.Reason != "" }

// RetryAfter returns the remaining ban duration rounded up to seconds.
func (d Decision) RetryAfter() int64 {
	if d.Remaining <= 0 {
		return 0
	}
	seconds := int64(d.Remaining / time.Second)
	if d.Remaining%time.Second != 0 {
		seconds++
	}
	return seconds
}

// Request holds the trusted client IP and parsed URL path.
type Request struct {
	IP       netip.Addr
	Protocol Protocol
	Path     string
}

// ExploitProfile selects the built-in path rules.
type ExploitProfile uint8

const (
	Conservative ExploitProfile = iota
	NoPHP
	CustomOnly
)

// Event describes a security state transition or a bounded diagnostic.
type Event struct {
	Kind          string
	IP            netip.Addr
	Protocol      Protocol
	Reason        Reason
	DistinctPaths int
	Occurrences   int
	Window        time.Duration
	Duration      time.Duration
	Offence       int
}

// Guard owns independent, concurrency-safe protection state. Construct it with New.
type Guard struct {
	counters         counters
	nextCapacity     time.Time
	nextInvalidIP    time.Time
	rules            map[string]struct{}
	bans             expiryTable[netip.Addr, Reason]
	offences         expiryTable[offenceKey, int]
	exclusions       map[string]struct{}
	tracking         expiryTable[trackKey, trackingRecord]
	clockSet         bool
	blocked, trusted []netip.Prefix
	cfg              Config
	mu               sync.Mutex
	latest           time.Time
	stop             chan struct{}
	done             chan struct{}
	closeOnce        sync.Once
}

// New validates cfg and constructs a Guard.
func New(cfg Config) (*Guard, error) {
	cfg, err := prepareConfig(cfg)
	if err != nil {
		return nil, err
	}
	blocked, err := parsePrefixes("blocked CIDRs", cfg.BlockedCIDRs)
	if err != nil {
		return nil, err
	}
	trusted, err := parsePrefixes("trusted CIDRs", cfg.TrustedCIDRs)
	if err != nil {
		return nil, err
	}
	rules, err := exploitRules(cfg)
	if err != nil {
		return nil, err
	}

	guard := &Guard{rules: rules, cfg: cfg, blocked: blocked, trusted: trusted, exclusions: pathExclusions(cfg)}
	guard.startCleanup()
	return guard, nil
}

// wallTimeLocked strips monotonic time and holds the latest observed wall time
// across backwards adjustments. Call with mu held.
func (g *Guard) wallTimeLocked(sample time.Time) time.Time {
	sample = sample.Round(0)
	if !g.clockSet || sample.After(g.latest) {
		g.latest = sample
		g.clockSet = true
	}
	return g.latest
}

// Close stops optional background cleanup. Request processing remains usable.
func (g *Guard) Close() {
	if g.stop != nil {
		g.closeOnce.Do(func() { close(g.stop) })
		<-g.done
	}
}
