// Package goaway provides application-level protection against abusive clients.
package goaway

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

// Policy configures detection and ban escalation.
type Policy struct {
	Disabled         bool
	Threshold        int
	Window           time.Duration
	BanDurations     []time.Duration
	OffenceRetention time.Duration
}

// Limits bounds the state kept by a Guard. Client and offence limits count
// records across all policies and protocols.
type Limits struct {
	TrackedClients int
	PathsPerClient int
	PathBytes      int
	Bans           int
	Offences       int
}

// Config configures a Guard. Start with DefaultConfig and override fields as needed.
type Config struct {
	BlockedCIDRs []string
	TrustedCIDRs []string
	NotFound     Policy
	Exploits     Policy
	// Malformed enables occurrence-based malformed-request detection when non-nil.
	Malformed                *Policy
	AdditionalExcludedPaths  []string
	ReplaceDefaultExclusions bool
	AdditionalExploitRules   []string
	ExploitProfile           ExploitProfile
	CountExploitsAsMissing   bool
	ResolveClientIP          func(*http.Request) (netip.Addr, error)
	Log                      func(Event)
	// Clock returns the current wall-clock time. A nil Clock uses time.Now.
	// A custom Clock must be safe for concurrent calls.
	Clock  func() time.Time
	Limits Limits
	// CleanupInterval enables optional background cleanup. Zero uses only
	// opportunistic cleanup.
	CleanupInterval time.Duration
}

const maxMalformedThreshold = 1024

// DefaultMalformedPolicy returns the recommended opt-in malformed-request policy.
func DefaultMalformedPolicy() Policy {
	return Policy{Threshold: 10, Window: 10 * time.Second,
		BanDurations: []time.Duration{10 * time.Minute}, OffenceRetention: 30 * 24 * time.Hour}
}

// DefaultConfig returns an independent copy of the default configuration.
func DefaultConfig() Config {
	return Config{
		NotFound: Policy{Threshold: 15, Window: time.Minute,
			BanDurations:     []time.Duration{10 * time.Minute, time.Hour, 24 * time.Hour},
			OffenceRetention: 30 * 24 * time.Hour},
		Exploits: Policy{Threshold: 3, Window: time.Minute,
			BanDurations:     []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour},
			OffenceRetention: 30 * 24 * time.Hour},
		Limits: Limits{TrackedClients: 2048, PathsPerClient: 64, PathBytes: 128,
			Bans: 4096, Offences: 8192},
	}
}

func validatePolicy(name string, policy Policy, pathLimit int) error {
	if policy.Disabled {
		return nil
	}
	if policy.Threshold < 1 || policy.Threshold > pathLimit || policy.Window <= 0 ||
		policy.OffenceRetention <= 0 || len(policy.BanDurations) == 0 {
		return fmt.Errorf("goaway: invalid %s policy (threshold, window, retention or durations)", name)
	}
	var previous time.Duration
	for _, duration := range policy.BanDurations {
		if duration <= 0 || duration < previous {
			return fmt.Errorf("goaway: %s ban durations must be positive and nondecreasing", name)
		}
		previous = duration
	}
	return nil
}

func prepareConfig(cfg Config) (Config, error) {
	limits := cfg.Limits
	if limits.TrackedClients < 1 || limits.PathsPerClient < 1 || limits.PathBytes < 1 ||
		limits.Bans < 1 || limits.Offences < 1 || cfg.CleanupInterval < 0 {
		return Config{}, fmt.Errorf("goaway: invalid limits or cleanup interval")
	}
	if err := validatePolicy("missing-path", cfg.NotFound, limits.PathsPerClient); err != nil {
		return Config{}, err
	}
	if err := validatePolicy("exploit", cfg.Exploits, limits.PathsPerClient); err != nil {
		return Config{}, err
	}
	cfg.NotFound.BanDurations = slices.Clone(cfg.NotFound.BanDurations)
	cfg.Exploits.BanDurations = slices.Clone(cfg.Exploits.BanDurations)
	if cfg.Malformed != nil {
		policy := *cfg.Malformed
		if err := validatePolicy("malformed-request", policy, maxMalformedThreshold); err != nil {
			return Config{}, err
		}
		policy.BanDurations = slices.Clone(policy.BanDurations)
		cfg.Malformed = &policy
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return cfg, nil
}
