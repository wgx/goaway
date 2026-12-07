package goaway

import (
	"net/netip"
	"testing"
	"time"
)

func TestStatsAndRateLimitedEvents(t *testing.T) {
	var events []Event
	var g *Guard
	g, now := newClockGuard(t, func(cfg *Config) {
		cfg.Limits.TrackedClients = 1
		cfg.BlockedCIDRs = []string{"198.51.100.0/24"}
		cfg.Log = func(event Event) {
			_ = g.Stats() // Reentrant consumers must not deadlock.
			events = append(events, event)
		}
	})
	var invalid Request
	for range 20 {
		g.Evaluate(invalid)
	}
	g.Evaluate(Request{IP: netip.MustParseAddr("198.51.100.20"), Protocol: HTTP, Path: "/"})
	g.Evaluate(Request{IP: sampleIP, Protocol: HTTP, Path: "/.env"})
	g.ObserveMissing(Request{IP: sampleIP, Protocol: HTTP, Path: "/favicon.ico"})
	// The exploit tracker occupies the only available tracking record.
	observePaths(g, sampleIP, HTTP, 15)
	if stats := g.Stats(); stats.TrackedClients != 1 || stats.StaticRejections != 1 || stats.ExploitRejections != 1 ||
		stats.EvaluatedRequests != 22 || stats.ExcludedObservations != 1 || stats.CapacityExhaustions != 15 {
		t.Fatalf("unexpected statistics: %+v", stats)
	}
	if len(events) != 2 || events[0].Kind != "unresolved_client_ip" || events[1].Kind != "capacity_exhausted" {
		t.Fatal(events)
	}
	*now = now.Add(time.Minute)
	observePaths(g, sampleIP, HTTP, 15)
	for range 25 {
		g.Evaluate(Request{IP: sampleIP, Protocol: HTTP, Path: "/"})
	}
	if len(events) != 3 || events[2].Kind != "ban_created" {
		t.Fatal(events)
	}
	if stats := g.Stats(); stats.MissingBans != 1 || stats.ActiveBans != 1 || stats.DynamicRejections != 25 || stats.TrackedClients != 0 {
		t.Fatalf("unexpected statistics: %+v", stats)
	}
	*now = now.Add(10 * time.Minute)
	if stats := g.Stats(); stats.ActiveBans != 0 {
		t.Fatal(stats)
	}
}
