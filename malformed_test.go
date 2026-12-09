package goaway

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func enableMalformed(cfg *Config) {
	policy := DefaultMalformedPolicy()
	cfg.Malformed = &policy
}

func TestMalformedRollingWindowAndBanResponses(t *testing.T) {
	var event Event
	g, now := newClockGuard(t, func(cfg *Config) {
		enableMalformed(cfg)
		cfg.Log = func(e Event) { event = e }
	})
	for range 5 {
		g.ObserveMalformed(sampleIP, Gemini)
	}
	*now = now.Add(9 * time.Second)
	for range 4 {
		g.ObserveMalformed(sampleIP, Gemini)
	}
	*now = now.Add(time.Second)
	for range 5 {
		g.ObserveMalformed(sampleIP, Gemini)
	}
	if g.CheckIP(sampleIP).Rejected() {
		t.Fatal("expired failures contributed to a ban")
	}
	g.ObserveMalformed(sampleIP, Gemini)
	decision := g.CheckIP(sampleIP)
	if decision.Reason != MalformedRequest || decision.Remaining != 10*time.Minute {
		t.Fatal(decision)
	}
	if status, _, closeConn := decision.GeminiResponse(); status != 0 || !closeConn {
		t.Fatalf("Gemini response = %d, close = %t", status, closeConn)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = sampleIP.String() + ":1234"
	w := httptest.NewRecorder()
	g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("banned request reached HTTP handler")
	})).ServeHTTP(w, r)
	if w.Code != 403 || w.Header().Get("Retry-After") != "" {
		t.Fatalf("HTTP response = %d, %v", w.Code, w.Header())
	}
	g.ObserveMalformed(sampleIP, Gemini)
	if event.Kind != "ban_created" || event.Reason != MalformedRequest || event.Protocol != Gemini ||
		event.Occurrences != 10 || event.DistinctPaths != 0 {
		t.Fatalf("event = %+v", event)
	}
	if stats := g.Stats(); stats.MalformedBans != 1 || stats.MalformedObservations != 15 ||
		stats.ActiveBans != 1 || stats.TrackedClients != 0 || stats.DynamicRejections != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	*now = now.Add(10 * time.Minute)
	if g.CheckIP(sampleIP).Rejected() {
		t.Fatal("ban did not expire")
	}
}

func TestMalformedOptInAndVerifiedAddresses(t *testing.T) {
	disabled, _ := newClockGuard(t, nil)
	for range 16 {
		disabled.ObserveMalformed(sampleIP, Gemini)
	}
	if got := disabled.Stats(); got.MalformedObservations != 0 || got.TrackedClients != 0 {
		t.Fatal(got)
	}
	g, _ := newClockGuard(t, func(cfg *Config) {
		enableMalformed(cfg)
		cfg.TrustedCIDRs = []string{sampleIP.String() + "/32"}
		cfg.BlockedCIDRs = []string{"198.51.100.0/24"}
	})
	for range 16 {
		g.ObserveMalformed(netip.Addr{}, Gemini)
		g.ObserveMalformed(sampleIP, Gemini)
		g.ObserveMalformed(netip.MustParseAddr("198.51.100.15"), Gemini)
		g.ObserveMalformed(netip.MustParseAddr("203.0.113.15"), 0)
	}
	if got := g.Stats(); got.MalformedObservations != 0 || got.TrackedClients != 0 {
		t.Fatal(got)
	}
}

func TestMalformedSharesTrackingAndBanCapacity(t *testing.T) {
	g, now := newClockGuard(t, func(cfg *Config) {
		enableMalformed(cfg)
		cfg.Limits.TrackedClients = 1
		cfg.Limits.Bans = 1
	})
	other := netip.MustParseAddr("192.0.2.55")
	g.ObserveMissing(Request{IP: other, Protocol: HTTP, Path: "/missing"})
	g.ObserveMalformed(sampleIP, Gemini)
	if got := g.Stats().CapacityExhaustions; got != 1 {
		t.Fatal(got)
	}
	*now = now.Add(time.Minute)
	for range 10 {
		g.ObserveMalformed(other, Gemini)
	}
	*now = now.Add(9*time.Minute + 55*time.Second)
	for range 20 {
		g.ObserveMalformed(sampleIP, Gemini)
	}
	if got := g.Stats(); got.MalformedBans != 1 || got.CapacityExhaustions != 12 || got.TrackedClients != 1 {
		t.Fatal(got)
	}
	*now = now.Add(5 * time.Second)
	g.ObserveMalformed(sampleIP, Gemini)
	if got := g.CheckIP(sampleIP).Reason; got != MalformedRequest {
		t.Fatal(got)
	}
}

func TestMalformedConcurrentObservation(t *testing.T) {
	var g *Guard
	var mu sync.Mutex
	events := 0
	g, _ = newClockGuard(t, func(cfg *Config) {
		enableMalformed(cfg)
		cfg.Log = func(event Event) {
			_ = g.Stats()
			mu.Lock()
			defer mu.Unlock()
			events++
		}
	})
	var requests sync.WaitGroup
	for range 32 {
		requests.Go(func() { g.ObserveMalformed(sampleIP, Gemini) })
	}
	requests.Wait()
	if got := g.Stats(); events != 1 || got.MalformedBans != 1 || got.MalformedObservations != 10 {
		t.Fatalf("events = %d, stats = %+v", events, got)
	}
}
