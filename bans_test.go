package goaway

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var sampleIP = netip.MustParseAddr("192.0.2.77")

func newClockGuard(t *testing.T, configure func(*Config)) (*Guard, *time.Time) {
	t.Helper()
	now := time.Unix(1000, 0)
	cfg := DefaultConfig()
	cfg.Clock = func() time.Time { return now }
	if configure != nil {
		configure(&cfg)
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g, &now
}

func observePaths(g *Guard, ip netip.Addr, protocol Protocol, count int) {
	for i := range count {
		g.ObserveMissing(Request{IP: ip, Protocol: protocol, Path: fmt.Sprintf("/missing/%d", i)})
	}
}

func TestBanSuspension(t *testing.T) {
	for _, tc := range []struct{ duration, suspended, remaining time.Duration }{
		{10 * time.Minute, 3 * time.Hour, 0},
		{24 * time.Hour, time.Hour, 23 * time.Hour},
	} {
		t.Run(tc.duration.String(), func(t *testing.T) {
			g, now := newClockGuard(t, func(cfg *Config) { cfg.NotFound.BanDurations = []time.Duration{tc.duration} })
			observePaths(g, sampleIP, HTTP, 15)
			if got := g.CheckIP(sampleIP); got.Remaining != tc.duration {
				t.Fatal(got)
			}
			*now = now.Add(tc.suspended)
			got := g.CheckIP(sampleIP)
			if got.Remaining != tc.remaining || got.Rejected() != (tc.remaining > 0) {
				t.Fatal(got)
			}
		})
	}
}

func TestOffenceRetentionAndEscalation(t *testing.T) {
	g, now := newClockGuard(t, nil)
	for _, duration := range []time.Duration{10 * time.Minute, time.Hour, 24 * time.Hour, 24 * time.Hour} {
		observePaths(g, sampleIP, HTTP, 15)
		if got := g.CheckIP(sampleIP); got.Remaining != duration {
			t.Fatalf("duration %v, want %v", got, duration)
		}
		*now = now.Add(time.Second)
		observePaths(g, sampleIP, Gemini, 15)
		if got := g.CheckIP(sampleIP); got.Remaining != duration-time.Second {
			t.Fatal("ban was extended", got)
		}
		*now = now.Add(duration - time.Second)
		if got := g.CheckIP(sampleIP); got.Rejected() {
			t.Fatal("ban active at deadline", got)
		}
		*now = now.Add(time.Hour)
	}
	*now = now.Add(30 * 24 * time.Hour)
	observePaths(g, sampleIP, Gemini, 15)
	if got := g.CheckIP(sampleIP); got.Remaining != 10*time.Minute {
		t.Fatal("expired offence persisted", got)
	}
}

func TestClockAdjustments(t *testing.T) {
	g, now := newClockGuard(t, nil)
	start := *now
	observePaths(g, sampleIP, HTTP, 15)
	*now = start.Add(3 * time.Minute)
	if got := g.CheckIP(sampleIP); got.Remaining != 7*time.Minute {
		t.Fatal(got)
	}
	*now = start.Add(-time.Hour)
	if got := g.CheckIP(sampleIP); got.Remaining != 7*time.Minute {
		t.Fatal(got)
	}
	*now = start.Add(time.Hour)
	if got := g.CheckIP(sampleIP); got.Rejected() || got.Remaining != 0 {
		t.Fatal(got)
	}
	*now = start
	if got := g.CheckIP(sampleIP); got.Rejected() || got.RetryAfter() != 0 {
		t.Fatal(got)
	}
}

func TestMissingWindowAfterSuspension(t *testing.T) {
	for _, gap := range []time.Duration{30 * time.Second, 2 * time.Minute} {
		t.Run(gap.String(), func(t *testing.T) {
			g, now := newClockGuard(t, nil)
			observePaths(g, sampleIP, HTTP, 14)
			g.ObserveMissing(Request{IP: sampleIP, Protocol: Gemini, Path: "/separate"})
			if g.CheckIP(sampleIP).Rejected() {
				t.Fatal("protocol counters combined")
			}
			*now = now.Add(gap)
			g.ObserveMissing(Request{IP: sampleIP, Protocol: HTTP, Path: "/last"})
			if got := g.CheckIP(sampleIP).Rejected(); got != (gap < time.Minute) {
				t.Fatal(got)
			}
		})
	}
}

func TestConcurrentBanEpisode(t *testing.T) {
	var mu sync.Mutex
	var events []Event
	g, _ := newClockGuard(t, func(cfg *Config) {
		cfg.Log = func(event Event) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, event)
		}
	})
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() { observePaths(g, sampleIP, HTTP, 20) })
	}
	wg.Wait()
	if len(events) != 1 || events[0].Offence != 1 {
		t.Fatal(events)
	}
}
