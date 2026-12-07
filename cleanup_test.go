package goaway

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestMemoryLimits(t *testing.T) {
	g, now := newClockGuard(t, func(cfg *Config) {
		cfg.Limits = Limits{TrackedClients: 4, PathsPerClient: 15, PathBytes: 8, Bans: 1, Offences: 1}
	})
	observePaths(g, sampleIP, HTTP, 15)
	other := netip.MustParseAddr("192.0.2.78")
	observePaths(g, other, HTTP, 40)
	if !g.CheckIP(sampleIP).Rejected() || g.CheckIP(other).Rejected() {
		t.Fatal("active ban evicted")
	}
	for i := 1; i <= 100; i++ {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
		g.ObserveMissing(Request{IP: ip, Protocol: HTTP, Path: strings.Repeat("a", 65536) + fmt.Sprint(i)})
	}
	if len(g.tracking.entries) != 4 || len(g.bans.entries) != 1 || len(g.offences.entries) != 1 {
		t.Fatal("wrong state sizes")
	}
	for _, element := range g.tracking.entries {
		for path := range element.Value.(*timedEntry[trackKey, map[pathKey]time.Time]).value {
			if len(path.path) > g.cfg.Limits.PathBytes {
				t.Fatal("unbounded path")
			}
		}
	}
	*now = now.Add(11 * time.Minute)
	observePaths(g, other, HTTP, 15)
	if !g.CheckIP(other).Rejected() || g.CheckIP(sampleIP).Rejected() {
		t.Fatal("expired ban did not free capacity")
	}
}

type networkTrap struct{ attempts *atomic.Int32 }

func (trap networkTrap) RoundTrip(*http.Request) (*http.Response, error) {
	trap.attempts.Add(1)
	return nil, fmt.Errorf("unexpected outbound HTTP")
}

func TestCleanupIdleAndShutdown(t *testing.T) {
	var networkAttempts atomic.Int32
	previousTransport, previousResolver := http.DefaultTransport, net.DefaultResolver
	http.DefaultTransport = networkTrap{&networkAttempts}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		networkAttempts.Add(1)
		return nil, fmt.Errorf("unexpected DNS query")
	}}
	t.Cleanup(func() {
		http.DefaultTransport = previousTransport
		net.DefaultResolver = previousResolver
	})
	synctest.Test(t, func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.NotFound.Window = time.Second
		cfg.CleanupInterval = 5 * time.Second
		g, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		g.ObserveMissing(Request{IP: sampleIP, Protocol: HTTP, Path: "/missing"})
		time.Sleep(6 * time.Second)
		synctest.Wait()
		g.mu.Lock()
		tracked := len(g.tracking.entries)
		g.mu.Unlock()
		if tracked != 0 {
			t.Fatal("cleanup did not remove stale records")
		}
		var group sync.WaitGroup
		for range 3 {
			group.Go(g.Close)
		}
		group.Wait()
		g.ObserveMissing(Request{IP: sampleIP, Protocol: HTTP, Path: "/after-close"})
		if len(g.tracking.entries) != 1 {
			t.Fatal("request processing stopped")
		}
	})
	if got := networkAttempts.Load(); got != 0 {
		t.Fatal("outbound activity:", got)
	}
}

func TestConcurrentHighCardinality(t *testing.T) {
	g, _ := newClockGuard(t, func(cfg *Config) { cfg.Limits.TrackedClients = 64 })
	var group sync.WaitGroup
	for i := 0; i < 512; i++ {
		group.Go(func() {
			ip := netip.AddrFrom4([4]byte{198, 51, byte(i / 256), byte(i % 256)})
			observePaths(g, ip, HTTP, 4)
		})
	}
	group.Wait()
	if got := len(g.tracking.entries); got != 64 {
		t.Fatalf("tracked %d clients, want 64", got)
	}
}
