package goaway

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestIPAndCIDR(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BlockedCIDRs = []string{"192.0.2.0/24", "2001:db8::5/128", "::ffff:198.51.100.1/128", "203.0.113.5/32"}
	cfg.TrustedCIDRs = []string{"192.0.2.6/32"}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"192.0.2.10", "::ffff:192.0.2.10", "2001:db8::5", "198.51.100.1", "203.0.113.5"} {
		if !containsIP(g.blocked, normalizeIP(netip.MustParseAddr(value))) {
			t.Errorf("failed to block %s", value)
		}
	}
	if !containsIP(g.trusted, netip.MustParseAddr("192.0.2.6")) || containsIP(g.blocked, netip.MustParseAddr("2001:db8::6")) {
		t.Fatal("incorrect prefix matching")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[::ffff:192.0.2.10]:9000"
	r.Header.Set("Fly-Client-IP", "192.0.2.6")
	r.Header.Set("X-Forwarded-For", "192.0.2.6")
	r.Header.Set("X-Real-IP", "192.0.2.6")
	if ip := g.resolveIP(r); ip.String() != "192.0.2.10" {
		t.Fatal(ip)
	}
	r.RemoteAddr = "malformed"
	if ip := g.resolveIP(r); ip.IsValid() {
		t.Fatal(ip)
	}
	cfg.ResolveClientIP = func(*http.Request) (netip.Addr, error) { return netip.MustParseAddr("192.0.2.6"), nil }
	g, err = New(cfg)
	if err != nil || g.resolveIP(r).String() != "192.0.2.6" {
		t.Fatal("configured resolver not used", err)
	}
	cfg.BlockedCIDRs = []string{"203.0.113.5/99"}
	if _, err := New(cfg); err == nil {
		t.Fatal("invalid CIDR accepted")
	}
}
