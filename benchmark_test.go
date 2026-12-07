package goaway

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func benchmarkGuard(b *testing.B, configure func(*Config)) *Guard {
	b.Helper()
	cfg := DefaultConfig()
	if configure != nil {
		configure(&cfg)
	}
	guard, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(guard.Close)
	return guard
}

func BenchmarkSuccessfulRequest(b *testing.B) {
	guard := benchmarkGuard(b, nil)
	handler := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/posts/example", nil)
	writer := benchmarkWriter{header: make(http.Header)}
	for b.Loop() {
		handler.ServeHTTP(writer, request)
	}
}

type benchmarkWriter struct{ header http.Header }

func (w benchmarkWriter) Header() http.Header          { return w.header }
func (benchmarkWriter) WriteHeader(int)                {}
func (benchmarkWriter) Write(data []byte) (int, error) { return len(data), nil }

func BenchmarkStaticCIDR(b *testing.B) {
	guard := benchmarkGuard(b, func(cfg *Config) {
		cfg.BlockedCIDRs = []string{"203.0.113.0/24", "2001:db8::/32", "198.51.100.0/24"}
	})
	request := Request{IP: netip.MustParseAddr("198.51.100.20"), Protocol: HTTP, Path: "/"}
	for b.Loop() {
		guard.Evaluate(request)
	}
}

func BenchmarkMissingPathTracking(b *testing.B) {
	guard := benchmarkGuard(b, nil)
	request := Request{IP: sampleIP, Protocol: HTTP, Path: "/posts/missing"}
	for b.Loop() {
		guard.ObserveMissing(request)
	}
}

func BenchmarkExploitDetection(b *testing.B) {
	guard := benchmarkGuard(b, nil)
	request := Request{IP: sampleIP, Protocol: HTTP, Path: "/.git/config"}
	for b.Loop() {
		guard.Evaluate(request)
	}
}

func BenchmarkAlreadyBanned(b *testing.B) {
	guard := benchmarkGuard(b, nil)
	observePaths(guard, sampleIP, HTTP, 15)
	request := Request{IP: sampleIP, Protocol: HTTP, Path: "/"}
	for b.Loop() {
		guard.Evaluate(request)
	}
}
