package goaway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCrawlerTrafficDoesNotMaskScans(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			g, _ := newClockGuard(t, nil)
			request := func(path string, status int) {
				t.Helper()
				h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(status)
				}))
				r := httptest.NewRequest(method, path, nil)
				r.RemoteAddr = sampleIP.String() + ":1234"
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != status {
					t.Fatalf("%s status = %d, want %d", path, w.Code, status)
				}
			}
			for range 2 {
				for path := range pathExclusions(DefaultConfig()) {
					request(path, 404)
				}
				for size := 100; size < 103; size++ {
					request(fmt.Sprintf("/apple-touch-icon-%dx%d.png", size, size), 404)
				}
			}
			for i := range 30 {
				path := fmt.Sprintf("/posts/%d", i)
				request(path, 200)
				g.ObserveGeminiStatus(Request{IP: sampleIP, Path: path}, 20)
			}
			request("/feed.xml", 200)
			if stats := g.Stats(); stats.TrackedClients != 0 || stats.ActiveBans != 0 {
				t.Fatalf("crawler traffic tracked: %+v", stats)
			}
			for i := range 15 {
				request(fmt.Sprintf("/missing/%d", i), 404)
			}
			if got := g.CheckIP(sampleIP).Reason; got != MissingScan {
				t.Fatalf("missing scan reason = %q", got)
			}
		})
	}
}

func TestLegitimateRequestsBetweenExploitObservations(t *testing.T) {
	g, _ := newClockGuard(t, nil)
	for i := range 3 {
		if decision := g.Evaluate(Request{IP: sampleIP, Protocol: HTTP, Path: "/robots.txt"}); decision.Rejected() {
			t.Fatal(decision)
		}
		g.ObserveExploit(Request{IP: sampleIP, Protocol: HTTP, Path: fmt.Sprintf("/blocked/%d", i)})
	}
	if got := g.CheckIP(sampleIP).Reason; got != ExploitScan {
		t.Fatalf("exploit scan reason = %q", got)
	}
}
