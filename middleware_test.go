package goaway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func doRequest(handler http.Handler, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.RemoteAddr = sampleIP.String() + ":7821"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestMiddlewareStatusAndRetryAfter(t *testing.T) {
	g, now := newClockGuard(t, nil)
	calls := 0
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/denied" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/" {
			fmt.Fprint(w, "ok")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	if w := doRequest(h, "/.env"); w.Code != 403 || w.Body.Len() != 0 || calls != 0 {
		t.Fatal(w.Code, calls)
	}
	for i := range 100 {
		if w := doRequest(h, fmt.Sprintf("/same?q=%d", i)); w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
	for _, path := range []string{"/denied", "/favicon.ico", "/apple-touch-icon-180x180.png", "/robots.txt", "/sitemap.xml", "/"} {
		doRequest(h, path)
	}
	// Escaped question marks and fragments are part of a parsed path.
	doRequest(h, "/same%3F1")
	doRequest(h, "/same%231")
	for i := range 12 {
		if w := doRequest(h, fmt.Sprintf("/other/%d", i)); w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
	if !g.CheckIP(sampleIP).Rejected() {
		t.Fatal("expected a ban at 15 distinct paths")
	}
	*now = now.Add(2*time.Minute + time.Millisecond)
	before := calls
	if w := doRequest(h, "/favicon.ico"); w.Code != 429 || w.Body.Len() != 0 || w.Header().Get("Retry-After") != "480" || calls != before {
		t.Fatal(w.Code, w.Header(), calls)
	}
	*now = now.Add(8 * time.Minute)
	if w := doRequest(h, "/"); w.Code != 200 || w.Body.String() != "ok" {
		t.Fatal(w.Code, w.Body)
	}
}

func TestMiddlewareStaticTrustedAndInvalid(t *testing.T) {
	g, _ := newClockGuard(t, func(cfg *Config) {
		cfg.BlockedCIDRs = []string{sampleIP.String() + "/32", "198.51.100.0/24"}
		cfg.TrustedCIDRs = []string{"198.51.100.20/32"}
	})
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	if w := doRequest(h, "/"); w.Code != 403 || w.Body.Len() != 0 {
		t.Fatal(w.Code, w.Body)
	}
	for _, tc := range []struct {
		addr, path string
		status     int
	}{
		{"198.51.100.20:1234", "/.env", 204},
		{"invalid", "/.env", 403},
		{"invalid", "/", 204},
		{"198.51.100.30:1234", "/", 403},
	} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.RemoteAddr = tc.addr
		r.Header.Set("X-Forwarded-For", "198.51.100.20")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%s %s: got %d", tc.addr, tc.path, w.Code)
		}
	}
}

type capabilityWriter struct {
	*httptest.ResponseRecorder
	statuses []int
	pushed   bool
	hijacked bool
	done     chan bool
}

func (w *capabilityWriter) Push(string, *http.PushOptions) error { w.pushed = true; return nil }
func (w *capabilityWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	return nil, nil, nil
}
func (w *capabilityWriter) CloseNotify() <-chan bool { return w.done }
func (w *capabilityWriter) WriteHeader(status int) {
	w.statuses = append(w.statuses, status)
	if status >= 200 {
		w.ResponseRecorder.WriteHeader(status)
	}
}

func TestResponseWriterCompatibility(t *testing.T) {
	w := &capabilityWriter{ResponseRecorder: httptest.NewRecorder(), done: make(chan bool)}
	observer := &responseObserver{ResponseWriter: w}
	wrapped := observeWriter(observer)
	wrapped.WriteHeader(http.StatusEarlyHints)
	if observer.status != 0 {
		t.Fatal("interim response marked final")
	}
	wrapped.WriteHeader(http.StatusNotFound)
	wrapped.WriteHeader(http.StatusOK)
	if observer.status != http.StatusNotFound {
		t.Fatal(observer.status)
	}
	wrapped.(http.Flusher).Flush()
	if err := wrapped.(http.Pusher).Push("/style", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := wrapped.(http.Hijacker).Hijack(); err != nil {
		t.Fatal(err)
	}
	if wrapped.(http.CloseNotifier).CloseNotify() != w.done || !w.pushed || !w.hijacked || !w.Flushed {
		t.Fatal("optional capability was not forwarded")
	}
	if _, err := wrapped.(io.ReaderFrom).ReadFrom(strings.NewReader("test")); err != nil || w.Body.String() != "test" {
		t.Fatal(err, w.Body)
	}
	plain := struct{ http.ResponseWriter }{httptest.NewRecorder()}
	wrapped = observeWriter(&responseObserver{ResponseWriter: plain})
	if _, ok := wrapped.(http.Hijacker); ok {
		t.Fatal("unexpected Hijacker")
	}
	if _, ok := wrapped.(http.Flusher); ok {
		t.Fatal("unexpected Flusher")
	}
}

func TestConcurrentMiddleware(t *testing.T) {
	g, _ := newClockGuard(t, nil)
	h := g.Middleware(http.NotFoundHandler())
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() { doRequest(h, fmt.Sprintf("/missing/%d", i)) })
	}
	wg.Wait()
	if got := g.CheckIP(sampleIP); got.Reason != MissingScan {
		t.Fatal(got)
	}
}

type readerFromWriter struct{ *httptest.ResponseRecorder }

func (w readerFromWriter) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{w.ResponseRecorder}, r)
}

func TestEmptyReadFromDoesNotCommitResponse(t *testing.T) {
	w := readerFromWriter{httptest.NewRecorder()}
	observer := &responseObserver{ResponseWriter: w}
	if n, err := observer.ReadFrom(strings.NewReader("")); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	observer.WriteHeader(http.StatusNotFound)
	if observer.status != http.StatusNotFound || w.Code != http.StatusNotFound {
		t.Fatal(observer.status, w.Code)
	}
}
