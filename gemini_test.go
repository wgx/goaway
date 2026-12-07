package goaway

import (
	"fmt"
	"testing"
)

func TestGeminiResponsesAndSharedBans(t *testing.T) {
	g, _ := newClockGuard(t, nil)
	req := Request{IP: sampleIP, Protocol: Gemini, Path: "/page"}
	for i := range 50 {
		req.Path = fmt.Sprintf("/failed/%d", i)
		if got := g.Evaluate(req); got.Rejected() {
			t.Fatal(got)
		}
		g.ObserveGeminiStatus(req, 50)
	}
	for i := range 15 {
		req.Path = fmt.Sprintf("/missing/%d", i)
		if got := g.Evaluate(req); got.Rejected() {
			t.Fatal(got)
		}
		g.ObserveGeminiStatus(req, 51)
	}
	if status, seconds, closeConn := g.Evaluate(req).GeminiResponse(); status != 44 || seconds != 600 || closeConn {
		t.Fatal(status, seconds, closeConn)
	}
	if got := doRequest(g.Middleware(nil), "/"); got.Code != 429 {
		t.Fatal(got.Code)
	}
	for _, reason := range []Reason{StaticBlock, ExploitScan} {
		if status, _, closeConn := (Decision{Reason: reason}).GeminiResponse(); status != 0 || !closeConn {
			t.Fatal(status, closeConn)
		}
	}
	if status, _, closeConn := (Decision{Reason: ExploitRequest}).GeminiResponse(); status != 59 || closeConn {
		t.Fatal(status, closeConn)
	}
}

func TestConfirmedExploitFromConsumer(t *testing.T) {
	g, _ := newClockGuard(t, nil)
	req := Request{IP: sampleIP, Protocol: Gemini}
	for i := range 3 {
		req.Path = fmt.Sprintf("/confirmed/%d", i)
		got := g.ObserveExploit(req)
		if i < 2 && got.Reason != ExploitRequest || i == 2 && got.Reason != ExploitScan {
			t.Fatal(got)
		}
	}
	if _, _, closeConn := g.CheckIP(sampleIP).GeminiResponse(); !closeConn {
		t.Fatal("expected preflight connection closure")
	}
}
