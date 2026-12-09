package goaway

import (
	"fmt"
	"testing"
)

func TestExploitBanReportsTriggeringProtocol(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protocols [3]Protocol
	}{
		{"HTTP", [3]Protocol{HTTP, HTTP, HTTP}},
		{"Gemini", [3]Protocol{Gemini, Gemini, Gemini}},
		{"HTTP then Gemini", [3]Protocol{HTTP, HTTP, Gemini}},
		{"Gemini then HTTP", [3]Protocol{Gemini, HTTP, HTTP}},
		{"unknown", [3]Protocol{Gemini, HTTP, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []Event
			g, _ := newClockGuard(t, func(cfg *Config) {
				cfg.Log = func(event Event) { events = append(events, event) }
			})
			for i, protocol := range tc.protocols {
				g.ObserveExploit(Request{IP: sampleIP, Protocol: protocol, Path: fmt.Sprint("/blocked/", i)})
			}
			if len(events) != 1 || events[0].Kind != "ban_created" || events[0].Reason != ExploitScan ||
				events[0].Protocol != tc.protocols[2] || events[0].DistinctPaths != 3 {
				t.Fatalf("events = %+v", events)
			}
		})
	}
}

func TestMissingBanReportsTriggeringProtocol(t *testing.T) {
	for _, protocol := range []Protocol{HTTP, Gemini} {
		var event Event
		g, _ := newClockGuard(t, func(cfg *Config) {
			cfg.Log = func(e Event) { event = e }
		})
		observePaths(g, sampleIP, protocol, 15)
		if event.Reason != MissingScan || event.Protocol != protocol {
			t.Fatalf("event = %+v, want protocol %d", event, protocol)
		}
	}
}
