package goaway

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestRollingPathsAndSuspension(t *testing.T) {
	for _, tc := range []struct {
		gap   time.Duration
		count int
	}{
		{30 * time.Second, 15}, {time.Minute, 1}, {2 * time.Minute, 1},
	} {
		t.Run(tc.gap.String(), func(t *testing.T) {
			g, _ := New(DefaultConfig())
			now := time.Unix(1000, 0)
			key := trackKey{ip: netip.MustParseAddr("192.0.2.42"), protocol: HTTP}
			for i := 0; i < 14; i++ {
				if count, _ := g.trackLocked(key, identifyPath(fmt.Sprintf("/missing/%d", i), 1024), now, g.cfg.NotFound); count != i+1 {
					t.Fatal(count)
				}
			}
			gemini := trackKey{ip: key.ip, protocol: Gemini}
			if count, _ := g.trackLocked(gemini, identifyPath("/other", 1024), now, g.cfg.NotFound); count != 1 {
				t.Fatal(count)
			}
			if count, _ := g.trackLocked(key, identifyPath("/last", 1024), now.Add(tc.gap), g.cfg.NotFound); count != tc.count {
				t.Fatal(count)
			}
		})
	}
}

func TestRepeatedAndExcludedPaths(t *testing.T) {
	g, _ := New(DefaultConfig())
	now := time.Unix(1000, 0)
	key := trackKey{ip: netip.MustParseAddr("192.0.2.42"), protocol: HTTP}
	for i := 0; i < 100; i++ {
		path := "/broken"
		if count, _ := g.trackLocked(key, identifyPath(path, 1024), now, g.cfg.NotFound); count != 1 {
			t.Fatal(count)
		}
	}
	g.trackLocked(key, identifyPath("/broken", 1024), now.Add(59*time.Second), g.cfg.NotFound)
	if count, _ := g.trackLocked(key, identifyPath("/new", 1024), now.Add(time.Minute), g.cfg.NotFound); count != 2 {
		t.Fatal(count)
	}
	for _, path := range []string{"/favicon.ico", "/apple-touch-icon-180x180-precomposed.png", "/robots.txt", "/sitemap.xml"} {
		if !g.excluded(path) {
			t.Errorf("missing exclusion for %q", path)
		}
	}
	if g.excluded("/uploads/image.png") || g.excluded("/apple-touch-icon-custom.png") {
		t.Fatal("exclusion too broad")
	}
	cfg := DefaultConfig()
	cfg.ReplaceDefaultExclusions = true
	cfg.AdditionalExcludedPaths = []string{"/custom"}
	g, _ = New(cfg)
	if g.excluded("/favicon.ico") || g.excluded("/apple-touch-icon-180x180.png") || !g.excluded("/custom") {
		t.Fatal("replacement exclusions failed")
	}
}
