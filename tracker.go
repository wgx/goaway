package goaway

import (
	"crypto/sha256"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

type trackKey struct {
	ip       netip.Addr
	protocol Protocol
	reason   Reason
}

type trackingRecord struct {
	paths map[pathKey]time.Time
	// Only malformed tracking uses occurrences. Entries are ordered by expiry.
	occurrences []time.Time
}

type pathKey struct {
	path   string
	digest [sha256.Size]byte
	hashed bool
}

func identifyPath(path string, limit int) pathKey {
	if len(path) > limit {
		return pathKey{digest: sha256.Sum256([]byte(path)), hashed: true}
	}
	return pathKey{path: strings.Clone(path)}
}

var browserIcon = regexp.MustCompile(`^/apple-touch-icon-[0-9]{1,4}x[0-9]{1,4}(-precomposed)?\.png$`)

func (g *Guard) excluded(path string) bool {
	if _, ok := g.exclusions[path]; ok {
		return true
	}
	return !g.cfg.ReplaceDefaultExclusions && browserIcon.MatchString(path)
}

func pathExclusions(cfg Config) map[string]struct{} {
	exclusions := make(map[string]struct{})
	if !cfg.ReplaceDefaultExclusions {
		for _, path := range []string{
			"/favicon.ico", "/favicon.png", "/favicon.svg", "/favicon.txt",
			"/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/robots.txt",
			"/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml",
			"/manifest.json", "/manifest.webmanifest", "/site.webmanifest",
		} {
			exclusions[path] = struct{}{}
		}
	}
	for _, path := range cfg.AdditionalExcludedPaths {
		exclusions[path] = struct{}{}
	}
	return exclusions
}

// trackLocked returns the current distinct count and whether capacity allowed
// the observation. The caller consumes the threshold and clears tracking.
func (g *Guard) trackLocked(key trackKey, path pathKey, now time.Time, policy Policy) (int, bool) {
	record, found := g.tracking.get(key, now)
	paths := record.paths
	if !found {
		if len(g.tracking.entries) >= g.cfg.Limits.TrackedClients {
			g.tracking.sweep(now, 16)
			if len(g.tracking.entries) >= g.cfg.Limits.TrackedClients {
				return 0, false
			}
		}
		paths = make(map[pathKey]time.Time)
	}
	for p, deadline := range paths {
		if !now.Before(deadline) {
			delete(paths, p)
		}
	}
	_, exists := paths[path]
	if !exists && len(paths) >= policy.Threshold {
		return len(paths), true
	}
	deadline := now.Add(policy.Window)
	paths[path] = deadline
	g.tracking.set(key, trackingRecord{paths: paths}, deadline, now, g.cfg.Limits.TrackedClients)
	return len(paths), true
}
