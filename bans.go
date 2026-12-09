package goaway

import (
	"net/netip"
	"time"
)

type offenceKey struct {
	ip     netip.Addr
	reason Reason
}

type trigger struct {
	key      trackKey
	protocol Protocol
	reason   Reason
	policy   Policy
	count    int
}

func (g *Guard) banDurationLocked(now time.Time, hit trigger) (time.Duration, int) {
	offence, _ := g.offences.get(offenceKey{ip: hit.key.ip, reason: hit.reason}, now)
	// Saturate the offence count at the final configured escalation step.
	offence = min(offence+1, len(hit.policy.BanDurations))
	return hit.policy.BanDurations[offence-1], offence
}

func (g *Guard) banLocked(now time.Time, hit trigger, minimum time.Duration) (Decision, Event, bool) {
	duration, offence := g.banDurationLocked(now, hit)
	duration = max(duration, minimum)
	until := now.Add(duration)
	if !g.bans.set(hit.key.ip, hit.reason, until, now, g.cfg.Limits.Bans) {
		return Decision{}, Event{}, true
	}
	key := offenceKey{ip: hit.key.ip, reason: hit.reason}
	retained := g.offences.set(key, offence, until.Add(hit.policy.OffenceRetention), now, g.cfg.Limits.Offences)
	g.tracking.remove(hit.key)
	event := Event{
		Kind: "ban_created", IP: hit.key.ip, Reason: hit.reason,
		Window: hit.policy.Window, Duration: duration, Offence: offence,
	}
	if validProtocol(hit.protocol) {
		event.Protocol = hit.protocol
	}
	switch hit.reason {
	case ExploitScan:
		g.counters.exploitBans.Add(1)
		event.DistinctPaths = hit.count
	case MissingScan:
		g.counters.missingBans.Add(1)
		event.DistinctPaths = hit.count
	case MalformedRequest:
		g.counters.malformedBans.Add(1)
		event.Occurrences = hit.count
	}
	return Decision{Reason: hit.reason, Remaining: duration}, event, !retained
}

func (g *Guard) activeBanLocked(ip netip.Addr, now time.Time) Decision {
	if reason, ok := g.bans.get(ip, now); ok {
		entry := g.bans.entries[ip].Value.(*timedEntry[netip.Addr, Reason])
		return Decision{Reason: reason, Remaining: entry.deadline.Sub(now)}
	}
	return Decision{}
}

func (g *Guard) staticDecision(ip netip.Addr) (Decision, bool) {
	if containsIP(g.trusted, ip) {
		return Decision{}, true
	}
	if containsIP(g.blocked, ip) {
		return Decision{Reason: StaticBlock}, false
	}
	return Decision{}, false
}

// CheckIP checks static blocks and active bans without observing a path or
// counting an evaluated request. It can be used before a TLS handshake.
func (g *Guard) CheckIP(ip netip.Addr) Decision {
	ip = normalizeIP(ip)
	if !ip.IsValid() {
		return Decision{}
	}
	if decision, trusted := g.staticDecision(ip); trusted || decision.Rejected() {
		return decision
	}
	now := g.cfg.Clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.activeBanLocked(ip, g.wallTimeLocked(now))
}

func (g *Guard) missingLocked(req Request, path pathKey, now time.Time) (trigger, bool) {
	key := trackKey{ip: req.IP, protocol: req.Protocol, reason: MissingScan}
	count, stored := g.trackLocked(key, path, now, g.cfg.NotFound)
	if count < g.cfg.NotFound.Threshold {
		return trigger{}, !stored
	}
	return trigger{key: key, protocol: req.Protocol, reason: MissingScan, policy: g.cfg.NotFound, count: count}, !stored
}

// ObserveMissing records a missing response after Evaluate allowed a request.
// Supply the same trusted IP, protocol and parsed path used for Evaluate.
// A ban created here applies to subsequent requests.
func (g *Guard) ObserveMissing(req Request) {
	req.IP = normalizeIP(req.IP)
	if !req.IP.IsValid() || g.cfg.NotFound.Disabled || !validProtocol(req.Protocol) {
		return
	}
	if decision, trusted := g.staticDecision(req.IP); trusted || decision.Rejected() {
		return
	}
	if g.excluded(req.Path) {
		g.counters.excluded.Add(1)
		return
	}
	path := identifyPath(req.Path, g.cfg.Limits.PathBytes)
	sample := g.cfg.Clock()
	g.mu.Lock()
	now := g.wallTimeLocked(sample)
	var event, diagnostic Event
	if !g.activeBanLocked(req.IP, now).Rejected() {
		hit, full := g.missingLocked(req, path, now)
		if hit.reason != "" {
			var banFull bool
			_, event, banFull = g.banLocked(now, hit, 0)
			full = full || banFull
		}
		if full {
			diagnostic = g.capacityLocked(now)
		}
	}
	g.mu.Unlock()
	g.emit(event)
	g.emit(diagnostic)
}

func validProtocol(protocol Protocol) bool {
	return protocol == HTTP || protocol == Gemini
}

func (g *Guard) emit(event Event) {
	if event.Kind != "" && g.cfg.Log != nil {
		g.cfg.Log(event)
	}
}
