package goaway

import (
	"net/netip"
	"time"
)

// ObserveMalformed records a request-line parse failure for a verified client.
// A resulting ban applies to subsequent requests across protocols.
func (g *Guard) ObserveMalformed(ip netip.Addr, protocol Protocol) {
	policy := g.cfg.Malformed
	ip = normalizeIP(ip)
	if policy == nil || policy.Disabled || !ip.IsValid() || !validProtocol(protocol) {
		return
	}
	if decision, trusted := g.staticDecision(ip); trusted || decision.Rejected() {
		return
	}
	sample := g.cfg.Clock()
	g.mu.Lock()
	now := g.wallTimeLocked(sample)
	var event, diagnostic Event
	if !g.activeBanLocked(ip, now).Rejected() {
		g.counters.malformedObservations.Add(1)
		event, diagnostic = g.observeMalformedLocked(ip, protocol, now, *policy)
	}
	g.mu.Unlock()
	g.emit(event)
	g.emit(diagnostic)
}

func (g *Guard) observeMalformedLocked(ip netip.Addr, protocol Protocol, now time.Time, policy Policy) (event, diagnostic Event) {
	key := trackKey{ip: ip, reason: MalformedRequest}
	record, found := g.tracking.get(key, now)
	if !found && len(g.tracking.entries) >= g.cfg.Limits.TrackedClients {
		g.tracking.sweep(now, 16)
		if len(g.tracking.entries) >= g.cfg.Limits.TrackedClients {
			return Event{}, g.capacityLocked(now)
		}
	}
	occurrences := record.occurrences
	expired := 0
	for expired < len(occurrences) && !now.Before(occurrences[expired]) {
		expired++
	}
	// Keep room for the newest occurrence even if a full ban table prevented
	// the last attempt. The exact rolling window only needs the newest threshold.
	expired = max(expired, len(occurrences)-policy.Threshold+1)
	occurrences = occurrences[:copy(occurrences, occurrences[expired:])]
	deadline := now.Add(policy.Window)
	occurrences = append(occurrences, deadline)
	g.tracking.set(key, trackingRecord{occurrences: occurrences}, deadline, now, g.cfg.Limits.TrackedClients)
	if len(occurrences) == policy.Threshold {
		hit := trigger{key: key, protocol: protocol, reason: MalformedRequest, policy: policy, count: len(occurrences)}
		var full bool
		_, event, full = g.banLocked(now, hit, 0)
		if full {
			diagnostic = g.capacityLocked(now)
		}
	}
	return event, diagnostic
}
