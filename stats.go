package goaway

import (
	"net/netip"
	"sync/atomic"
	"time"
)

// Stats is a snapshot of cumulative counters and current live record counts.
type Stats struct {
	EvaluatedRequests     uint64
	StaticRejections      uint64
	DynamicRejections     uint64
	ExploitRejections     uint64
	MissingBans           uint64
	ExploitBans           uint64
	MalformedBans         uint64
	MalformedObservations uint64
	ExcludedObservations  uint64
	CapacityExhaustions   uint64
	ActiveBans            int
	TrackedClients        int
}

type counters struct {
	evaluated             atomic.Uint64
	static                atomic.Uint64
	dynamic               atomic.Uint64
	exploit               atomic.Uint64
	missingBans           atomic.Uint64
	exploitBans           atomic.Uint64
	malformedBans         atomic.Uint64
	malformedObservations atomic.Uint64
	excluded              atomic.Uint64
	capacity              atomic.Uint64
}

// Stats returns a concurrency-safe snapshot. Counters may change while the
// snapshot is collected. CheckIP preflight calls do not increment them.
func (g *Guard) Stats() Stats {
	sample := g.cfg.Clock()
	g.mu.Lock()
	now := g.wallTimeLocked(sample)
	var active int
	for elem := g.bans.queue.Front(); elem != nil; elem = elem.Next() {
		if now.Before(elem.Value.(*timedEntry[netip.Addr, Reason]).deadline) {
			active++
		}
	}
	clients := make(map[netip.Addr]struct{})
	for elem := g.tracking.queue.Front(); elem != nil; elem = elem.Next() {
		entry := elem.Value.(*timedEntry[trackKey, trackingRecord])
		if now.Before(entry.deadline) {
			clients[entry.key.ip] = struct{}{}
		}
	}
	g.mu.Unlock()
	return Stats{
		EvaluatedRequests:     g.counters.evaluated.Load(),
		StaticRejections:      g.counters.static.Load(),
		DynamicRejections:     g.counters.dynamic.Load(),
		ExploitRejections:     g.counters.exploit.Load(),
		MissingBans:           g.counters.missingBans.Load(),
		ExploitBans:           g.counters.exploitBans.Load(),
		MalformedBans:         g.counters.malformedBans.Load(),
		MalformedObservations: g.counters.malformedObservations.Load(),
		ExcludedObservations:  g.counters.excluded.Load(),
		CapacityExhaustions:   g.counters.capacity.Load(),
		ActiveBans:            active, TrackedClients: len(clients),
	}
}

func (g *Guard) countRejection(decision Decision) {
	switch decision.Reason {
	case StaticBlock:
		g.counters.static.Add(1)
	case MissingScan, ExploitScan, MalformedRequest:
		g.counters.dynamic.Add(1)
	case ExploitRequest:
		g.counters.exploit.Add(1)
	}
}

func (g *Guard) capacityLocked(now time.Time) Event {
	g.counters.capacity.Add(1)
	if g.cfg.Log != nil && (g.nextCapacity.IsZero() || !now.Before(g.nextCapacity)) {
		g.nextCapacity = now.Add(time.Minute)
		return Event{Kind: "capacity_exhausted"}
	}
	return Event{}
}

func (g *Guard) reportInvalidIP() {
	if g.cfg.Log == nil {
		return
	}
	sample := g.cfg.Clock()
	g.mu.Lock()
	now := g.wallTimeLocked(sample)
	var event Event
	if g.nextInvalidIP.IsZero() || !now.Before(g.nextInvalidIP) {
		g.nextInvalidIP = now.Add(time.Minute)
		event.Kind = "unresolved_client_ip"
	}
	g.mu.Unlock()
	g.emit(event)
}
