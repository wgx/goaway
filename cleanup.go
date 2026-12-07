package goaway

import "time"

func (g *Guard) startCleanup() {
	if g.cfg.CleanupInterval == 0 {
		return
	}
	g.stop = make(chan struct{})
	g.done = make(chan struct{})
	go func() {
		defer close(g.done)
		ticker := time.NewTicker(g.cfg.CleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				sample := g.cfg.Clock()
				g.mu.Lock()
				now := g.wallTimeLocked(sample)
				g.tracking.sweep(now, 64)
				g.bans.sweep(now, 64)
				g.offences.sweep(now, 64)
				g.mu.Unlock()
			case <-g.stop:
				return
			}
		}
	}()
}
