package goaway

import (
	"testing"
	"time"
)

func TestConfigAndClock(t *testing.T) {
	cfg := DefaultConfig()
	guard, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NotFound.BanDurations[0] = time.Second
	if guard.cfg.NotFound.BanDurations[0] != 10*time.Minute || DefaultConfig().NotFound.BanDurations[0] != 10*time.Minute {
		t.Fatal("configuration aliases ban durations")
	}
	cfg.NotFound.Threshold = cfg.Limits.PathsPerClient + 1
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted an impossible threshold")
	}
	now := time.Now()
	if got := guard.wallTimeLocked(now); got != now.Round(0) {
		t.Fatalf("clock kept monotonic reading: %v", got)
	}
	if got := guard.wallTimeLocked(now.Add(-time.Hour)); got != now.Round(0) {
		t.Fatalf("clock moved backwards: %v", got)
	}
	if got := guard.wallTimeLocked(now.Add(time.Hour)); got != now.Add(time.Hour).Round(0) {
		t.Fatalf("clock missed a forward adjustment: %v", got)
	}
}
