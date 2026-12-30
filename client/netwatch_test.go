package main

import (
	"testing"
	"time"
)

func ticks(wall, mono []time.Duration) []reading {
	start := time.Unix(1_800_000_000, 0)
	var out []reading
	for i := range wall {
		out = append(out, reading{wall: start.Add(wall[i]), mono: mono[i]})
	}
	return out
}

func TestWatcherStaysQuietWhileNothingChanges(t *testing.T) {
	s := 5 * time.Second
	reads := ticks([]time.Duration{0, s, 2 * s}, []time.Duration{0, s, 2 * s})
	i := 0
	w := newNetworkWatcher(func() string { return "a" }, func() reading { return reads[i] })
	for i = 1; i < 3; i++ {
		if why := w.check(); why != "" {
			t.Fatalf("got %q", why)
		}
	}
}

func TestWatcherNoticesChangedAddresses(t *testing.T) {
	s := 5 * time.Second
	var seen []string
	prints := []string{"wifi=10.0.0.5", "wifi=10.0.0.5", "lte=100.64.1.9", "lte=100.64.1.9"}
	reads := ticks([]time.Duration{0, s, 2 * s, 3 * s}, []time.Duration{0, s, 2 * s, 3 * s})
	i := 0
	w := newNetworkWatcher(func() string { return prints[i] }, func() reading { return reads[i] })
	for i = 1; i < 4; i++ {
		seen = append(seen, w.check())
	}
	if seen[0] != "" || seen[1] != "network addresses changed" || seen[2] != "" {
		t.Fatalf("got %q", seen)
	}
}

func TestWatcherNoticesAWakeFromSleepWhenOnlyTheWallClockMoved(t *testing.T) {
	s := 5 * time.Second
	prints := []string{"a", "a"}
	// Eight hours on the wall clock, five seconds on the process's own.
	reads := ticks([]time.Duration{0, 8 * time.Hour}, []time.Duration{0, s})
	i := 0
	w := newNetworkWatcher(func() string { return prints[i] }, func() reading { return reads[i] })
	i = 1
	if why := w.check(); why != "resumed from sleep" {
		t.Fatalf("got %q", why)
	}
}

func TestWatcherNoticesAWakeWhenBothClocksStopped(t *testing.T) {
	s := 5 * time.Second
	reads := ticks([]time.Duration{0, time.Minute}, []time.Duration{0, time.Minute})
	i := 0
	w := newNetworkWatcher(func() string { return "a" }, func() reading { return reads[i] })
	i = 1
	if why := w.check(); why != "resumed from sleep" {
		t.Fatalf("got %q (a %v gap on a %v tick)", why, time.Minute, s)
	}
}

func TestWatcherIgnoresASmallClockStep(t *testing.T) {
	s := 5 * time.Second
	// NTP nudges the wall clock by two seconds.
	reads := ticks([]time.Duration{0, s + 2*time.Second}, []time.Duration{0, s})
	i := 0
	w := newNetworkWatcher(func() string { return "a" }, func() reading { return reads[i] })
	i = 1
	if why := w.check(); why != "" {
		t.Fatalf("got %q", why)
	}
}
