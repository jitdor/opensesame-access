package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"opensesame/internal"
)

func newTestChamber() *chamber {
	return newChamber("vq", 10*time.Minute, "CF-Connecting-IP", nil)
}

func (c *chamber) knock(ip, name string) {
	c.record(ip, familyOf(ip), internal.KnockRequest{Name: name}, time.Now())
}

func TestExpirySweepsAndRetractsAnnouncement(t *testing.T) {
	c := newTestChamber()
	c.knock("203.0.113.7", "老师")
	c.sync()
	if !c.announced["老师"] {
		t.Fatal("expected the node to be announced after registering")
	}

	c.entries["203.0.113.7"] = entry{name: "老师", prefix: 32, lastSeen: time.Now().Add(-11 * time.Minute), expires: time.Now().Add(-time.Minute)}
	c.sync()

	if c.announced["老师"] {
		t.Fatal("expected the announcement to be retracted after expiry")
	}
	if list := c.allowlist(context.Background(), 0, 0); len(list.Entries) != 0 {
		t.Fatalf("expected the expired address to leave the allowlist, got %+v", list)
	}
}

// A dual-stack node shares one label, so it announces once, not per family.
func TestDualStackNodeCountsAsOneNode(t *testing.T) {
	c := newTestChamber()
	c.knock("203.0.113.7", "老师")
	c.knock("2001:db8::7", "老师")
	c.sync()

	if len(c.announced) != 1 || !c.announced["老师"] {
		t.Fatalf("expected exactly one announced node, got %v", c.announced)
	}
	list := c.allowlist(context.Background(), 0, 0)
	if len(list.Entries) != 2 {
		t.Fatalf("expected one address per family, got %+v", list)
	}
}

// The version only moves when the address set actually changes, so an idle
// refresh does not wake every gatekeeper.
func TestVersionOnlyBumpsWhenTheSetChanges(t *testing.T) {
	c := newTestChamber()
	c.sync()
	empty := c.allowlist(context.Background(), 0, 0).Version

	c.knock("203.0.113.5", "老师")
	c.sync()
	afterAdd := c.allowlist(context.Background(), 0, 0).Version
	if afterAdd == empty {
		t.Fatal("expected the version to bump when an address was added")
	}

	c.knock("203.0.113.5", "老师") // same address again
	c.sync()
	if got := c.allowlist(context.Background(), 0, 0).Version; got != afterAdd {
		t.Fatalf("expected an unchanged set to keep version %d, got %d", afterAdd, got)
	}
}

// A waiting gatekeeper is released as soon as a new client is admitted.
func TestLongPollWakesOnChange(t *testing.T) {
	c := newTestChamber()
	c.sync()
	current := c.allowlist(context.Background(), 0, 0).Version

	done := make(chan internal.AllowlistReply, 1)
	go func() { done <- c.allowlist(context.Background(), current, 5*time.Second) }()

	time.Sleep(20 * time.Millisecond) // let the waiter park
	c.knock("203.0.113.5", "老师")
	c.sync()

	select {
	case resp := <-done:
		if resp.Version == current {
			t.Fatalf("long-poll returned the same version %d", resp.Version)
		}
		if len(resp.Entries) != 1 {
			t.Fatalf("expected the new address in the response, got %+v", resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("long-poll did not wake when the allowlist changed")
	}
}

func TestLongPollTimesOutQuietly(t *testing.T) {
	c := newTestChamber()
	c.sync()
	current := c.allowlist(context.Background(), 0, 0).Version

	start := time.Now()
	resp := c.allowlist(context.Background(), current, 100*time.Millisecond)
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("returned after %s, expected to wait the full timeout", elapsed)
	}
	if resp.Version != current {
		t.Fatalf("expected version to stay at %d, got %d", current, resp.Version)
	}
}

// Persistence is driven by the chamber's dirty hook, and a refresh that leaves
// the address set unchanged publishes nothing — so it has to mark the state
// dirty itself, or the refreshed timestamp never reaches disk.
func TestRefreshMarksStateDirty(t *testing.T) {
	c := newTestChamber()
	var mu sync.Mutex
	writes := 0
	c.dirty = func() { mu.Lock(); writes++; mu.Unlock() }

	c.knock("203.0.113.5", "老师")
	c.sync()
	mu.Lock()
	afterAdd := writes
	mu.Unlock()

	c.knock("203.0.113.5", "老师") // same address, new timestamp
	c.sync()

	mu.Lock()
	defer mu.Unlock()
	if writes == afterAdd {
		t.Fatal("a refresh of an already-listed address must mark the state dirty")
	}
}

// Every lease is bounded by the server's lease ahead, whatever the entry's own
// expiry, so an unreachable server cannot keep an address allowed.
func TestLeasesAreBoundedAhead(t *testing.T) {
	c := newTestChamber()
	c.knock("203.0.113.5", "")
	c.sync()
	list := c.allowlist(context.Background(), 0, 0)
	limit := time.Now().Unix() + internal.LeaseSeconds
	if len(list.Entries) != 1 || list.Entries[0].ExpiresAt > limit || list.LeaseUntil > limit {
		t.Fatalf("a lease must not reach past %d: %+v", limit, list)
	}
}
