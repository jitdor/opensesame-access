package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"opensesame/internal"
)

// A refresh from an address that is already listed must still reach disk on its
// own. lastSeen is what a restart uses to decide the entry is still alive, so a
// long-lived client that only ever refreshes would be discarded as expired even
// though it never went away.
func TestARefreshReachesTheStateFile(t *testing.T) {
	s := testHub(t)
	path := filepath.Join(t.TempDir(), "state.json")
	s.store = testStore(t, path, s.snapshotState)

	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("register: got %d", rec.Code)
	}
	// Let the write the first knock scheduled finish, so from here on only the
	// refresh can move the file.
	waitFor(t, 5*time.Second, "the first knock to be persisted", func() bool {
		if _, err := os.Stat(path); err != nil {
			return false
		}
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		return !s.store.pending
	})

	// Backdate the entry and save it, as if this client had been quietly
	// refreshing for most of its expiry window.
	c, ok := s.lookup("vq")
	if !ok {
		t.Fatal("chamber should exist")
	}
	c.mu.Lock()
	c.entries["203.0.113.5"] = entry{name: "老师", prefix: 32, lastSeen: time.Now().Add(-9 * time.Minute), expires: time.Now().Add(time.Minute)}
	c.mu.Unlock()
	if err := s.store.flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	// A plain refresh: the address set does not change, so nothing is published.
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("refresh: got %d", rec.Code)
	}

	waitFor(t, 5*time.Second, "the refresh to reach the state file (a restart would drop this client)", func() bool {
		state, err := loadState(path, 10*time.Minute)
		return err == nil && time.Since(state.chambers["vq"]["203.0.113.5"].lastSeen) < time.Minute
	})
}

func waitFor(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Rotation must not report success before the new epoch is durable: the
// response hands out credentials that stop working if the epoch rolls back.
func TestRotationIsDurableBeforeItReplies(t *testing.T) {
	s := testHub(t)
	path := filepath.Join(t.TempDir(), "state.json")
	s.store = testStore(t, path, s.snapshotState)

	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d, body %q", rec.Code, rec.Body.String())
	}

	// No sleep: by the time the response is written the file must already say 2.
	state, err := loadState(path, 10*time.Minute)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if state.epochs["vq"] != 2 {
		t.Fatalf("expected epoch 2 on disk, got %d", state.epochs["vq"])
	}
}

// A hub that cannot persist must not claim the chamber was re-keyed, and must
// leave the epoch where the last durable state left it.
func TestFailedPersistRollsRotationBack(t *testing.T) {
	s := testHub(t)
	// A path whose parent is a file, not a directory: MkdirAll fails, so does
	// every write.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "notadir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("setup: %v", err)
	}
	s.store = testStore(t, filepath.Join(blocker, "state.json"), s.snapshotState)

	if rec := rotate(t, s, "vq"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when the epoch cannot be persisted, got %d", rec.Code)
	}
	if got := s.epochOf("vq"); got != firstEpoch {
		t.Fatalf("expected the epoch to roll back to %d, got %d", firstEpoch, got)
	}
	// The credential the caller already holds must still work.
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", firstEpoch)); rec.Code != http.StatusOK {
		t.Fatalf("epoch %d should still verify after a failed rotation, got %d", firstEpoch, rec.Code)
	}
}

// rotate performs an authenticated plain rotation of one chamber.
func rotate(t *testing.T, s *server, chamber string) *httptest.ResponseRecorder {
	t.Helper()
	return rotateWith(t, s, chamber, false)
}

// rotateWith performs an authenticated rotation, revoking the previous epoch
// when asked.
func rotateWith(t *testing.T, s *server, chamber string, revoke bool) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, rotateRequest(t, chamber, revoke, testMaster))
	return rec
}

// rotateRequest builds a rotation for chamber: a body with a fresh nonce and
// the revoke flag, signed under secret over its exact bytes, as an operator
// would send it.
func rotateRequest(t *testing.T, chamber string, revoke bool, secret []byte) *http.Request {
	t.Helper()
	nonce, err := internal.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(internal.RotateRequest{Nonce: nonce, Revoke: revoke})
	if err != nil {
		t.Fatal(err)
	}
	return signedRotate(chamber, body, internal.Sign(secret, internal.RotateMessage(chamber, body), time.Now()))
}

// signedRotate is a rotation carrying exactly these bytes and this signature.
func signedRotate(chamber string, body []byte, sig string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/"+chamber+"/rotate", bytes.NewReader(body))
	req.Header.Set(internal.ProtocolHeader, strconv.Itoa(internal.Protocol))
	req.Header.Set(internal.AuthHeader, sig)
	return req
}

// A hub with nowhere to write cannot honour a rotation: the epoch would be gone
// at the next restart and the credentials in the response would stop working.
// Saying no is better than handing out something that only looks durable.
func TestRotationIsRefusedWithoutAStateFile(t *testing.T) {
	s := testHub(t)
	s.store = newStateStore("", s.snapshotState)

	rec := rotate(t, s, "vq")
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 without a state file, got %d", rec.Code)
	}
	if got := s.epochOf("vq"); got != firstEpoch {
		t.Fatalf("a refused rotation must not move the epoch, got %d", got)
	}
}

// Rotation is one transaction: allocate, persist, answer. Concurrent callers
// queue behind each other, so every 200 carries an epoch that was durable when
// it was sent, and no two responses can share one.
func TestConcurrentRotationsAreSerialised(t *testing.T) {
	s := testHub(t)
	path := filepath.Join(t.TempDir(), "state.json")

	// Record the epoch each persisted snapshot carried. Serialised, that is one
	// entry per rotation and no repeats: a write that saw two bumps at once
	// would mean a response went out over an epoch already superseded on disk.
	var mu sync.Mutex
	var persisted []uint32
	s.store = testStore(t, path, func() persistedState {
		state := s.snapshotState()
		mu.Lock()
		persisted = append(persisted, state.Epochs["vq"])
		mu.Unlock()
		return state
	})

	const rotations = 8
	returned := make(chan uint32, rotations)
	var wg sync.WaitGroup
	for i := 0; i < rotations; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := rotate(t, s, "vq")
			if rec.Code != http.StatusOK {
				t.Errorf("rotate: got %d, body %q", rec.Code, rec.Body.String())
				return
			}
			var rot rotateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &rot); err != nil {
				t.Errorf("decode: %v", err)
				return
			}
			returned <- rot.Epoch
		}()
	}
	wg.Wait()
	close(returned)

	seen := map[uint32]bool{}
	var highest uint32
	for epoch := range returned {
		if seen[epoch] {
			t.Fatalf("epoch %d was handed to two callers", epoch)
		}
		seen[epoch] = true
		if epoch > highest {
			highest = epoch
		}
	}
	if len(seen) != rotations || highest != firstEpoch+rotations {
		t.Fatalf("expected epochs %d..%d, got %v", firstEpoch+1, firstEpoch+rotations, seen)
	}

	mu.Lock()
	defer mu.Unlock()
	for epoch := firstEpoch + 1; epoch <= firstEpoch+rotations; epoch++ {
		if !slices.Contains(persisted, epoch) {
			t.Fatalf("epoch %d was returned to a caller but never reached disk on its own: %v", epoch, persisted)
		}
	}
	if state, err := loadState(path, 10*time.Minute); err != nil || state.epochs["vq"] != highest {
		t.Fatalf("the file should end at epoch %d, got %v (%v)", highest, state.epochs, err)
	}
}
