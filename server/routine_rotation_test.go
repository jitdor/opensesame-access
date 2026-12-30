package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"opensesame/internal"
)

// routineHub is a hub with routine rotation on, at a cadence the tests move
// each chamber's clock past by hand.
func routineHub(t *testing.T) *server {
	t.Helper()
	s := testHub(t)
	s.rotateEvery = 24 * time.Hour
	return s
}

func setRotated(s *server, name string, at time.Time) {
	s.mu.Lock()
	s.rotated[name] = at
	s.mu.Unlock()
}

func setGraceSeen(s *server, name string, at time.Time) {
	s.mu.Lock()
	s.graceSeen[name] = at
	s.mu.Unlock()
}

// A chamber whose epoch is older than the cadence is re-keyed plainly: the
// previous epoch keeps working and hands the new secret over in band, so a
// peer notices nothing but a log line.
func TestRoutineRotationReKeysADueChamberInBand(t *testing.T) {
	s := routineHub(t)
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("knock: got %d", rec.Code)
	}
	now := time.Now()
	setRotated(s, "vq", now.Add(-25*time.Hour))

	s.rotateDue(now)

	if got := s.epochOf("vq"); got != 2 {
		t.Fatalf("expected a plain rotation to epoch 2, got %d", got)
	}
	rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("the previous epoch must keep working after a routine rotation, got %d", rec.Code)
	}
	var reply internal.KnockReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || reply.Rotation == nil || reply.Rotation.Epoch != 2 {
		t.Fatalf("a peer on the previous epoch should be handed epoch 2 in band, got %+v (%v)", reply, err)
	}
	if rec := knock(t, s, "vq", "203.0.113.6", clientSecret("vq", 2)); rec.Code != http.StatusOK {
		t.Fatalf("the new epoch must verify, got %d", rec.Code)
	}

	// The clock restarted, and the epoch was on disk before rotateDue returned.
	state, err := loadState(s.store.path, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if state.epochs["vq"] != 2 || state.rotated["vq"].Before(now) {
		t.Fatalf("expected epoch 2 and a fresh clock on disk, got epochs %v rotated %v", state.epochs, state.rotated)
	}
	// And it is not rotated again until the cadence has passed once more.
	s.rotateDue(now.Add(time.Hour))
	if got := s.epochOf("vq"); got != 2 {
		t.Fatalf("a chamber rotated an hour ago is not due, got epoch %d", got)
	}
}

// Nothing is rotated before it is due, with routine rotation off, or for a
// chamber the hub has never seen.
func TestRoutineRotationLeavesUndueAndUnknownChambersAlone(t *testing.T) {
	s := routineHub(t)
	now := time.Now()
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("knock: got %d", rec.Code)
	}
	s.rotateDue(now.Add(23 * time.Hour))
	if got := s.epochOf("vq"); got != 1 {
		t.Fatalf("a chamber first seen 23h ago is not due at 24h cadence, got epoch %d", got)
	}
	if got := s.epochOf("mr"); got != 1 {
		t.Fatalf("a chamber never seen must not be touched, got epoch %d", got)
	}
	s.mu.Lock()
	_, known := s.rotated["mr"]
	s.mu.Unlock()
	if known {
		t.Fatal("rotateDue must not register chambers of its own")
	}

	off := testHub(t)
	setRotated(off, "vq", now.Add(-365*24*time.Hour))
	off.rotateDue(now)
	if got := off.epochOf("vq"); got != 1 {
		t.Fatalf("with --rotate-every unset nothing rotates, got epoch %d", got)
	}
}

// A peer still authenticating under the previous epoch has not adopted the
// current one; rotating again would lock it out. The chamber waits, and the
// log says which peer to fix.
func TestRoutineRotationWaitsForAPeerStillOnTheGraceEpoch(t *testing.T) {
	s := routineHub(t)
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}
	// A gatekeeper fetching under epoch 1 after the rotation to 2.
	if rec := getAllowlist(t, s, "vq", agentSecret("vq", 1), testNonce); rec.Code != http.StatusOK {
		t.Fatalf("grace fetch: got %d", rec.Code)
	}
	now := time.Now()
	setRotated(s, "vq", now.Add(-48*time.Hour))

	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	s.rotateDue(now)
	if got := s.epochOf("vq"); got != 2 {
		t.Fatalf("a chamber with a peer on the grace epoch must not rotate, got epoch %d", got)
	}
	if !strings.Contains(logs.String(), "[vq] routine rotation postponed") || !strings.Contains(logs.String(), "epoch 1") {
		t.Fatalf("expected a log line naming the postponement and the epoch, got %q", logs.String())
	}

	// Once that peer has been quiet for the window, the rotation goes ahead.
	setGraceSeen(s, "vq", now.Add(-graceQuiet))
	s.rotateDue(now)
	if got := s.epochOf("vq"); got != 3 {
		t.Fatalf("after the quiet window the chamber rotates, got epoch %d", got)
	}
}

// Only a request under the previous epoch counts as a peer not yet adopted:
// requests under the current epoch, and a chamber just rotated, leave the
// chamber free to rotate on time.
func TestOnlyGraceEpochRequestsHoldRoutineRotationOff(t *testing.T) {
	s := routineHub(t)
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 2)); rec.Code != http.StatusOK {
		t.Fatalf("current-epoch knock: got %d", rec.Code)
	}
	if rec := getAllowlist(t, s, "vq", agentSecret("vq", 2), testNonce); rec.Code != http.StatusOK {
		t.Fatalf("current-epoch fetch: got %d", rec.Code)
	}
	now := time.Now()
	setRotated(s, "vq", now.Add(-48*time.Hour))
	s.rotateDue(now)
	if got := s.epochOf("vq"); got != 3 {
		t.Fatalf("peers on the current epoch do not hold rotation off, got epoch %d", got)
	}

	// A peer seen on the grace epoch before a manual rotation is not what the
	// next rotation would strand: the record is cleared by the rotation.
	if rec := knock(t, s, "vq", "203.0.113.6", clientSecret("vq", 2)); rec.Code != http.StatusOK {
		t.Fatalf("grace knock: got %d", rec.Code)
	}
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}
	s.mu.Lock()
	_, seen := s.graceSeen["vq"]
	s.mu.Unlock()
	if seen {
		t.Fatal("a rotation clears the grace record it supersedes")
	}
}

// A manual rotation restarts the chamber's clock, so routine rotation does not
// follow it with a second one that would retire the epoch just handed out.
func TestManualRotationRestartsTheRoutineClock(t *testing.T) {
	s := routineHub(t)
	now := time.Now()
	setRotated(s, "vq", now.Add(-48*time.Hour))
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}
	s.rotateDue(now)
	if got := s.epochOf("vq"); got != 2 {
		t.Fatalf("a chamber rotated by hand just now is not due, got epoch %d", got)
	}
}

// The rotation clock survives a restart; a file from before routine rotation
// existed starts every chamber it knows an epoch for at the moment it is
// adopted, and a clock in the future is clamped rather than honoured.
func TestRotationClockPersistsAndIsAdopted(t *testing.T) {
	s := routineHub(t)
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}
	state, err := loadState(s.store.path, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if at, ok := state.rotated["vq"]; !ok || time.Since(at) > time.Minute {
		t.Fatalf("the clock should be on disk, got %v", state.rotated)
	}

	now := time.Now()
	old := loaded{
		epochs:  map[string]uint32{"mr": 3, "vq": 2},
		rotated: map[string]time.Time{"vq": now.Add(-time.Hour)},
	}
	fresh := testHub(t)
	fresh.adopt(old, now)
	fresh.mu.Lock()
	defer fresh.mu.Unlock()
	if at := fresh.rotated["mr"]; !at.Equal(now) {
		t.Fatalf("a chamber with an epoch but no clock starts now, got %v", at)
	}
	if at := fresh.rotated["vq"]; !at.Equal(now.Add(-time.Hour)) {
		t.Fatalf("adopt keeps the clock the file carried, got %v", at)
	}
}

// loadState clamps a future rotation time and drops an invalid chamber name.
func TestLoadStateSanitisesTheRotationClock(t *testing.T) {
	s := routineHub(t)
	now := time.Now()
	setRotated(s, "vq", now.Add(48*time.Hour))
	setRotated(s, "bad name/", now)
	if err := s.store.flush(); err != nil {
		t.Fatal(err)
	}
	state, err := loadState(s.store.path, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if at := state.rotated["vq"]; at.After(time.Now()) {
		t.Fatalf("a future clock must be clamped, got %v", at)
	}
	if _, ok := state.rotated["bad name/"]; ok {
		t.Fatal("an invalid chamber name must not be restored")
	}
}
