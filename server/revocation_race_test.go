package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"opensesame/internal"
)

// A fetch held across a revoking rotation was verified under a credential
// that no longer is: it is refused when the hold ends, and is never handed
// the new epoch's secret.
func TestAFetchHeldAcrossARevocationIsRefused(t *testing.T) {
	s := testHub(t)
	agent := agentSecret("vq", firstEpoch)
	version := decodeList(t, getAllowlist(t, s, "vq", agent, testNonce)).Version

	held := make(chan *http.Response, 1)
	go func() {
		rec := fetchWith(s, "vq", agent, fetchReq{nonce: testNonce2, since: version, wait: 1})
		held <- rec.Result()
	}()
	// Whether the fetch is verified before the revocation or after, the
	// outcome must be the same.
	time.Sleep(100 * time.Millisecond)
	if rec := rotateWith(t, s, "vq", true); rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d", rec.Code)
	}
	resp := <-held
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a fetch under a revoked epoch must be refused, got %d", resp.StatusCode)
	}
}

// A revoked epoch is never offered the current secret, even when the request
// verified under it: only the one before the current epoch is.
func TestRotationIsOnlyOfferedToThePreviousEpoch(t *testing.T) {
	s := testHub(t)
	if rec := rotateWith(t, s, "vq", true); rec.Code != http.StatusOK { // 1 -> 3
		t.Fatalf("revoke: got %d", rec.Code)
	}
	secret := func(e uint32) []byte { return agentSecret("vq", e) }
	if r := s.rotation(internal.PurposeAgent, "vq", firstEpoch, secret); r != nil {
		t.Fatalf("epoch %d was revoked and must be offered nothing, got epoch %d", firstEpoch, r.Epoch)
	}
	if r := s.rotation(internal.PurposeAgent, "vq", firstEpoch+1, secret); r == nil || r.Epoch != firstEpoch+2 {
		t.Fatalf("the previous epoch is offered the current one, got %+v", r)
	}
}

// A knock racing a node's revocation lands wholly before it, and is evicted,
// or wholly after, and is refused: the node is never left allowed.
func TestAKnockRacingARevocationDoesNotSurviveIt(t *testing.T) {
	for trial := 0; trial < 30; trial++ {
		s := testHub(t)
		laptop := nodeSecret("vq", "laptop.local", firstEpoch, 0)
		if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop.local", laptop); rec.Code != http.StatusOK {
			t.Fatalf("knock: got %d", rec.Code)
		}

		stop := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					knockNode(t, s, "vq", "203.0.113.5", "laptop.local", laptop)
				}
			}()
		}
		time.Sleep(time.Millisecond)
		if rec := revoke(t, s, "vq", "laptop.local"); rec.Code != http.StatusOK {
			t.Fatalf("revoke: got %d", rec.Code)
		}
		close(stop)
		wg.Wait()
		if list := currentList(t, s, "vq"); slices.Contains(list, "203.0.113.5") {
			t.Fatalf("trial %d: the revoked node is still allowed: %v", trial, list)
		}
	}
}

// While a rotation is on its way to disk, nobody is told of the new epoch: a
// knock under the previous one waits for the outcome, and when the write
// fails it is answered with no rotation at all.
func TestAnEpochIsNotHandedOutBeforeItIsDurable(t *testing.T) {
	s := testHub(t)
	writing := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.store = testStore(t, filepath.Join(t.TempDir(), "state.json"), func() persistedState {
		once.Do(func() {
			close(writing)
			<-release
		})
		// An epoch that cannot be encoded fails the write, like a full disk.
		state := s.snapshotState()
		state.Replay = map[string]time.Time{"x": time.Unix(1<<62, 0)}
		return state
	})

	rotated := make(chan int, 1)
	go func() { rotated <- rotateWith(t, s, "vq", false).Code }()
	<-writing

	knocked := make(chan internal.KnockReply, 1)
	go func() {
		rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", firstEpoch))
		var reply internal.KnockReply
		if rec.Code == http.StatusOK {
			_ = json.Unmarshal(rec.Body.Bytes(), &reply)
		}
		knocked <- reply
	}()
	select {
	case <-knocked:
		t.Fatal("a knock was answered while the new epoch was still being written")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)

	if code := <-rotated; code != http.StatusInternalServerError {
		t.Fatalf("the write was meant to fail, got %d", code)
	}
	if reply := <-knocked; !reply.OK || reply.Rotation != nil {
		t.Fatalf("the knock must succeed without being offered the epoch that never reached disk: %+v", reply)
	}
}
