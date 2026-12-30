package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"opensesame/internal"
)

// A rotation used to be signed over nothing but the chamber name, so a
// captured request could be posted again for the rest of its window: each
// replay bumped the epoch and answered with the chamber's fresh secrets. The
// signature now covers a fresh nonce and is accepted once.
func TestCapturedRotationCannotBeReplayed(t *testing.T) {
	s := testHub(t)
	req := rotateRequest(t, "vq", false, testMaster)
	body, sig := drain(t, req), req.Header.Get(internal.AuthHeader)

	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, signedRotate("vq", body, sig))
	if rec.Code != http.StatusOK {
		t.Fatalf("first rotation: got %d, body %q", rec.Code, rec.Body.String())
	}
	var first rotateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &first); err != nil {
		t.Fatal(err)
	}

	rec = httptest.NewRecorder()
	mux(s).ServeHTTP(rec, signedRotate("vq", body, sig))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a replayed rotation must be refused like a forgery, got %d, body %q", rec.Code, rec.Body.String())
	}
	if got := s.epochOf("vq"); got != first.Epoch {
		t.Fatalf("a replay must not move the epoch: expected %d, got %d", first.Epoch, got)
	}
	// Still refused as one captured request, not as the same body with a new
	// signature: the nonce is bound, so only a holder of the master can mint one.
	rec = httptest.NewRecorder()
	mux(s).ServeHTTP(rec, signedRotate("vq", body, internal.Sign(clientSecret("vq", 1), internal.RotateMessage("vq", body), time.Now())))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("re-signing a captured body under another credential must fail, got %d", rec.Code)
	}
}

// The replay memory outlives a restart, so a rotation captured just before one
// is no more replayable than any other.
func TestRotationReplayMemorySurvivesRestart(t *testing.T) {
	s := testHub(t)
	path := s.store.path
	req := rotateRequest(t, "vq", false, testMaster)
	body, sig := drain(t, req), req.Header.Get(internal.AuthHeader)

	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, signedRotate("vq", body, sig))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation: got %d, body %q", rec.Code, rec.Body.String())
	}
	// Rotation flushes the state file before it answers, so the memory is on
	// disk already.
	state, err := loadState(path, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	restarted := newServer(testMaster, 10*time.Minute, time.Hour, "CF-Connecting-IP", nil)
	restarted.store = testStore(t, filepath.Join(t.TempDir(), "state.json"), restarted.snapshotState)
	restarted.adopt(state, time.Now())

	rec = httptest.NewRecorder()
	mux(restarted).ServeHTTP(rec, signedRotate("vq", body, sig))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a rotation captured before a restart must still be refused after it, got %d", rec.Code)
	}
	if got := restarted.epochOf("vq"); got != 2 {
		t.Fatalf("expected the restored epoch 2 untouched, got %d", got)
	}
}

// Whether a rotation revokes is part of what is signed. A captured plain
// rotation cannot be upgraded into one that retires every issued credential,
// and the query string, where the flag used to live, is ignored.
func TestRevokeIsBoundIntoTheRotationSignature(t *testing.T) {
	s := testHub(t)

	// Signed as plain, posted as revoking.
	plain := rotateRequest(t, "vq", false, testMaster)
	body, sig := drain(t, plain), plain.Header.Get(internal.AuthHeader)
	var req internal.RotateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	req.Revoke = true
	forged, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, signedRotate("vq", forged, sig))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("flipping revoke under a plain signature must fail, got %d", rec.Code)
	}
	if got := s.epochOf("vq"); got != firstEpoch {
		t.Fatalf("a refused rotation must not move the epoch, got %d", got)
	}

	// The genuine plain request, with the old query parameter appended, stays
	// plain: the epoch advances by one and the previous one keeps working.
	withQuery := signedRotate("vq", body, sig)
	withQuery.URL.RawQuery = "revoke=1"
	rec = httptest.NewRecorder()
	mux(s).ServeHTTP(rec, withQuery)
	if rec.Code != http.StatusOK {
		t.Fatalf("plain rotation: got %d, body %q", rec.Code, rec.Body.String())
	}
	var rot rotateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rot); err != nil {
		t.Fatal(err)
	}
	if !rot.PreviousEpochValid || rot.Epoch != firstEpoch+1 {
		t.Fatalf("the query string must not revoke: got %+v", rot)
	}
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", firstEpoch)); rec.Code != http.StatusOK {
		t.Fatalf("the previous epoch should still work after a plain rotation, got %d", rec.Code)
	}
}

// A rotation is an agent-style request: it announces its protocol generation
// and carries a well-formed nonce, and is refused before any credential is
// looked at when it does not. The bodiless form of the previous protocol
// generation is therefore refused too.
func TestRotationRequiresProtocolAndNonce(t *testing.T) {
	s := testHub(t)
	send := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux(s).ServeHTTP(rec, req)
		return rec
	}

	noProtocol := rotateRequest(t, "vq", false, testMaster)
	noProtocol.Header.Del(internal.ProtocolHeader)
	if rec := send(noProtocol); rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("a rotation from another protocol generation gets 426, got %d", rec.Code)
	}

	for name, body := range map[string]string{
		"no body":          "",
		"no nonce":         `{"revoke":false}`,
		"short nonce":      `{"nonce":"abc"}`,
		"unknown field":    `{"nonce":"` + testNonce + `","epoch":2}`,
		"trailing garbage": `{"nonce":"` + testNonce + `"}{}`,
	} {
		b := []byte(body)
		rec := send(signedRotate("vq", b, internal.Sign(testMaster, internal.RotateMessage("vq", b), time.Now())))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d, body %q", name, rec.Code, rec.Body.String())
		}
	}
	if got := s.epochOf("vq"); got != firstEpoch {
		t.Fatalf("no malformed rotation may move the epoch, got %d", got)
	}
}

// A rotation's signature is bound to its chamber: one minted for vq does not
// rotate mr.
func TestRotationSignatureIsBoundToItsChamber(t *testing.T) {
	s := testHub(t)
	req := rotateRequest(t, "vq", false, testMaster)
	body, sig := drain(t, req), req.Header.Get(internal.AuthHeader)

	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, signedRotate("mr", body, sig))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("another chamber must not accept this signature, got %d", rec.Code)
	}
	if got := s.epochOf("mr"); got != firstEpoch {
		t.Fatalf("mr must be untouched, got epoch %d", got)
	}
}

// drain reads a built request's body so a test can post the same bytes again.
func drain(t *testing.T, req *http.Request) []byte {
	t.Helper()
	body := make([]byte, 0, maxKnockBody)
	buf := make([]byte, 512)
	for {
		n, err := req.Body.Read(buf)
		body = append(body, buf[:n]...)
		if err != nil {
			break
		}
	}
	return body
}
