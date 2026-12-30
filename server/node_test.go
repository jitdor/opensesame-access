package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"opensesame/internal"
)

func nodeSecret(chamber, node string, epoch, gen uint32) []byte {
	return internal.DeriveNodeSecret(testMaster, chamber, node, epoch, gen)
}

// knockNode knocks as a node, under whatever secret the caller holds.
func knockNode(t *testing.T, s *server, chamber, ip, node string, secret []byte) *httptest.ResponseRecorder {
	t.Helper()
	return knockAs(t, s, chamber, ip, secret, internal.KnockRequest{Node: node})
}

// leaveNode posts a leave naming a node, signed under secret.
func leaveNode(t *testing.T, s *server, chamber, ip, node string, secret []byte) *httptest.ResponseRecorder {
	t.Helper()
	nonce, err := internal.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(internal.LeaveRequest{Nonce: nonce, Node: node})
	if err != nil {
		t.Fatal(err)
	}
	sig := internal.Sign(secret, internal.RequestMessage(internal.LabelLeave, internal.ChamberScope(chamber), "4", body), time.Now())
	return postPath(s, "/"+chamber+"/leave", ip, signed{string(body), sig})
}

// revokeRequest builds a revocation of one node, signed under secret over a
// body with a fresh nonce, as an operator would send it.
func revokeRequest(t *testing.T, chamber, node string, secret []byte) *http.Request {
	t.Helper()
	nonce, err := internal.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(internal.RevokeRequest{Nonce: nonce, Node: node})
	if err != nil {
		t.Fatal(err)
	}
	return signedRevoke(chamber, body, internal.Sign(secret, internal.RevokeMessage(chamber, body), time.Now()))
}

func signedRevoke(chamber string, body []byte, sig string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/"+chamber+"/revoke", bytes.NewReader(body))
	req.Header.Set(internal.ProtocolHeader, strconv.Itoa(internal.Protocol))
	req.Header.Set(internal.AuthHeader, sig)
	return req
}

func revoke(t *testing.T, s *server, chamber, node string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, revokeRequest(t, chamber, node, testMaster))
	return rec
}

func currentList(t *testing.T, s *server, chamber string) []string {
	t.Helper()
	c, ok := s.lookup(chamber)
	if !ok {
		return nil
	}
	c.sync()
	return ips(c.allowlist(context.Background(), 0, 0))
}

// A node credential is the node's identity: it knocks as that node and as
// nothing else. The chamber-wide credential still claims any node, so a
// deployment can move one machine at a time.
func TestNodeCredentialKnocksOnlyAsItsNode(t *testing.T) {
	s := testHub(t)
	laptop := nodeSecret("vq", "laptop.local", 1, 0)

	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop.local", laptop); rec.Code != http.StatusOK {
		t.Fatalf("a node credential should knock as its node, got %d, body %q", rec.Code, rec.Body.String())
	}
	if rec := knockNode(t, s, "vq", "203.0.113.6", "desk", laptop); rec.Code != http.StatusForbidden {
		t.Fatalf("a node credential must not knock as another node, got %d", rec.Code)
	}
	if rec := knock(t, s, "vq", "203.0.113.6", laptop); rec.Code != http.StatusForbidden {
		t.Fatalf("a node credential must not knock without naming its node, got %d", rec.Code)
	}
	if rec := knockNode(t, s, "mr", "203.0.113.6", "laptop.local", laptop); rec.Code != http.StatusForbidden {
		t.Fatalf("a node credential is bound to its chamber, got %d", rec.Code)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.6", "laptop.local", agentSecret("vq", 1)); rec.Code != http.StatusForbidden {
		t.Fatalf("an agent credential must not knock, got %d", rec.Code)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.7", "laptop.local", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("the chamber-wide credential still claims any node unless --require-node, got %d", rec.Code)
	}
	if got := currentList(t, s, "vq"); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Fatalf("knocking as the same node from a new address replaces the old one, got %v", got)
	}
}

// Revoking a node retires the credential it holds and withdraws its addresses
// at once, and nothing else in the chamber moves: no epoch, no other node.
// The reply carries the credential for the node's next generation, which is
// what to install if the machine is to come back.
func TestRevokingANodeRetiresItsCredentialAndPresence(t *testing.T) {
	s := testHub(t)
	laptop := nodeSecret("vq", "laptop", 1, 0)
	desk := nodeSecret("vq", "desk", 1, 0)
	for _, k := range []struct {
		ip, node string
		secret   []byte
	}{
		{"203.0.113.5", "laptop", laptop},
		{"2001:db8::5", "laptop", laptop},
		{"203.0.113.6", "desk", desk},
	} {
		if rec := knockNode(t, s, "vq", k.ip, k.node, k.secret); rec.Code != http.StatusOK {
			t.Fatalf("knock %s: got %d", k.ip, rec.Code)
		}
	}
	if got := currentList(t, s, "vq"); len(got) != 3 {
		t.Fatalf("expected three addresses before the revocation, got %v", got)
	}

	rec := revoke(t, s, "vq", "laptop")
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d, body %q", rec.Code, rec.Body.String())
	}
	var rev revokeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rev); err != nil {
		t.Fatal(err)
	}
	if rev.Chamber != "vq" || rev.Node != "laptop" || rev.Generation != 1 || rev.Epoch != 1 || rev.Evicted != 2 ||
		rev.ClientSecret != string(nodeSecret("vq", "laptop", 1, 1)) {
		t.Fatalf("unexpected revocation reply %+v", rev)
	}
	if got := currentList(t, s, "vq"); len(got) != 1 || got[0] != "203.0.113.6" {
		t.Fatalf("the revoked node's addresses go at once and the other node stays, got %v", got)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", laptop); rec.Code != http.StatusForbidden {
		t.Fatalf("the retired credential must not knock, got %d", rec.Code)
	}
	if rec := leaveNode(t, s, "vq", "203.0.113.6", "laptop", laptop); rec.Code != http.StatusForbidden {
		t.Fatalf("the retired credential must not leave either, got %d", rec.Code)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", []byte(rev.ClientSecret)); rec.Code != http.StatusOK {
		t.Fatalf("the next generation's credential knocks, got %d", rec.Code)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.6", "desk", desk); rec.Code != http.StatusOK {
		t.Fatalf("another node is untouched, got %d", rec.Code)
	}
	if got := s.epochOf("vq"); got != 1 {
		t.Fatalf("a node revocation must not move the chamber's epoch, got %d", got)
	}

	// Again: generation 2, and generation 1 is dead in turn.
	rec = revoke(t, s, "vq", "laptop")
	if err := json.Unmarshal(rec.Body.Bytes(), &rev); err != nil || rev.Generation != 2 || rev.Evicted != 1 {
		t.Fatalf("second revocation: got %d %+v (%v)", rec.Code, rev, err)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", nodeSecret("vq", "laptop", 1, 1)); rec.Code != http.StatusForbidden {
		t.Fatalf("generation 1 must be dead after the second revocation, got %d", rec.Code)
	}
}

// A revocation is signed like a rotation: under the master, over a body with a
// fresh nonce and the node, accepted once, and refused before any credential is
// looked at when malformed.
func TestRevocationIsSignedOnceAndNeedsTheMaster(t *testing.T) {
	s := testHub(t)
	send := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux(s).ServeHTTP(rec, req)
		return rec
	}
	genOf := func() uint32 { return s.nodeGen("vq", "laptop") }

	req := revokeRequest(t, "vq", "laptop", testMaster)
	body, sig := drain(t, req), req.Header.Get(internal.AuthHeader)
	if rec := send(signedRevoke("vq", body, sig)); rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d, body %q", rec.Code, rec.Body.String())
	}
	if rec := send(signedRevoke("vq", body, sig)); rec.Code != http.StatusForbidden {
		t.Fatalf("a replayed revocation must be refused, got %d", rec.Code)
	}
	if genOf() != 1 {
		t.Fatalf("a replay must not move the generation, got %d", genOf())
	}

	// Another node under a captured signature, another chamber, a derived
	// credential: all refused.
	forged, _ := json.Marshal(internal.RevokeRequest{Nonce: testNonce, Node: "desk"})
	if rec := send(signedRevoke("vq", forged, sig)); rec.Code != http.StatusForbidden {
		t.Fatalf("a signature over one node must not revoke another, got %d", rec.Code)
	}
	if rec := send(signedRevoke("mr", body, sig)); rec.Code != http.StatusForbidden {
		t.Fatalf("a signature for one chamber must not revoke in another, got %d", rec.Code)
	}
	for _, secret := range [][]byte{clientSecret("vq", 1), agentSecret("vq", 1), nodeSecret("vq", "laptop", 1, 1)} {
		if rec := send(revokeRequest(t, "vq", "desk", secret)); rec.Code != http.StatusForbidden {
			t.Fatalf("only the master revokes, got %d", rec.Code)
		}
	}
	if s.nodeGen("vq", "desk") != 0 {
		t.Fatal("no refused revocation may move a generation")
	}

	for name, body := range map[string]string{
		"no node":       `{"nonce":"` + testNonce + `"}`,
		"bad node":      `{"nonce":"` + testNonce + `","node":"not a/node"}`,
		"no nonce":      `{"node":"laptop"}`,
		"unknown field": `{"nonce":"` + testNonce + `","node":"laptop","revoke":true}`,
	} {
		b := []byte(body)
		if rec := send(signedRevoke("vq", b, internal.Sign(testMaster, internal.RevokeMessage("vq", b), time.Now()))); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d, body %q", name, rec.Code, rec.Body.String())
		}
	}
	noProtocol := revokeRequest(t, "vq", "desk", testMaster)
	noProtocol.Header.Del(internal.ProtocolHeader)
	if rec := send(noProtocol); rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("a revocation from another protocol generation gets 426, got %d", rec.Code)
	}

	s.store = newStateStore("", s.snapshotState)
	if rec := send(revokeRequest(t, "vq", "desk", testMaster)); rec.Code != http.StatusConflict {
		t.Fatalf("a revocation that could not outlive a restart is refused, got %d", rec.Code)
	}
}

// Generations are on disk before the reply, and come back after a restart, so
// a revoked credential stays revoked.
func TestNodeGenerationsSurviveRestart(t *testing.T) {
	s := testHub(t)
	if rec := revoke(t, s, "vq", "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d", rec.Code)
	}
	state, err := loadState(s.store.path, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if state.nodes["vq"]["laptop"] != 1 {
		t.Fatalf("expected generation 1 on disk, got %v", state.nodes)
	}

	restarted := newServer(testMaster, 10*time.Minute, time.Hour, "CF-Connecting-IP", nil)
	restarted.store = testStore(t, filepath.Join(t.TempDir(), "state.json"), restarted.snapshotState)
	restarted.adopt(state, time.Now())
	if rec := knockNode(t, restarted, "vq", "203.0.113.5", "laptop", nodeSecret("vq", "laptop", 1, 0)); rec.Code != http.StatusForbidden {
		t.Fatalf("a revoked credential must stay revoked across a restart, got %d", rec.Code)
	}
	if rec := knockNode(t, restarted, "vq", "203.0.113.5", "laptop", nodeSecret("vq", "laptop", 1, 1)); rec.Code != http.StatusOK {
		t.Fatalf("the current generation must work after a restart, got %d", rec.Code)
	}
}

// loadState drops what could not have been produced.
func TestLoadStateSanitisesNodeGenerations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	body, _ := json.Marshal(persistedState{Nodes: map[string]map[string]uint32{
		"vq":          {"ok": 2, "bad node/": 3, "zero": 0},
		"bad chamber": {"x": 1},
	}})
	if err := writeFile(path, body); err != nil {
		t.Fatal(err)
	}
	state, err := loadState(path, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.nodes) != 1 || len(state.nodes["vq"]) != 1 || state.nodes["vq"]["ok"] != 2 {
		t.Fatalf("expected only vq/ok at generation 2, got %v", state.nodes)
	}
}

// A node credential moves with the chamber's epoch like any other, and a node
// still on the previous epoch is handed the next secret in band, sealed under
// its own. The client unwraps it exactly as it unwraps a chamber-wide one.
func TestNodeCredentialRotatesInBand(t *testing.T) {
	s := testHub(t)
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}
	old := nodeSecret("vq", "laptop", 1, 0)
	rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", old)
	if rec.Code != http.StatusOK {
		t.Fatalf("grace knock under a node credential: got %d", rec.Code)
	}
	var reply internal.KnockReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || reply.Rotation == nil || reply.Rotation.Epoch != 2 {
		t.Fatalf("a node on the grace epoch should be offered epoch 2, got %+v (%v)", reply, err)
	}
	next, err := internal.Unwrap(old, internal.PurposeClient, "vq", 2, reply.Rotation.Secret)
	if err != nil {
		t.Fatalf("a client unwraps a node rotation with the client purpose: %v", err)
	}
	if string(next) != string(nodeSecret("vq", "laptop", 2, 0)) {
		t.Fatal("the wrapped secret is not the node's epoch 2 credential")
	}
	if _, err := internal.Unwrap(clientSecret("vq", 1), internal.PurposeClient, "vq", 2, reply.Rotation.Secret); err == nil {
		t.Fatal("the chamber-wide credential must not open a node's wrapped secret")
	}
	if _, err := internal.Unwrap(nodeSecret("vq", "desk", 1, 0), internal.PurposeClient, "vq", 2, reply.Rotation.Secret); err == nil {
		t.Fatal("another node's credential must not open it either")
	}
	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", next); rec.Code != http.StatusOK {
		t.Fatalf("the unwrapped credential knocks, got %d", rec.Code)
	}

	// After a revocation the generation is part of what rotates.
	if rec := revoke(t, s, "vq", "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d", rec.Code)
	}
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}
	rec = knockNode(t, s, "vq", "203.0.113.5", "laptop", nodeSecret("vq", "laptop", 2, 1))
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); rec.Code != http.StatusOK || err != nil || reply.Rotation == nil {
		t.Fatalf("generation 1 on the grace epoch: got %d %+v (%v)", rec.Code, reply, err)
	}
	if next, err := internal.Unwrap(nodeSecret("vq", "laptop", 2, 1), internal.PurposeClient, "vq", 3, reply.Rotation.Secret); err != nil || string(next) != string(nodeSecret("vq", "laptop", 3, 1)) {
		t.Fatalf("the offered secret should be epoch 3 at generation 1: %v", err)
	}
}

// With --require-node the chamber-wide client credential is dead: every
// client knocks as its node under its own credential, so every client can be
// revoked alone and a leaked chamber-wide secret is worth nothing.
func TestRequireNodeRefusesTheChamberWideCredential(t *testing.T) {
	s := testHub(t)
	s.requireNode = true
	laptop := nodeSecret("vq", "laptop", 1, 0)

	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", clientSecret("vq", 1)); rec.Code != http.StatusForbidden {
		t.Fatalf("the chamber-wide credential must be refused, got %d", rec.Code)
	}
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1)); rec.Code != http.StatusForbidden {
		t.Fatalf("a knock naming no node must be refused, got %d", rec.Code)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", laptop); rec.Code != http.StatusOK {
		t.Fatalf("a node credential knocks, got %d", rec.Code)
	}
	if rec := leaveNode(t, s, "vq", "203.0.113.5", "laptop", clientSecret("vq", 1)); rec.Code != http.StatusForbidden {
		t.Fatalf("the chamber-wide credential must not leave either, got %d", rec.Code)
	}
	rec := leaveNode(t, s, "vq", "203.0.113.5", "laptop", laptop)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"left":true`) {
		t.Fatalf("a node credential leaves, got %d %q", rec.Code, rec.Body.String())
	}
	// A revoked node has no chamber-wide credential to fall back on.
	if rec := revoke(t, s, "vq", "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d", rec.Code)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", laptop); rec.Code != http.StatusForbidden {
		t.Fatalf("a revoked node must be out, got %d", rec.Code)
	}
	// Gatekeepers are unaffected: the agent credential is chamber-wide still.
	if rec := getAllowlist(t, s, "vq", agentSecret("vq", 1), testNonce); rec.Code != http.StatusOK {
		t.Fatalf("the agent credential must still fetch, got %d", rec.Code)
	}
}

// Without --require-node a revoked node that also holds the chamber-wide
// credential is not kept out, which is the reason to move off that credential.
func TestRevocationCannotReachAChamberWideCredentialHolder(t *testing.T) {
	s := testHub(t)
	if rec := revoke(t, s, "vq", "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("revoke: got %d", rec.Code)
	}
	if rec := knockNode(t, s, "vq", "203.0.113.5", "laptop", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("the chamber-wide credential is unaffected by a node revocation, got %d", rec.Code)
	}
}

func writeFile(path string, body []byte) error {
	return os.WriteFile(path, body, 0o600)
}
