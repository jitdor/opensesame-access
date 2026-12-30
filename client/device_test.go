package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opensesame/internal"
)

const testNonce = "0123456789abcdef0123456789abcdef"

// A knock is signed over its exact body for the Device, the family and the
// exchange, so nothing in it can be altered and nothing transfers elsewhere.
func TestKnockSignsTheWholeBodyForTheScopeAndFamily(t *testing.T) {
	secret := []byte("secret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/devices/laptop/knock" || r.Header.Get(internal.ProtocolHeader) != "2" {
			t.Errorf("knock went to %s with protocol %q", r.URL.Path, r.Header.Get(internal.ProtocolHeader))
		}
		var req internal.KnockRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatal(err)
		}
		if !internal.ValidNonce(req.Nonce) || req.Node != "node-1" || req.Name != "Laptop" || req.TTL != 30 || req.Prefix != 64 || req.Health == nil || req.Health.Interval != 120 {
			t.Errorf("the body should carry everything the client wants to say: %+v", req)
		}
		sig := r.Header.Get(internal.AuthHeader)
		if !internal.Verify(secret, internal.RequestMessage(internal.LabelKnock, internal.DeviceScope("laptop"), "6", body), sig, time.Now()) {
			t.Error("device signature invalid")
		}
		if internal.Verify(secret, internal.RequestMessage(internal.LabelKnock, internal.DeviceScope("other"), "6", body), sig, time.Now()) {
			t.Error("device signature reusable by another device")
		}
		if internal.Verify(secret, internal.RequestMessage(internal.LabelKnock, internal.DeviceScope("laptop"), "4", body), sig, time.Now()) {
			t.Error("device signature reusable for the other family")
		}
		if internal.Verify(secret, internal.RequestMessage(internal.LabelLeave, internal.DeviceScope("laptop"), "6", body), sig, time.Now()) {
			t.Error("a knock signature must not serve as a leave")
		}
		altered := strings.Replace(string(body), "node-1", "node-2", 1)
		if internal.Verify(secret, internal.RequestMessage(internal.LabelKnock, internal.DeviceScope("laptop"), "6", []byte(altered)), sig, time.Now()) {
			t.Error("the signature must cover the body")
		}
		_, _ = w.Write([]byte(`{"ok":true,"protocol":2,"address":"2001:db8::5","family":"6","prefix":64,"presence_expires_at":1,"interval":120,"chambers":["chamber-a"]}`))
	}))
	defer srv.Close()
	tg := &target{label: "laptop", scope: internal.DeviceScope("laptop"), device: true, endpoint: srv.URL + "/v1/devices/laptop", credential: internal.SecretCredential(secret)}
	reply, err := knock(context.Background(), tg, "6", internal.KnockRequest{Node: "node-1", Name: "Laptop", TTL: 30, Prefix: 64, Health: &internal.KnockHealth{Interval: 120, Attempts: 1}}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if reply.Address != "2001:db8::5" || reply.Prefix != 64 || len(reply.Chambers) != 1 {
		t.Fatalf("the reply should be read back: %+v", reply)
	}
}

// A key-pair credential signs with its key; the server verifies with the
// public half it was enrolled with.
func TestKeyPairCredentialSignsKnocks(t *testing.T) {
	key, _ := internal.GenerateKey()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !internal.VerifyWith(key.PublicKey(), internal.RequestMessage(internal.LabelKnock, internal.DeviceScope("laptop"), "4", body), r.Header.Get(internal.AuthHeader), time.Now()) {
			t.Error("the key signature did not verify under the public key")
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	tg := &target{label: "laptop", scope: internal.DeviceScope("laptop"), device: true, endpoint: srv.URL + "/v1/devices/laptop", credential: key}
	if _, err := knock(context.Background(), tg, "4", internal.KnockRequest{}, srv.Client()); err != nil {
		t.Fatal(err)
	}
}

// Two knocks must never share a nonce, or the server's replay check would
// refuse the second as a repeat of the first.
func TestKnocksCarryDistinctSignedNonces(t *testing.T) {
	secret := []byte("secret")
	var nonces, sigs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req internal.KnockRequest
		_ = json.Unmarshal(body, &req)
		if !internal.Verify(secret, internal.RequestMessage(internal.LabelKnock, internal.ChamberScope("vq"), "4", body), r.Header.Get(internal.AuthHeader), time.Now()) {
			t.Error("chamber signature does not cover the body")
		}
		nonces = append(nonces, req.Nonce)
		sigs = append(sigs, r.Header.Get(internal.AuthHeader))
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	tg := &target{label: "vq", scope: internal.ChamberScope("vq"), purpose: internal.PurposeClient, endpoint: srv.URL + "/vq", credential: internal.SecretCredential(secret)}
	for i := 0; i < 2; i++ {
		if _, err := knock(context.Background(), tg, "4", internal.KnockRequest{Name: "node"}, srv.Client()); err != nil {
			t.Fatal(err)
		}
	}
	if len(nonces) != 2 || nonces[0] == nonces[1] || sigs[0] == sigs[1] {
		t.Fatalf("expected two knocks with distinct nonces and signatures, got %v", nonces)
	}
}

// A leave is its own exchange, signed as such, posted to the leave endpoint.
func TestLeaveIsSignedAsALeave(t *testing.T) {
	secret := []byte("secret")
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		path = r.URL.Path
		var req internal.LeaveRequest
		_ = json.Unmarshal(body, &req)
		if !internal.ValidNonce(req.Nonce) || req.Node != "node-1" {
			t.Errorf("leave body: %+v", req)
		}
		if !internal.Verify(secret, internal.RequestMessage(internal.LabelLeave, internal.ChamberScope("vq"), "4", body), r.Header.Get(internal.AuthHeader), time.Now()) {
			t.Error("leave signature invalid")
		}
		_, _ = w.Write([]byte(`{"ok":true,"left":true}`))
	}))
	defer srv.Close()
	tg := &target{label: "vq", scope: internal.ChamberScope("vq"), purpose: internal.PurposeClient, endpoint: srv.URL + "/vq", credential: internal.SecretCredential(secret)}
	if err := leave(context.Background(), tg, "node-1", "4", srv.Client()); err != nil {
		t.Fatal(err)
	}
	if path != "/vq/leave" {
		t.Fatalf("leave posted to %s", path)
	}
}

// A rotation in the reply is adopted: the next knock signs under the new
// epoch's secret and names that epoch, and the credential file follows.
func TestRotationOfferedInAKnockReplyIsAdopted(t *testing.T) {
	old := internal.DeriveSecret([]byte("m"), internal.PurposeClient, "vq", 1)
	next := internal.DeriveSecret([]byte("m"), internal.PurposeClient, "vq", 2)
	wrapped, _ := internal.Wrap(old, internal.PurposeClient, "vq", 2, next)
	var epochs []uint32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req internal.KnockRequest
		_ = json.Unmarshal(body, &req)
		epochs = append(epochs, req.Epoch)
		msg := internal.RequestMessage(internal.LabelKnock, internal.ChamberScope("vq"), "4", body)
		switch {
		case internal.Verify(old, msg, r.Header.Get(internal.AuthHeader), time.Now()):
			_, _ = w.Write([]byte(`{"ok":true,"address":"203.0.113.5","rotation":{"epoch":2,"secret":"` + wrapped + `"}}`))
		case internal.Verify(next, msg, r.Header.Get(internal.AuthHeader), time.Now()):
			_, _ = w.Write([]byte(`{"ok":true,"address":"203.0.113.5"}`))
		default:
			http.Error(w, "nope", 403)
		}
	}))
	defer srv.Close()
	credFile := filepath.Join(t.TempDir(), "cred")
	tg := &target{label: "vq", scope: internal.ChamberScope("vq"), purpose: internal.PurposeClient, endpoint: srv.URL + "/vq", credential: internal.SecretCredential(old), credFile: credFile}
	c := &cycle{targets: []*target{tg}, families: []string{"4"}, clients: map[string]*http.Client{"4": srv.Client()}, interval: time.Minute, policy: newRetryPolicy(0, time.Minute), streams: map[string]*stream{}}
	c.run(context.Background())
	c.run(context.Background())
	if len(epochs) != 2 || epochs[0] != 0 || epochs[1] != 2 {
		t.Fatalf("the second knock should name the adopted epoch, got %v", epochs)
	}
	if data, err := os.ReadFile(credFile); err != nil || strings.TrimSpace(string(data)) != string(next) {
		t.Fatalf("the credential file should hold the new secret, got %q (%v)", data, err)
	}
	if c.streams["vq/4"].failures != 0 {
		t.Fatal("both knocks should have succeeded")
	}
}

// The server's recommended cadence is adopted unless the operator set one.
func TestServerRecommendedIntervalIsAdoptedWhenFollowing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"address":"203.0.113.5","interval":45}`))
	}))
	defer srv.Close()
	tg := &target{label: "laptop", scope: internal.DeviceScope("laptop"), device: true, endpoint: srv.URL + "/v1/devices/laptop", credential: internal.SecretCredential([]byte("s"))}
	c := &cycle{targets: []*target{tg}, families: []string{"4"}, clients: map[string]*http.Client{"4": srv.Client()}, interval: 2 * time.Minute, follow: true, policy: newRetryPolicy(0, time.Minute), streams: map[string]*stream{}}
	c.run(context.Background())
	if c.currentInterval() != 45*time.Second {
		t.Fatalf("interval should follow the server, got %s", c.currentInterval())
	}
	c.follow, c.interval = false, 2*time.Minute
	c.run(context.Background())
	if c.currentInterval() != 2*time.Minute {
		t.Fatal("an explicit interval must not be overridden")
	}
}

// Enrolment generates a key pair, posts its public half under the one-time
// code, and keeps the seed locally.
func TestEnrolRegistersAPublicKey(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["code"] != "abc123" {
			http.Error(w, `{"error":"invalid_code"}`, 403)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "cred")
	key, err := enrol(srv.Client(), srv.URL+"/v1/devices/laptop/enroll", "abc123\n", path)
	if err != nil {
		t.Fatal(err)
	}
	if got["public_key"] != key.PublicKey() {
		t.Fatalf("the public key must be what was posted: %v", got)
	}
	c, err := readCredential(path)
	if err != nil || c.String() != key.String() {
		t.Fatalf("the written credential must load back: %v", err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode %v", info.Mode())
	}
	if _, err := enrol(srv.Client(), srv.URL+"/x", "wrong", filepath.Join(t.TempDir(), "c")); err == nil {
		t.Fatal("a refused enrolment is an error")
	}
}
