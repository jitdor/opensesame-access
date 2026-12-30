package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opensesame/internal"
)

// A knock carries no address, so before the nonce its body worked as a bearer
// token for the whole window: posting it again from another address allowlisted
// that address. Each signature is now accepted once.
func TestCapturedKnockCannotBeReplayedFromAnotherAddress(t *testing.T) {
	s := testHub(t)
	body := knockBody(t, "vq", clientSecret("vq", 1))

	if rec := post(s, "vq", "203.0.113.5", body); rec.Code != http.StatusOK {
		t.Fatalf("first knock: got %d, body %q", rec.Code, rec.Body.String())
	}
	if rec := post(s, "vq", "198.51.100.77", body); rec.Code != http.StatusForbidden {
		t.Fatalf("replayed knock: expected 403, got %d", rec.Code)
	}
	c, _ := s.lookup("vq")
	c.sync()
	if list := ips(c.allowlist(context.Background(), 0, 0)); len(list) != 1 || list[0] != "203.0.113.5" {
		t.Fatalf("a replay must not add its address, got %+v", list)
	}
	// A fresh knock from the same client is unaffected.
	if rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("fresh knock after a replay: got %d", rec.Code)
	}
}

func TestKnockNeedsAWellFormedNonceBoundIntoTheSignature(t *testing.T) {
	s := testHub(t)
	secret := clientSecret("vq", 1)

	// A body without a nonce.
	body := []byte(`{"name":"laptop"}`)
	sig := internal.Sign(secret, internal.RequestMessage(internal.LabelKnock, internal.ChamberScope("vq"), "4", body), time.Now())
	if rec := post(s, "vq", "203.0.113.5", signed{string(body), sig}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a knock without a nonce: expected 400, got %d", rec.Code)
	}
	// A body altered after signing: the nonce swapped, the name changed, or a
	// health report edited. The signature covers every byte.
	good := knockBodyFor(t, "vq", secret, "4", internal.KnockRequest{Nonce: testNonce, Name: "laptop", Health: &internal.KnockHealth{Interval: 120, Failures: 0, Attempts: 1}})
	for what, altered := range map[string]string{
		"nonce":  strings.Replace(good.body, testNonce, testNonce2, 1),
		"name":   strings.Replace(good.body, "laptop", "server", 1),
		"health": strings.Replace(good.body, `"failures":0`, `"failures":9`, 1),
	} {
		if altered == good.body {
			t.Fatalf("test setup: %s was not altered", what)
		}
		if rec := post(s, "vq", "203.0.113.5", signed{altered, good.sig}); rec.Code != http.StatusForbidden {
			t.Fatalf("an altered %s: expected 403, got %d", what, rec.Code)
		}
	}
	// A signature for the other address family does not transfer.
	if rec := post(s, "vq", "2001:db8::5", good); rec.Code != http.StatusForbidden {
		t.Fatalf("a v4 signature posted from a v6 address: expected 403, got %d", rec.Code)
	}
	if _, ok := s.lookup("vq"); ok {
		t.Fatal("a refused knock must not create the chamber")
	}
}

// The replay memory outlives the process, so a knock captured just before a
// restart is no more replayable than any other.
func TestReplayMemorySurvivesARestart(t *testing.T) {
	s := testHub(t)
	path := s.store.path
	body := knockBody(t, "vq", clientSecret("vq", 1))
	if rec := post(s, "vq", "203.0.113.5", body); rec.Code != http.StatusOK {
		t.Fatalf("first knock: got %d", rec.Code)
	}
	if err := s.store.flush(); err != nil {
		t.Fatal(err)
	}
	state, err := loadState(path, 10*time.Minute)
	if err != nil || len(state.replay) != 1 {
		t.Fatalf("the accepted signature should be on disk, got %v (%v)", state.replay, err)
	}
	restarted := newServer(testMaster, 10*time.Minute, time.Hour, "CF-Connecting-IP", nil)
	restarted.store = testStore(t, path, restarted.snapshotState)
	restarted.adopt(state, time.Now())
	if rec := post(restarted, "vq", "198.51.100.77", body); rec.Code != http.StatusForbidden {
		t.Fatalf("a knock replayed after a restart: expected 403, got %d", rec.Code)
	}
}

// Only verified signatures are remembered, so garbage cannot fill the guard.
func TestUnverifiedKnocksAreNotRemembered(t *testing.T) {
	s := testHub(t)
	for i := 0; i < 50; i++ {
		post(s, "vq", "203.0.113.5", signed{`{"nonce":"` + testNonce + `"}`, "deadbeef"})
	}
	if n := len(s.replay.Snapshot()); n != 0 {
		t.Fatalf("expected an empty replay guard, got %d entries", n)
	}
}

func TestHeaderIsOnlyTrustedFromTheProxy(t *testing.T) {
	s := testHub(t)
	proxies, err := parseNets("10.0.0.0/8,127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	s.trustedProxies = proxies

	send := func(peer string) int {
		body := knockBody(t, "vq", clientSecret("vq", 1))
		req := httptest.NewRequest(http.MethodPost, "/vq", strings.NewReader(body.body))
		req.RemoteAddr = peer
		req.Header.Set("CF-Connecting-IP", "203.0.113.5")
		req.Header.Set(internal.ProtocolHeader, "2")
		req.Header.Set(internal.AuthHeader, body.sig)
		rec := httptest.NewRecorder()
		mux(s).ServeHTTP(rec, req)
		return rec.Code
	}
	if code := send("198.51.100.9:4444"); code != http.StatusForbidden {
		t.Fatalf("a direct caller supplying the header: expected 403, got %d", code)
	}
	if code := send("10.1.2.3:4444"); code != http.StatusOK {
		t.Fatalf("the proxy supplying the header: expected 200, got %d", code)
	}
}

func TestParseNetsRejectsGarbage(t *testing.T) {
	if _, err := parseNets("10.0.0.0/8,nonsense"); err == nil {
		t.Fatal("expected an error for a malformed CIDR")
	}
	if nets, err := parseNets(""); err != nil || len(nets) != 0 {
		t.Fatalf("an empty list disables the check: %v %v", nets, err)
	}
}

// A leaked credential is not dealt with by an ordinary rotation, which leaves the
// previous epoch working. revoke=1 retires it at once.
func TestRotateWithRevokeRetiresThePreviousEpoch(t *testing.T) {
	s := testHub(t)
	rotate := func(revoke bool) rotateResponse {
		rec := rotateWith(t, s, "vq", revoke)
		if rec.Code != http.StatusOK {
			t.Fatalf("rotate: got %d, body %q", rec.Code, rec.Body.String())
		}
		var rot rotateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &rot); err != nil {
			t.Fatal(err)
		}
		return rot
	}

	plain := rotate(false)
	if !plain.PreviousEpochValid {
		t.Fatal("an ordinary rotation keeps the previous epoch")
	}
	if rec := knock(t, s, "vq", "203.0.113.6", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("epoch 1 should still work after one rotation, got %d", rec.Code)
	}

	revoked := rotate(true)
	if revoked.PreviousEpochValid || revoked.Epoch != plain.Epoch+2 {
		t.Fatalf("expected epoch %d with the previous one retired, got %+v", plain.Epoch+2, revoked)
	}
	for _, epoch := range []uint32{1, 2} {
		if rec := knock(t, s, "vq", "203.0.113.7", clientSecret("vq", epoch)); rec.Code != http.StatusForbidden {
			t.Fatalf("epoch %d should be dead after a revoking rotation, got %d", epoch, rec.Code)
		}
	}
	if rec := knock(t, s, "vq", "203.0.113.8", []byte(revoked.ClientSecret)); rec.Code != http.StatusOK {
		t.Fatalf("the new credential should work, got %d", rec.Code)
	}
}

func TestSanitizeNameStripsDirectionalAndInvisibleCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"老师":                        "老师",
		"  laptop\r\nforged line  ": "laptopforged line",
		"safe\u202Eevil":            "safeevil", // right-to-left override
		"a\u2066b\u2069c":           "abc",      // isolates
		"zero\u200Bwidth\u200Djoin": "zerowidthjoin",
		"line\u2028sep\u2029para":   "lineseppara",
		"\uFEFFbom":                 "bom",
	} {
		if got := sanitizeName(in); got != want {
			t.Errorf("sanitizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The state file is read back into firewalls, so it is checked like input.
func TestLoadStateDropsWhatCouldNeverHaveBeenRegistered(t *testing.T) {
	now := time.Now()
	state := persistedState{
		Chambers: map[string]map[string]persistedEntry{
			"vq": {
				"203.0.113.5":  {Name: "ok", LastSeen: now},
				"127.0.0.1":    {LastSeen: now},                                      // loopback
				"10.0.0.1":     {LastSeen: now},                                      // private is allowed, but check below
				"not-an-ip":    {LastSeen: now},                                      // junk
				"::ffff:0:0":   {LastSeen: now},                                      // unusable
				"198.51.100.9": {Name: "future", LastSeen: now.Add(240 * time.Hour)}, // would never expire
				"198.51.100.8": {Name: "bi\u202Edi", LastSeen: now},
			},
			"bad name/..": {"203.0.113.9": {LastSeen: now}},
		},
		Epochs: map[string]uint32{"vq": 4, "bad name/..": 9, "zero": 0},
	}
	path := filepath.Join(t.TempDir(), "state.json")
	body, _ := json.Marshal(state)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	got, err := loadState(path, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	restored, epochs := got.chambers, got.epochs
	if _, ok := restored["bad name/.."]; ok {
		t.Error("a chamber that could not have been created must not be restored")
	}
	vq := restored["vq"]
	for _, ip := range []string{"127.0.0.1", "not-an-ip", "::ffff:0:0"} {
		if _, ok := vq[ip]; ok {
			t.Errorf("%s must not be restored", ip)
		}
	}
	if e, ok := vq["203.0.113.5"]; !ok || e.name != "ok" {
		t.Errorf("a valid entry should survive, got %+v", vq)
	}
	if e := vq["198.51.100.9"]; e.lastSeen.After(time.Now()) || e.expires.After(time.Now().Add(10*time.Minute)) {
		t.Errorf("a future timestamp must be clamped, got %v until %v", e.lastSeen, e.expires)
	}
	if e := vq["198.51.100.8"]; e.name != "bidi" {
		t.Errorf("a restored name must be sanitised, got %q", e.name)
	}
	if len(epochs) != 1 || epochs["vq"] != 4 {
		t.Errorf("only valid epochs should be restored, got %v", epochs)
	}
	if !strings.Contains(logs.String(), "ignored") {
		t.Errorf("dropping entries should be logged, got %q", logs.String())
	}
}

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// net/http prints the whole request URL in its errors, and the bot token is part
// of that URL.
func TestTelegramFailureDoesNotLogTheBotToken(t *testing.T) {
	const token = "123456:SECRET-TOKEN"
	n := &notifier{
		token:  token,
		chatID: "-100123",
		client: &http.Client{Transport: failingTransport{errors.New("dial tcp: lookup api.telegram.org: no such host")}},
	}
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	n.send("hello")

	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), "SECRET") {
		t.Fatalf("the bot token leaked into the log: %q", logs.String())
	}
	if !strings.Contains(logs.String(), "no such host") {
		t.Fatalf("the cause should still be logged, got %q", logs.String())
	}

	// An error that carries the token outside a url.Error is scrubbed too.
	logs.Reset()
	n.client = &http.Client{Transport: failingTransport{errors.New("bad request to /bot" + token + "/sendMessage")}}
	n.send("hello")
	if strings.Contains(logs.String(), token) {
		t.Fatalf("the bot token leaked into the log: %q", logs.String())
	}
}
