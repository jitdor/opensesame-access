package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"opensesame/internal"
)

var testMaster = []byte("master-secret")

// testHub is a hub with somewhere to persist to, as any real deployment has —
// rotation is refused without it.
func testHub(t *testing.T) *server {
	t.Helper()
	s := newServer(testMaster, 10*time.Minute, time.Hour, "CF-Connecting-IP", nil)
	s.store = testStore(t, filepath.Join(t.TempDir(), "state.json"), s.snapshotState)
	return s
}

// testStore is a state store that stops when the test ends, before the
// directory it writes to is removed: a coalesced write still pending would
// otherwise land during, or after, the cleanup.
func testStore(t *testing.T, path string, snap func() persistedState) *stateStore {
	t.Helper()
	st := newStateStore(path, snap)
	t.Cleanup(st.stop)
	return st
}

func mux(s *server) *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {})
	m.HandleFunc("/status", stamp(false, s.statusHandler))
	m.HandleFunc("/{chamber}", stamp(true, s.handleRegister))
	m.HandleFunc("/{chamber}/leave", stamp(true, s.handleLeave))
	m.HandleFunc("/{chamber}/allowlist", stamp(true, s.handleAllowlist))
	m.HandleFunc("/{chamber}/rotate", stamp(true, s.handleRotate))
	m.HandleFunc("/{chamber}/revoke", stamp(true, s.handleRevoke))
	return m
}

func clientSecret(chamber string, epoch uint32) []byte {
	return internal.DeriveSecret(testMaster, internal.PurposeClient, chamber, epoch)
}

func agentSecret(chamber string, epoch uint32) []byte {
	return internal.DeriveSecret(testMaster, internal.PurposeAgent, chamber, epoch)
}

// testNonce and testNonce2 are well-formed nonces for tests that need a fixed one.
const (
	testNonce  = "0123456789abcdef0123456789abcdef"
	testNonce2 = "fedcba9876543210fedcba9876543210"
)

// signed is a request body with the signature made over its exact bytes.
type signed struct {
	body string
	sig  string
}

// knockBody builds a registration body with a fresh nonce, signed for family 4.
func knockBody(t *testing.T, chamber string, secret []byte) signed {
	t.Helper()
	return knockBodyFor(t, chamber, secret, "4", internal.KnockRequest{Name: "老师"})
}

func knockBodyFor(t *testing.T, chamber string, secret []byte, family string, req internal.KnockRequest) signed {
	t.Helper()
	if req.Nonce == "" {
		nonce, err := internal.Nonce()
		if err != nil {
			t.Fatal(err)
		}
		req.Nonce = nonce
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return signed{string(body), internal.Sign(secret, internal.RequestMessage(internal.LabelKnock, internal.ChamberScope(chamber), family, body), time.Now())}
}

func knock(t *testing.T, s *server, chamber, ip string, secret []byte) *httptest.ResponseRecorder {
	t.Helper()
	return post(s, chamber, ip, knockBody(t, chamber, secret))
}

// knockAs knocks with every field under the caller's control.
func knockAs(t *testing.T, s *server, chamber, ip string, secret []byte, req internal.KnockRequest) *httptest.ResponseRecorder {
	t.Helper()
	family := "4"
	if strings.Contains(ip, ":") {
		family = "6"
	}
	return post(s, chamber, ip, knockBodyFor(t, chamber, secret, family, req))
}

func post(s *server, chamber, ip string, body signed) *httptest.ResponseRecorder {
	return postPath(s, "/"+chamber, ip, body)
}

func postPath(s *server, path, ip string, body signed) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body.body))
	req.Header.Set("CF-Connecting-IP", ip)
	req.Header.Set(internal.ProtocolHeader, strconv.Itoa(internal.Protocol))
	req.Header.Set(internal.AuthHeader, body.sig)
	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, req)
	return rec
}

// fetchReq is one allowlist fetch, signed over everything it says.
type fetchReq struct {
	since       uint64
	wait        int
	applied     int64
	appliedHash string
	nonce       string
}

func getAllowlist(t *testing.T, s *server, chamber string, secret []byte, nonce string) *httptest.ResponseRecorder {
	t.Helper()
	return fetchWith(s, chamber, secret, fetchReq{nonce: nonce})
}

func fetchWith(s *server, chamber string, secret []byte, f fetchReq) *httptest.ResponseRecorder {
	return fetchSigned(s, chamber, f, fetchSig(chamber, secret, f))
}

// fetchSig signs a fetch now; sending the same signature twice is a replay.
func fetchSig(chamber string, secret []byte, f fetchReq) string {
	return internal.Sign(secret, internal.FetchMessage(internal.ChamberScope(chamber), f.nonce, f.since, f.wait, f.applied, f.appliedHash), time.Now())
}

func fetchSigned(s *server, chamber string, f fetchReq, sig string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/"+chamber+"/allowlist?version="+strconv.FormatUint(f.since, 10)+"&wait="+strconv.Itoa(f.wait), nil)
	req.Header.Set(internal.ProtocolHeader, strconv.Itoa(internal.Protocol))
	req.Header.Set(internal.NonceHeader, f.nonce)
	req.Header.Set(internal.AppliedHeader, strconv.FormatInt(f.applied, 10))
	req.Header.Set(internal.AppliedHashHeader, f.appliedHash)
	req.Header.Set(internal.AuthHeader, sig)
	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, req)
	return rec
}

func decodeList(t *testing.T, rec *httptest.ResponseRecorder) internal.AllowlistReply {
	t.Helper()
	var resp internal.AllowlistReply
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode allowlist: %v (%q)", err, rec.Body.String())
	}
	return resp
}

func ips(list internal.AllowlistReply) []string {
	out := make([]string, 0, len(list.Entries))
	for _, e := range list.Entries {
		out = append(out, e.IP)
	}
	return out
}

// A chamber the hub was never told about works, as long as the caller holds the
// key derived for that name.
func TestUnknownChamberIsAcceptedWithADerivedKey(t *testing.T) {
	s := testHub(t)

	rec := knock(t, s, "brand-new", "203.0.113.5", clientSecret("brand-new", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("register: got %d, body %q", rec.Code, rec.Body.String())
	}
	var reply internal.KnockReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if !reply.OK || reply.Address != "203.0.113.5" || reply.Family != "4" || reply.Prefix != 32 || reply.Interval != 120 ||
		reply.PresenceExpiresAt < time.Now().Add(9*time.Minute).Unix() {
		t.Fatalf("the reply should say what was granted, got %+v", reply)
	}
	c, ok := s.lookup("brand-new")
	if !ok {
		t.Fatal("chamber should have been created on first valid knock")
	}
	c.sync()
	if list := c.allowlist(context.Background(), 0, 0); len(list.Entries) != 1 {
		t.Fatalf("expected the address to be recorded, got %+v", list)
	}
}

// Holding one chamber's key must not open another's, which is what keeps
// namespaces isolated without the hub knowing them.
func TestDerivedKeyIsBoundToItsChamber(t *testing.T) {
	s := testHub(t)

	rec := knock(t, s, "mr", "203.0.113.5", clientSecret("vq", 1)) // vq key, mr door
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 using another chamber's key, got %d", rec.Code)
	}
	if _, ok := s.lookup("mr"); ok {
		t.Fatal("a failed knock must not create the chamber")
	}
}

// The agent key space is separate: a client credential cannot read an allowlist.
func TestClientKeyCannotReadAllowlist(t *testing.T) {
	s := testHub(t)
	knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1))

	if rec := getAllowlist(t, s, "vq", clientSecret("vq", 1), testNonce); rec.Code != http.StatusForbidden {
		t.Fatalf("client credential must not read the allowlist, got %d", rec.Code)
	}
	rec := getAllowlist(t, s, "vq", agentSecret("vq", 1), testNonce)
	if rec.Code != http.StatusOK {
		t.Fatalf("agent credential should be accepted, got %d", rec.Code)
	}
	resp := decodeList(t, rec)
	if got := ips(resp); len(got) != 1 || got[0] != "203.0.113.5" {
		t.Fatalf("unexpected allowlist %+v", resp)
	}
	if resp.Protocol != internal.Protocol || resp.Chamber != "vq" || resp.Fingerprint == "" || resp.IssuedAt == 0 ||
		resp.LeaseUntil > time.Now().Unix()+internal.LeaseSeconds || resp.Entries[0].ExpiresAt > resp.LeaseUntil {
		t.Fatalf("a lease list names the chamber, the time, and bounds every deadline: %+v", resp)
	}
}

// Rotation invalidates the generation before last, while leaving one epoch of
// grace so peers can be updated one at a time.
func TestRotationKeepsOneEpochOfGrace(t *testing.T) {
	s := testHub(t)

	rec := rotate(t, s, "vq")
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d, body %q", rec.Code, rec.Body.String())
	}
	var rot rotateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rot); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rot.Epoch != 2 {
		t.Fatalf("expected epoch 2, got %d", rot.Epoch)
	}
	if rot.ServerKey != s.publicKey() {
		t.Fatalf("rotation should hand out the server key, got %q", rot.ServerKey)
	}

	// epoch 2 (new) and epoch 1 (grace) both work
	if rec := knock(t, s, "vq", "203.0.113.5", []byte(rot.ClientSecret)); rec.Code != http.StatusOK {
		t.Fatalf("new epoch should verify, got %d", rec.Code)
	}
	if rec := knock(t, s, "vq", "203.0.113.6", clientSecret("vq", 1)); rec.Code != http.StatusOK {
		t.Fatalf("previous epoch should still verify during grace, got %d", rec.Code)
	}

	// after a second rotation, epoch 1 is two generations back and must fail
	rotate(t, s, "vq")
	if rec := knock(t, s, "vq", "203.0.113.7", clientSecret("vq", 1)); rec.Code != http.StatusForbidden {
		t.Fatalf("epoch 1 should be revoked after two rotations, got %d", rec.Code)
	}
}

// A peer still on the previous epoch is handed the new secret in band, sealed
// under the one it holds, so a planned rotation needs no visit to the machine.
func TestPlainRotationHandsThePreviousEpochTheNewSecret(t *testing.T) {
	s := testHub(t)
	rotate(t, s, "vq")

	rec := knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("grace knock: got %d", rec.Code)
	}
	var reply internal.KnockReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Rotation == nil || reply.Rotation.Epoch != 2 {
		t.Fatalf("a knock under the grace epoch should carry the rotation, got %+v", reply)
	}
	next, err := internal.Unwrap(clientSecret("vq", 1), internal.PurposeClient, "vq", 2, reply.Rotation.Secret)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if string(next) != string(clientSecret("vq", 2)) {
		t.Fatal("the wrapped secret is not the new epoch's")
	}
	if _, err := internal.Unwrap(clientSecret("mr", 1), internal.PurposeClient, "vq", 2, reply.Rotation.Secret); err == nil {
		t.Fatal("another credential must not open the wrapped secret")
	}

	// A peer already on the current epoch is told nothing.
	rec = knock(t, s, "vq", "203.0.113.6", clientSecret("vq", 2))
	var current internal.KnockReply
	if err := json.Unmarshal(rec.Body.Bytes(), &current); err != nil || current.Rotation != nil {
		t.Fatalf("a current-epoch knock carries no rotation, got %+v (%v)", current, err)
	}

	// Gatekeepers get the agent secret the same way.
	list := decodeList(t, getAllowlist(t, s, "vq", agentSecret("vq", 1), testNonce))
	if list.Rotation == nil {
		t.Fatal("a fetch under the grace epoch should carry the rotation")
	}
	if next, err := internal.Unwrap(agentSecret("vq", 1), internal.PurposeAgent, "vq", 2, list.Rotation.Secret); err != nil || string(next) != string(agentSecret("vq", 2)) {
		t.Fatalf("agent rotation did not unwrap to the new agent secret: %v", err)
	}

	// After a revoking rotation nothing is handed out: the grace epoch was
	// never issued, and a peer on the one before cannot authenticate at all.
	if rec := rotateWith(t, s, "vq", true); rec.Code != http.StatusOK {
		t.Fatalf("revoking rotation: got %d, body %q", rec.Code, rec.Body.String())
	}
	if rec := knock(t, s, "vq", "203.0.113.7", clientSecret("vq", 2)); rec.Code != http.StatusForbidden {
		t.Fatalf("a revoked epoch must not knock, got %d", rec.Code)
	}
}

// A knock that names its epoch is checked against that epoch alone; one that
// names a dead epoch is simply refused.
func TestEpochHintSelectsTheCredentialTried(t *testing.T) {
	s := testHub(t)
	rotate(t, s, "vq")
	if rec := knockAs(t, s, "vq", "203.0.113.5", clientSecret("vq", 1), internal.KnockRequest{Epoch: 1}); rec.Code != http.StatusOK {
		t.Fatalf("a correct hint should verify, got %d", rec.Code)
	}
	if rec := knockAs(t, s, "vq", "203.0.113.5", clientSecret("vq", 1), internal.KnockRequest{Epoch: 2}); rec.Code != http.StatusForbidden {
		t.Fatalf("a hint naming an epoch the signature is not under must fail, got %d", rec.Code)
	}
	if rec := knockAs(t, s, "vq", "203.0.113.5", clientSecret("vq", 2), internal.KnockRequest{Epoch: 7}); rec.Code != http.StatusOK {
		t.Fatalf("a hint naming no live epoch falls back to trying both, got %d", rec.Code)
	}
}

// Only the master can rotate.
func TestRotateRejectsNonAdminCredentials(t *testing.T) {
	s := testHub(t)

	for _, secret := range [][]byte{clientSecret("vq", 1), agentSecret("vq", 1)} {
		rec := httptest.NewRecorder()
		mux(s).ServeHTTP(rec, rotateRequest(t, "vq", false, secret))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("a derived credential must not rotate, got %d", rec.Code)
		}
	}
	if got := s.epochOf("vq"); got != firstEpoch {
		t.Fatalf("a refused rotation must not move the epoch, got %d", got)
	}
}

// Fixed endpoints are not shadowed by the chamber wildcard.
func TestFixedRoutesWinOverChamberWildcard(t *testing.T) {
	s := testHub(t)

	rec := httptest.NewRecorder()
	mux(s).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz should not be treated as a chamber, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	mux(s).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusNotFound { // no status token configured
		t.Fatalf("/status without a token should 404, got %d", rec.Code)
	}
}

// A request from another protocol generation is told so, with the server's
// clock and the generations it speaks, before any credential is looked at.
func TestOtherProtocolGenerationsAreToldToUpgrade(t *testing.T) {
	s := testHub(t)
	body := knockBody(t, "vq", clientSecret("vq", 1))
	for _, version := range []string{"", "1", "3"} {
		req := httptest.NewRequest(http.MethodPost, "/vq", strings.NewReader(body.body))
		req.Header.Set("CF-Connecting-IP", "203.0.113.5")
		req.Header.Set(internal.AuthHeader, body.sig)
		if version != "" {
			req.Header.Set(internal.ProtocolHeader, version)
		}
		rec := httptest.NewRecorder()
		mux(s).ServeHTTP(rec, req)
		if rec.Code != http.StatusUpgradeRequired {
			t.Fatalf("protocol %q: expected 426, got %d", version, rec.Code)
		}
		var e internal.ErrorReply
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error != internal.ErrProtocol || len(e.Supported) != 1 || e.Supported[0] != internal.Protocol || e.ServerTime == 0 {
			t.Fatalf("the refusal should name the protocol and the time, got %q", rec.Body.String())
		}
		if rec.Header().Get(internal.TimeHeader) == "" || rec.Header().Get(internal.ProtocolHeader) != strconv.Itoa(internal.Protocol) {
			t.Fatal("every reply carries the protocol and the server time")
		}
	}
	if _, ok := s.lookup("vq"); ok {
		t.Fatal("a refused request must not create the chamber")
	}
}

// A leave withdraws the address at once instead of at its expiry.
func TestLeaveWithdrawsPresence(t *testing.T) {
	s := testHub(t)
	knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1))
	knock(t, s, "vq", "203.0.113.6", clientSecret("vq", 1))
	c, _ := s.lookup("vq")
	c.sync()

	leave := func(ip string, secret []byte) *httptest.ResponseRecorder {
		nonce, _ := internal.Nonce()
		body, _ := json.Marshal(internal.LeaveRequest{Nonce: nonce})
		sig := internal.Sign(secret, internal.RequestMessage(internal.LabelLeave, internal.ChamberScope("vq"), "4", body), time.Now())
		return postPath(s, "/vq/leave", ip, signed{string(body), sig})
	}
	if rec := leave("203.0.113.5", clientSecret("mr", 1)); rec.Code != http.StatusForbidden {
		t.Fatalf("another chamber's credential must not leave, got %d", rec.Code)
	}
	rec := leave("203.0.113.5", clientSecret("vq", 1))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"left":true`) {
		t.Fatalf("leave: got %d %q", rec.Code, rec.Body.String())
	}
	c.sync()
	if got := ips(c.allowlist(context.Background(), 0, 0)); len(got) != 1 || got[0] != "203.0.113.6" {
		t.Fatalf("the leaving address should be gone and the other kept, got %v", got)
	}
	// A knock signed as a knock cannot be posted as a leave.
	rec = postPath(s, "/vq/leave", "203.0.113.6", knockBodyFor(t, "vq", clientSecret("vq", 1), "4", internal.KnockRequest{}))
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
		t.Fatalf("a knock signature must not serve as a leave, got %d", rec.Code)
	}
}

// A node that moves networks replaces its old address instead of leaving it
// allowed until it expires.
func TestANodeThatMovesReplacesItsOldAddress(t *testing.T) {
	s := testHub(t)
	secret := clientSecret("vq", 1)
	knockAs(t, s, "vq", "203.0.113.5", secret, internal.KnockRequest{Node: "laptop"})
	knockAs(t, s, "vq", "2001:db8::5", secret, internal.KnockRequest{Node: "laptop"})
	knockAs(t, s, "vq", "203.0.113.6", secret, internal.KnockRequest{Node: "desktop"})
	c, _ := s.lookup("vq")
	c.sync()

	knockAs(t, s, "vq", "198.51.100.7", secret, internal.KnockRequest{Node: "laptop"})
	c.sync()
	got := strings.Join(ips(c.allowlist(context.Background(), 0, 0)), " ")
	if strings.Contains(got, "203.0.113.5") || !strings.Contains(got, "198.51.100.7") {
		t.Fatalf("the node's old IPv4 address should be replaced, got %q", got)
	}
	if !strings.Contains(got, "2001:db8::5") || !strings.Contains(got, "203.0.113.6") {
		t.Fatalf("the node's other family and other nodes stay, got %q", got)
	}
}

// A knock may ask for a shorter presence, and for a network rather than one
// address, within what the server allows.
func TestKnockMayNarrowItsLifetimeAndAskForAPrefix(t *testing.T) {
	s := testHub(t)
	s.minPrefix6 = 64
	secret := clientSecret("vq", 1)

	rec := knockAs(t, s, "vq", "203.0.113.5", secret, internal.KnockRequest{TTL: 30})
	var reply internal.KnockReply
	_ = json.Unmarshal(rec.Body.Bytes(), &reply)
	if reply.PresenceExpiresAt > time.Now().Unix()+31 {
		t.Fatalf("a shorter ttl should be honoured, got %+v", reply)
	}
	rec = knockAs(t, s, "vq", "203.0.113.6", secret, internal.KnockRequest{TTL: 3600})
	_ = json.Unmarshal(rec.Body.Bytes(), &reply)
	if reply.PresenceExpiresAt > time.Now().Unix()+601 {
		t.Fatalf("a longer ttl is capped at the server's expiry, got %+v", reply)
	}

	rec = knockAs(t, s, "vq", "2001:db8:1:2:3:4:5:6", secret, internal.KnockRequest{Prefix: 48})
	_ = json.Unmarshal(rec.Body.Bytes(), &reply)
	if reply.Prefix != 64 {
		t.Fatalf("a prefix wider than allowed is narrowed to the floor, got %+v", reply)
	}
	rec = knockAs(t, s, "vq", "203.0.113.7", secret, internal.KnockRequest{Prefix: 24})
	_ = json.Unmarshal(rec.Body.Bytes(), &reply)
	if reply.Prefix != 32 {
		t.Fatalf("IPv4 stays exact while its floor is 32, got %+v", reply)
	}
	c, _ := s.lookup("vq")
	c.sync()
	list := c.allowlist(context.Background(), 0, 0)
	found := false
	for _, e := range list.Entries {
		if e.Prefix == 64 {
			found = true
			if e.IP != "2001:db8:1:2::" {
				t.Fatalf("a leased network is published as its network address, got %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("expected a /64 lease, got %+v", list.Entries)
	}
}

// A gatekeeper that names the version it holds is sent only what changed.
func TestFetchSinceAKnownVersionIsADelta(t *testing.T) {
	s := testHub(t)
	secret := clientSecret("vq", 1)
	knock(t, s, "vq", "203.0.113.5", secret)
	knock(t, s, "vq", "203.0.113.6", secret)
	c, _ := s.lookup("vq")
	c.sync()
	full := decodeList(t, getAllowlist(t, s, "vq", agentSecret("vq", 1), testNonce))
	if full.Delta != nil || len(full.Entries) != 2 {
		t.Fatalf("a first fetch is a full list, got %+v", full)
	}

	knock(t, s, "vq", "203.0.113.7", secret)
	c.leave("203.0.113.5")
	c.sync()
	delta := decodeList(t, fetchWith(s, "vq", agentSecret("vq", 1), fetchReq{since: full.Version, nonce: testNonce2, appliedHash: full.Fingerprint}))
	if delta.Delta == nil || delta.Delta.Since != full.Version {
		t.Fatalf("a fetch since a remembered version is a delta, got %+v", delta)
	}
	if got := ips(delta); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Fatalf("the delta carries only the new address, got %v", got)
	}
	// A retained lease whose own deadline is sooner than the bound travels in
	// every delta, so the gatekeeper never extends it past its presence.
	knockAs(t, s, "vq", "203.0.113.8", secret, internal.KnockRequest{TTL: 20})
	c.sync()
	withShort := decodeList(t, fetchWith(s, "vq", agentSecret("vq", 1), fetchReq{since: 0, nonce: "0000000000000000000000000000000a"}))
	again := decodeList(t, fetchWith(s, "vq", agentSecret("vq", 1), fetchReq{since: withShort.Version, nonce: "0000000000000000000000000000000b"}))
	if again.Delta != nil {
		t.Fatalf("nothing changed: expected a full reply at the current version, got %+v", again)
	}
	knock(t, s, "vq", "203.0.113.9", secret)
	c.sync()
	later := decodeList(t, fetchWith(s, "vq", agentSecret("vq", 1), fetchReq{since: withShort.Version, nonce: "0000000000000000000000000000000c"}))
	got := strings.Join(ips(later), " ")
	if later.Delta == nil || !strings.Contains(got, "203.0.113.8") || !strings.Contains(got, "203.0.113.9") || strings.Contains(got, "203.0.113.7") {
		t.Fatalf("the delta must carry the short lease and the new address but not the long unchanged one, got %+v", later)
	}
	for _, e := range later.Entries {
		if e.IP == "203.0.113.8" && e.ExpiresAt > time.Now().Unix()+20 {
			t.Fatalf("the short lease keeps its own deadline, got %+v", e)
		}
	}
	if len(delta.Delta.Removed) != 1 || delta.Delta.Removed[0] != "203.0.113.5" {
		t.Fatalf("the delta names what went, got %v", delta.Delta.Removed)
	}
	// A version the chamber no longer remembers gets a full list.
	n, _ := internal.Nonce()
	if old := decodeList(t, fetchWith(s, "vq", agentSecret("vq", 1), fetchReq{since: 999, nonce: n})); old.Delta != nil || len(old.Entries) != 4 {
		t.Fatalf("an unknown version is answered in full, got %+v", old)
	}
}
