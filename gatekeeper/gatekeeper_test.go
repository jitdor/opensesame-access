package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"opensesame/internal"
	"opensesame/internal/fw"
)

// memFirewall is a firewall whose sets are plain maps, with kernel-style expiry.
type memFirewall struct {
	mu   sync.Mutex
	sets map[string]map[string]time.Time
	caps fw.Capabilities
}

func newMemFirewall() *memFirewall {
	return &memFirewall{
		sets: map[string]map[string]time.Time{fw.Set4: {}, fw.Set6: {}, fw.Set4Ports: {}, fw.Set6Ports: {}},
		caps: fw.Capabilities{Intervals: map[string]bool{}, Ports: map[string]bool{}},
	}
}
func (f *memFirewall) Verify(bool) (fw.Capabilities, error) { return f.caps, nil }
func (f *memFirewall) Current(set string) (map[string]time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]time.Time{}
	for k, v := range f.sets[set] {
		if !v.IsZero() && !v.After(time.Now()) {
			delete(f.sets[set], k)
			continue
		}
		out[k] = v
	}
	return out, nil
}
func (f *memFirewall) Apply(set string, remove []string, add map[string]time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range remove {
		delete(f.sets[set], k)
	}
	for k, d := range add {
		f.sets[set][k] = d
	}
	return nil
}
func (f *memFirewall) elements(set string) []string {
	cur, _ := f.Current(set)
	out := make([]string, 0, len(cur))
	for k := range cur {
		out = append(out, k)
	}
	return out
}

var _ fw.Firewall = (*memFirewall)(nil)

var serverSeed = internal.DeriveSigningSeed([]byte("test-master"))

func serverPublicKey() string {
	return internal.PublicKeyString(internal.SigningKey(serverSeed).Public().(ed25519.PublicKey))
}

// hub is a fake server that answers every fetch with the reply it currently
// holds, signed the way the real servers sign: HMAC under the agent secret
// (when it has one) and the server key. It records what it was asked.
type hub struct {
	mu       sync.Mutex
	reply    internal.AllowlistReply
	secret   []byte
	scope    string
	requests []*http.Request
	tamper   func(h http.Header, body []byte) []byte
	srv      *httptest.Server
}

func newHub(t *testing.T, scope string, secret []byte) *hub {
	t.Helper()
	h := &hub{scope: scope, secret: secret}
	h.reply = internal.AllowlistReply{Protocol: internal.Protocol, Chamber: "vq", Version: 1, Entries: []internal.Lease{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.requests = append(h.requests, r.Clone(r.Context()))
		reply := h.reply
		now := time.Now()
		reply.IssuedAt = now.Unix()
		reply.LeaseUntil = now.Unix() + internal.LeaseSeconds
		for i := range reply.Entries {
			if reply.Entries[i].ExpiresAt == 0 {
				reply.Entries[i].ExpiresAt = reply.LeaseUntil
			}
		}
		if reply.Fingerprint == "" {
			reply.Fingerprint = internal.Fingerprint(reply.Entries)
		}
		body, _ := json.Marshal(reply)
		msg := internal.BodyMessage(h.scope, internal.LabelAllowlist, r.Header.Get(internal.NonceHeader), body)
		if h.secret != nil {
			w.Header().Set(internal.SigHeader, internal.Sign(h.secret, msg, now))
		}
		w.Header().Set(internal.ServerSigHeader, internal.SignWithKey(internal.SigningKey(serverSeed), msg, now))
		w.Header().Set(internal.TimeHeader, strconv.FormatInt(now.Unix(), 10))
		if h.tamper != nil {
			body = h.tamper(w.Header(), body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hub) set(f func(r *internal.AllowlistReply)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(&h.reply)
	h.reply.Fingerprint = ""
}

func (h *hub) last() *http.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.requests[len(h.requests)-1]
}

var agentSecret = internal.DeriveSecret([]byte("test-master"), internal.PurposeAgent, "vq", 1)

func newGatekeeper(h *hub, f *memFirewall) *gatekeeper {
	return &gatekeeper{
		chamber:    "vq",
		scope:      internal.ChamberScope("vq"),
		endpoint:   h.srv.URL + "/vq/allowlist",
		purpose:    internal.PurposeAgent,
		credential: internal.SecretCredential(agentSecret),
		firewall:   f,
		caps:       f.caps,
	}
}

func client() *http.Client { return &http.Client{Timeout: 5 * time.Second} }

func TestFetchSignsEverythingItSaysAndVerifiesTheReply(t *testing.T) {
	h := newHub(t, internal.ChamberScope("vq"), agentSecret)
	h.set(func(r *internal.AllowlistReply) {
		r.Entries = []internal.Lease{{IP: "203.0.113.5", Prefix: 32}}
	})
	g := newGatekeeper(h, newMemFirewall())
	g.version, g.fingerprint, g.applied = 7, "abc", time.Unix(1_700_000_000, 0)

	reply, err := g.fetch(client(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Entries) != 1 || reply.Entries[0].IP != "203.0.113.5" {
		t.Fatalf("unexpected reply %+v", reply)
	}
	r := h.last()
	nonce := r.Header.Get(internal.NonceHeader)
	if !internal.ValidNonce(nonce) || r.Header.Get(internal.ProtocolHeader) != "2" {
		t.Fatalf("a fetch carries a fresh nonce and the protocol: %v", r.Header)
	}
	if r.URL.Query().Get("version") != "7" || r.URL.Query().Get("wait") != "3" || r.Header.Get(internal.AppliedHeader) != "1700000000" || r.Header.Get(internal.AppliedHashHeader) != "abc" {
		t.Fatalf("the fetch must say what it holds: %s %v", r.URL.RawQuery, r.Header)
	}
	if !internal.Verify(agentSecret, internal.FetchMessage(internal.ChamberScope("vq"), nonce, 7, 3, 1_700_000_000, "abc"), r.Header.Get(internal.AuthHeader), time.Now()) {
		t.Fatal("the request signature must cover the nonce, the version, the wait and the applied report")
	}

	// Each fetch has its own nonce.
	if _, err := g.fetch(client(), 0); err != nil {
		t.Fatal(err)
	}
	if h.last().Header.Get(internal.NonceHeader) == nonce {
		t.Fatal("nonces must not repeat")
	}
}

func TestFetchRefusesWhatItCannotVerify(t *testing.T) {
	cases := map[string]func(h *hub){
		"unsigned": func(h *hub) {
			h.tamper = func(hd http.Header, b []byte) []byte { hd.Del(internal.SigHeader); return b }
		},
		"altered body": func(h *hub) {
			h.tamper = func(_ http.Header, b []byte) []byte {
				return []byte(strings.Replace(string(b), "203.0.113.5", "203.0.113.9", 1))
			}
		},
		"other secret":  func(h *hub) { h.secret = []byte("other") },
		"other scope":   func(h *hub) { h.scope = internal.ChamberScope("mr") },
		"other chamber": func(h *hub) { h.set(func(r *internal.AllowlistReply) { r.Chamber = "mr" }) },
		"old protocol":  func(h *hub) { h.set(func(r *internal.AllowlistReply) { r.Protocol = 1 }) },
		"far lease": func(h *hub) {
			h.set(func(r *internal.AllowlistReply) { r.Entries[0].ExpiresAt = time.Now().Unix() + 3600 })
		},
		"private address": func(h *hub) { h.set(func(r *internal.AllowlistReply) { r.Entries[0].IP = "10.0.0.1" }) },
		"bad port":        func(h *hub) { h.set(func(r *internal.AllowlistReply) { r.Entries[0].Ports = []string{"icmp/1"} }) },
		"duplicate": func(h *hub) {
			h.set(func(r *internal.AllowlistReply) { r.Entries = append(r.Entries, r.Entries[0]) })
		},
		"delta for another version": func(h *hub) {
			h.set(func(r *internal.AllowlistReply) { r.Delta = &internal.Delta{Since: 3, Removed: []string{}} })
		},
	}
	for name, breakIt := range cases {
		h := newHub(t, internal.ChamberScope("vq"), agentSecret)
		h.set(func(r *internal.AllowlistReply) { r.Entries = []internal.Lease{{IP: "203.0.113.5", Prefix: 32}} })
		breakIt(h)
		g := newGatekeeper(h, newMemFirewall())
		if _, err := g.fetch(client(), 0); err == nil {
			t.Errorf("%s: the reply must be refused", name)
		}
	}
}

// A reply captured for one fetch does not verify for the next.
func TestFetchRejectsAReplayedReply(t *testing.T) {
	h := newHub(t, internal.ChamberScope("vq"), agentSecret)
	h.set(func(r *internal.AllowlistReply) { r.Entries = []internal.Lease{{IP: "203.0.113.5", Prefix: 32}} })
	var captured struct {
		body []byte
		sig  string
	}
	h.tamper = func(hd http.Header, b []byte) []byte {
		if captured.body == nil {
			captured.body, captured.sig = b, hd.Get(internal.SigHeader)
			return b
		}
		hd.Set(internal.SigHeader, captured.sig)
		return captured.body
	}
	g := newGatekeeper(h, newMemFirewall())
	if _, err := g.fetch(client(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := g.fetch(client(), 0); err == nil {
		t.Fatal("a replayed reply must be refused")
	}
}

// With the server's public key the reply is checked under it; a key-pair
// credential has no other way to check a reply at all.
func TestServerKeyVerifiesReplies(t *testing.T) {
	key, _ := internal.GenerateKey()
	h := newHub(t, internal.GatekeeperScope("gk-a"), nil) // no HMAC: a key-pair gatekeeper
	h.set(func(r *internal.AllowlistReply) { r.Entries = []internal.Lease{{IP: "203.0.113.5", Prefix: 32}} })
	g := newGatekeeper(h, newMemFirewall())
	g.scope, g.purpose, g.credential, g.serverKey = internal.GatekeeperScope("gk-a"), "", key, serverPublicKey()
	if _, err := g.fetch(client(), 0); err != nil {
		t.Fatalf("a server-signed reply should verify: %v", err)
	}
	r := h.last()
	if !internal.VerifyKey(mustPub(t, key.PublicKey()), internal.FetchMessage(internal.GatekeeperScope("gk-a"), r.Header.Get(internal.NonceHeader), 0, 0, 0, ""), r.Header.Get(internal.AuthHeader), time.Now()) {
		t.Fatal("a key-pair gatekeeper signs its fetch with its key")
	}
	h.tamper = func(hd http.Header, b []byte) []byte {
		hd.Set(internal.ServerSigHeader, internal.SignWithKey(internal.SigningKey(internal.DeriveSigningSeed([]byte("impostor"))), "x", time.Now()))
		return b
	}
	if _, err := g.fetch(client(), 0); err == nil {
		t.Fatal("a reply signed by another key must be refused")
	}
	// Even with a shared secret, a configured server key is checked.
	h.tamper = nil
	h.secret = agentSecret
	g2 := newGatekeeper(h, newMemFirewall())
	g2.scope = internal.GatekeeperScope("gk-a")
	g2.serverKey = internal.PublicKeyString(internal.SigningKey(internal.DeriveSigningSeed([]byte("impostor"))).Public().(ed25519.PublicKey))
	if _, err := g2.fetch(client(), 0); err == nil {
		t.Fatal("a reply must verify under the configured server key, whatever the HMAC says")
	}
}

func mustPub(t *testing.T, s string) ed25519.PublicKey {
	t.Helper()
	p, err := internal.ParsePublicKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApplyInstallsLeasesPrefixesAndPorts(t *testing.T) {
	f := newMemFirewall()
	f.caps.Intervals[fw.Set6] = true
	f.caps.Ports[fw.Set4] = true
	g := newGatekeeper(newHub(t, "", agentSecret), f)
	g.caps = f.caps
	now := time.Now()
	until := now.Unix() + 60
	reply := internal.AllowlistReply{Protocol: 2, Chamber: "vq", Version: 4, LeaseUntil: until, Entries: []internal.Lease{
		{IP: "203.0.113.5", Prefix: 32, ExpiresAt: until},
		{IP: "203.0.113.6", Prefix: 32, Ports: []string{"tcp/22", "udp/51820"}, ExpiresAt: until},
		{IP: "2001:db8:1:2::", Prefix: 64, ExpiresAt: until},
		{IP: "2001:db8::9", Prefix: 128, Ports: []string{"tcp/443"}, ExpiresAt: until}, // no v6 port set: every port
		{IP: "203.0.113.0", Prefix: 24, ExpiresAt: until},                              // no v4 interval set: not installed
	}}
	reply.Fingerprint = internal.Fingerprint(reply.Entries)
	if err := g.apply(reply, now); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		fw.Set4:      {"203.0.113.5"},
		fw.Set6:      {"2001:db8:1:2::/64", "2001:db8::9"},
		fw.Set4Ports: {"203.0.113.6|tcp/22", "203.0.113.6|udp/51820"},
	}
	for set, elems := range want {
		got := f.elements(set)
		if len(got) != len(elems) {
			t.Fatalf("%s: got %v, want %v", set, got, elems)
		}
		for _, e := range elems {
			if _, ok := f.sets[set][e]; !ok {
				t.Fatalf("%s: missing %s in %v", set, e, got)
			}
		}
	}
	if g.version != 4 || g.fingerprint != reply.Fingerprint || g.applied.IsZero() || len(g.held) != 5 {
		t.Fatalf("apply must remember what it holds: v%d %s", g.version, g.fingerprint)
	}

	// Two leases that install the same element keep the later deadline.
	same := internal.AllowlistReply{Protocol: 2, Chamber: "vq", Version: 4, LeaseUntil: until, Entries: []internal.Lease{
		{IP: "203.0.113.6", Prefix: 32, Ports: []string{"tcp/22"}, ExpiresAt: until - 50},
		{IP: "203.0.113.6", Prefix: 32, Ports: []string{"tcp/22", "tcp/443"}, ExpiresAt: until - 10},
	}}
	same.Fingerprint = internal.Fingerprint(same.Entries)
	if err := g.apply(same, now); err != nil {
		t.Fatal(err)
	}
	if d := f.sets[fw.Set4Ports]["203.0.113.6|tcp/22"]; d.Unix() != until-10 {
		t.Fatalf("a shared element is allowed until the later deadline, got %v", d.Unix()-until)
	}
	if d := f.sets[fw.Set4Ports]["203.0.113.6|tcp/443"]; d.Unix() != until-10 {
		t.Fatalf("the other element keeps its own, got %v", d.Unix()-until)
	}
	if err := g.apply(reply, now); err != nil {
		t.Fatal(err)
	}

	// A delta on top: one gone, one new, the rest extended.
	delta := internal.AllowlistReply{Protocol: 2, Chamber: "vq", Version: 5, LeaseUntil: until + 60,
		Entries: []internal.Lease{{IP: "198.51.100.7", Prefix: 32, ExpiresAt: until + 60}},
		Delta:   &internal.Delta{Since: 4, Removed: []string{"203.0.113.5"}}}
	expected := []internal.Lease{{IP: "198.51.100.7", Prefix: 32}, {IP: "203.0.113.6", Prefix: 32, Ports: []string{"tcp/22", "udp/51820"}}, {IP: "2001:db8:1:2::", Prefix: 64}, {IP: "2001:db8::9", Prefix: 128, Ports: []string{"tcp/443"}}, {IP: "203.0.113.0", Prefix: 24}}
	delta.Fingerprint = internal.Fingerprint(expected)
	if err := g.validate(delta, now); err != nil {
		t.Fatal(err)
	}
	if err := g.apply(delta, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.sets[fw.Set4]["203.0.113.5"]; ok {
		t.Fatal("a removed address must go")
	}
	if d, ok := f.sets[fw.Set4]["198.51.100.7"]; !ok || d.Unix() != until+60 {
		t.Fatalf("the new address must be installed with its deadline, got %v %v", d, ok)
	}
	if d := f.sets[fw.Set6]["2001:db8:1:2::/64"]; d.Unix() != until+60 {
		t.Fatalf("a retained lease is extended to the new bound, got %v", d)
	}
	if g.version != 5 || g.fingerprint != delta.Fingerprint {
		t.Fatalf("after a delta the host holds the new version: v%d (%s vs %s)", g.version, g.fingerprint, delta.Fingerprint)
	}

	// A delta whose result does not match what the server says it holds makes
	// the next fetch ask for everything.
	wrong := delta
	wrong.Version, wrong.Delta = 6, &internal.Delta{Since: 5, Removed: []string{}}
	wrong.Fingerprint = "0000"
	if err := g.apply(wrong, now); err != nil {
		t.Fatal(err)
	}
	if g.version != 0 {
		t.Fatal("a fingerprint mismatch must reset to a full fetch")
	}
}

// The loop installs what the server publishes, follows a change at once, and
// leaves expiry to the kernel when the server disappears.
func TestRunFollowsTheServer(t *testing.T) {
	h := newHub(t, internal.ChamberScope("vq"), agentSecret)
	h.set(func(r *internal.AllowlistReply) {
		r.Entries = []internal.Lease{{IP: "203.0.113.5", Prefix: 32, ExpiresAt: time.Now().Unix() + 60}}
	})
	f := newMemFirewall()
	g := newGatekeeper(h, f)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		g.run(stop, client(), 0, 50*time.Millisecond, 50*time.Millisecond)
	}()
	t.Cleanup(func() {
		close(stop)
		<-done
	})

	waitFor(t, "the address to be installed", func() bool { return len(f.elements(fw.Set4)) == 1 })
	h.set(func(r *internal.AllowlistReply) {
		r.Version = 2
		r.Entries = []internal.Lease{{IP: "203.0.113.5", Prefix: 32, ExpiresAt: time.Now().Unix() + 60}, {IP: "2001:db8::5", Prefix: 128, ExpiresAt: time.Now().Unix() + 60}}
	})
	waitFor(t, "the change to be followed", func() bool { return len(f.elements(fw.Set6)) == 1 })

	// Short leases, then the server vanishes: the kernel timeouts run out.
	h.set(func(r *internal.AllowlistReply) {
		r.Version = 3
		r.Entries = []internal.Lease{{IP: "203.0.113.5", Prefix: 32, ExpiresAt: time.Now().Unix() + 2}, {IP: "2001:db8::5", Prefix: 128, ExpiresAt: time.Now().Unix() + 2}}
	})
	waitFor(t, "the short leases to be applied", func() bool {
		cur, _ := f.Current(fw.Set6)
		d, ok := cur["2001:db8::5"]
		return !ok || time.Until(d) < 10*time.Second
	})
	h.srv.Close()
	waitFor(t, "the leases to expire on their own", func() bool { return len(f.elements(fw.Set4))+len(f.elements(fw.Set6)) == 0 })
}

// A delta names a removed lease by its address alone. When this host holds two
// leases on one address, the fingerprint says which of them went.
func TestDeltaRemovesOnlyTheLeaseThatWent(t *testing.T) {
	f := newMemFirewall()
	f.caps.Intervals[fw.Set6] = true
	g := newGatekeeper(newHub(t, "", agentSecret), f)
	g.caps = f.caps
	now := time.Now()
	until := now.Unix() + 60
	wide := internal.Lease{IP: "2001:db8:1::", Prefix: 48, ExpiresAt: until}
	narrow := internal.Lease{IP: "2001:db8:1::", Prefix: 64, ExpiresAt: until}
	other := internal.Lease{IP: "203.0.113.5", Prefix: 32, ExpiresAt: until}
	full := internal.AllowlistReply{Protocol: 2, Chamber: "vq", Version: 4, LeaseUntil: until, Entries: []internal.Lease{wide, narrow, other}}
	full.Fingerprint = internal.Fingerprint(full.Entries)
	if err := g.apply(full, now); err != nil {
		t.Fatal(err)
	}

	// A lease the delta sends again is current, whatever else on its address
	// went.
	delta := internal.AllowlistReply{Protocol: 2, Chamber: "vq", Version: 5, LeaseUntil: until + 30, Entries: []internal.Lease{wide},
		Delta: &internal.Delta{Since: 4, Removed: []string{"2001:db8:1::"}}}
	delta.Fingerprint = internal.Fingerprint([]internal.Lease{wide, other})
	if err := g.apply(delta, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.held[wide.Key()]; !ok || len(g.held) != 2 || g.version != 5 {
		t.Fatalf("only the /64 went, so the /48 stays: held %v at v%d", g.held, g.version)
	}
	if _, ok := f.sets[fw.Set6]["2001:db8:1::/48"]; !ok {
		t.Fatalf("the /48 must stay installed, got %v", f.elements(fw.Set6))
	}

	// With nothing to tell them apart, both go: the result misses the
	// fingerprint, and the next fetch asks for the whole list.
	if err := g.apply(full, now); err != nil {
		t.Fatal(err)
	}
	delta.Entries = []internal.Lease{}
	if err := g.apply(delta, now); err != nil {
		t.Fatal(err)
	}
	if len(g.held) != 1 || g.version != 0 {
		t.Fatalf("an ambiguous removal fails closed and asks for the full list: held %v at v%d", g.held, g.version)
	}
}

// failingFirewall refuses every change to one set.
type failingFirewall struct {
	*memFirewall
	broken string
}

func (f failingFirewall) Apply(set string, remove []string, add map[string]time.Time) error {
	if set == f.broken {
		return errors.New("file exists")
	}
	return f.memFirewall.Apply(set, remove, add)
}

// A set the kernel refuses does not stop the others from being refreshed.
func TestApplyRefreshesTheOtherSetsWhenOneFails(t *testing.T) {
	f := newMemFirewall()
	g := newGatekeeper(newHub(t, "", agentSecret), f)
	g.firewall = failingFirewall{f, fw.Set4}
	now := time.Now()
	until := now.Unix() + 60
	reply := internal.AllowlistReply{Protocol: 2, Chamber: "vq", Version: 4, LeaseUntil: until, Entries: []internal.Lease{
		{IP: "203.0.113.5", Prefix: 32, ExpiresAt: until},
		{IP: "2001:db8::5", Prefix: 128, ExpiresAt: until},
	}}
	reply.Fingerprint = internal.Fingerprint(reply.Entries)
	err := g.apply(reply, now)
	if err == nil || !strings.Contains(err.Error(), "set 4") {
		t.Fatalf("the refused set must be reported, got %v", err)
	}
	if _, ok := f.sets[fw.Set6]["2001:db8::5"]; !ok {
		t.Fatal("the IPv6 set must still be applied")
	}
	if g.version != 0 || g.held != nil {
		t.Fatal("a reply not wholly applied must not be recorded as held")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A rotation offered in band is adopted and, with a credential file, kept.
func TestRotationIsAdoptedInBand(t *testing.T) {
	next := internal.DeriveSecret([]byte("test-master"), internal.PurposeAgent, "vq", 2)
	wrapped, err := internal.Wrap(agentSecret, internal.PurposeAgent, "vq", 2, next)
	if err != nil {
		t.Fatal(err)
	}
	h := newHub(t, internal.ChamberScope("vq"), agentSecret)
	h.set(func(r *internal.AllowlistReply) { r.Rotation = &internal.Rotation{Epoch: 2, Secret: wrapped} })
	g := newGatekeeper(h, newMemFirewall())
	g.credFile = filepath.Join(t.TempDir(), "cred")
	g.serverKey = serverPublicKey()
	if _, err := g.fetch(client(), 0); err != nil {
		t.Fatal(err)
	}
	if string(g.credential.Secret()) != string(next) {
		t.Fatal("the new secret should be in use")
	}
	data, err := os.ReadFile(g.credFile)
	if err != nil || !strings.HasPrefix(string(data), string(next)+"\n") || !strings.Contains(string(data), "server-key "+serverPublicKey()) {
		t.Fatalf("the credential file should hold the new secret and the server key, got %q (%v)", data, err)
	}
	c, key, err := loadCredential(g.credFile)
	if err != nil || string(c.Secret()) != string(next) || key != serverPublicKey() {
		t.Fatalf("loadCredential: %v %q", err, key)
	}
	// The server now signs under epoch 2 and the gatekeeper keeps up.
	h.secret = next
	h.set(func(r *internal.AllowlistReply) { r.Rotation = nil })
	if _, err := g.fetch(client(), 0); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
}

// Enrolment generates a key pair, posts its public half under the one-time
// code, and keeps the seed and the server key locally.
func TestEnrolRegistersAPublicKey(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["code"] != "abc123" {
			http.Error(w, `{"error":"invalid_code"}`, 403)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"server_key":"` + serverPublicKey() + `"}`))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "cred")
	key, err := enrol(client(), srv.URL+"/v1/gatekeepers/gk-a/enroll", "abc123\n", path)
	if err != nil {
		t.Fatal(err)
	}
	if got["public_key"] != key.PublicKey() {
		t.Fatalf("the public key must be what was posted: %v", got)
	}
	c, serverKey, err := loadCredential(path)
	if err != nil || c.String() != key.String() || serverKey != serverPublicKey() {
		t.Fatalf("the written credential must load back: %v", err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode %v", info.Mode())
	}
	if _, err := enrol(client(), srv.URL+"/x", "wrong", filepath.Join(t.TempDir(), "c")); err == nil {
		t.Fatal("a refused enrolment is an error")
	}
}
