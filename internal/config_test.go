package internal

import (
	"testing"
	"time"
)

// EnvSuffix folds case and punctuation, so names that are distinct chambers can
// land on one variable. A process configured for both must be told, not handed
// the same secret twice.
func TestEnvSuffixConflictCatchesFoldedNames(t *testing.T) {
	for _, names := range [][]string{
		{"my-isp", "my_isp"},
		{"vq", "VQ"},
	} {
		if _, _, conflict := EnvSuffixConflict(names); !conflict {
			t.Fatalf("%v should have been reported as a collision", names)
		}
	}

	if _, _, conflict := EnvSuffixConflict([]string{"vq", "mr", "my-isp"}); conflict {
		t.Fatal("distinct suffixes must not be reported as a conflict")
	}
}

func TestBodyMessageBindsChamberLabelNonceAndBytes(t *testing.T) {
	body := []byte(`{"ipv4":["203.0.113.5"]}`)
	base := BodyMessage("vq", LabelAllowlist, "n1", body)

	for _, other := range []string{
		BodyMessage("mr", LabelAllowlist, "n1", body),
		BodyMessage("vq", "status", "n1", body),
		BodyMessage("vq", LabelAllowlist, "n2", body),
		BodyMessage("vq", LabelAllowlist, "n1", []byte(`{"ipv4":["203.0.113.9"]}`)),
	} {
		if other == base {
			t.Fatal("the signed value must change with the chamber, the label, the nonce and the body")
		}
	}
}

func TestNonceIsFreshAndSized(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		n, err := Nonce()
		if err != nil {
			t.Fatalf("nonce: %v", err)
		}
		if len(n) == 0 || len(n) > MaxNonceLen {
			t.Fatalf("nonce %q is not within the length the hub accepts", n)
		}
		if seen[n] {
			t.Fatal("nonces must not repeat")
		}
		seen[n] = true
	}
}

func TestValidNonce(t *testing.T) {
	fresh, err := Nonce()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidNonce(fresh) {
		t.Fatalf("a value from Nonce must be valid, got %q", fresh)
	}
	for _, bad := range []string{"", "nonce-1", fresh[:31], fresh + "0", "ABCDEF0123456789ABCDEF0123456789", "ghijklmnopqrstuvwxyzghijklmnopqr"} {
		if ValidNonce(bad) {
			t.Errorf("%q must not be accepted as a nonce", bad)
		}
	}
}

func TestRequestMessageBindsExchangeScopeFamilyAndBody(t *testing.T) {
	body := []byte(`{"nonce":"n1"}`)
	base := RequestMessage(LabelKnock, ChamberScope("vq"), "4", body)
	for _, other := range []string{
		RequestMessage(LabelLeave, ChamberScope("vq"), "4", body),
		RequestMessage(LabelKnock, ChamberScope("mr"), "4", body),
		RequestMessage(LabelKnock, DeviceScope("vq"), "4", body),
		RequestMessage(LabelKnock, ChamberScope("vq"), "6", body),
		RequestMessage(LabelKnock, ChamberScope("vq"), "4", []byte(`{"nonce":"n2"}`)),
	} {
		if other == base {
			t.Fatal("the signed value must change with the exchange, the scope, the family and the body")
		}
	}
}

func TestFetchMessageBindsEverythingTheRequestSays(t *testing.T) {
	base := FetchMessage(ChamberScope("vq"), "n1", 3, 30, 100, "h1")
	for _, other := range []string{
		FetchMessage(GatekeeperScope("vq"), "n1", 3, 30, 100, "h1"),
		FetchMessage(ChamberScope("vq"), "n2", 3, 30, 100, "h1"),
		FetchMessage(ChamberScope("vq"), "n1", 4, 30, 100, "h1"),
		FetchMessage(ChamberScope("vq"), "n1", 3, 31, 100, "h1"),
		FetchMessage(ChamberScope("vq"), "n1", 3, 30, 101, "h1"),
		FetchMessage(ChamberScope("vq"), "n1", 3, 30, 100, "h2"),
	} {
		if other == base {
			t.Fatal("the signed value must change with every parameter of the fetch")
		}
	}
}

func TestFingerprintIgnoresDeadlinesAndOrder(t *testing.T) {
	a := []Lease{{IP: "203.0.113.5", Prefix: 32, ExpiresAt: 1}, {IP: "2001:db8::", Prefix: 64, Ports: []string{"tcp/22"}, ExpiresAt: 2}}
	b := []Lease{{IP: "2001:db8::", Prefix: 64, Ports: []string{"tcp/22"}, ExpiresAt: 9}, {IP: "203.0.113.5", Prefix: 32, ExpiresAt: 9}}
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatal("the same membership must fingerprint alike whatever the deadlines and order")
	}
	c := []Lease{{IP: "203.0.113.5", Prefix: 32}, {IP: "2001:db8::", Prefix: 64}}
	if Fingerprint(a) == Fingerprint(c) {
		t.Fatal("a port restriction is part of the membership")
	}
}

func TestValidPort(t *testing.T) {
	for _, ok := range []string{"tcp/22", "udp/53", "tcp/65535"} {
		if !ValidPort(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "22", "tcp/0", "tcp/65536", "icmp/1", "tcp/022", "tcp/22-80"} {
		if ValidPort(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestReplayGuardExportsAndImportsItsMemory(t *testing.T) {
	g := NewReplayGuard(10)
	now := time.Unix(1_700_000_000, 0)
	g.Admit("a", now)
	g.Admit("b", now.Add(-ReplayTTL)) // expired by now
	saved := g.Export(now)
	if _, ok := saved["a"]; !ok || len(saved) != 1 {
		t.Fatalf("only unexpired keys are exported, got %v", saved)
	}
	fresh := NewReplayGuard(10)
	fresh.Import(saved, now)
	if fresh.Admit("a", now) {
		t.Fatal("an imported key must still be refused")
	}
	if !fresh.Admit("c", now) {
		t.Fatal("a new key is admitted")
	}
}

func TestReplayGuardAcceptsEachValueOnce(t *testing.T) {
	g := NewReplayGuard(10)
	now := time.Unix(1_700_000_000, 0)

	if !g.Admit("a", now) {
		t.Fatal("a first sighting must be admitted")
	}
	if g.Admit("a", now.Add(time.Second)) {
		t.Fatal("a repeat must be refused")
	}
	if !g.Admit("b", now) {
		t.Fatal("a different value must be admitted")
	}
	// Past its lifetime a value can no longer verify, so remembering it is moot.
	if !g.Admit("a", now.Add(ReplayTTL+time.Second)) {
		t.Fatal("a value older than ReplayTTL is forgotten")
	}
}

// The guard must outlast the window a token can verify in, or there is a gap in
// which a replay gets through.
func TestReplayTTLCoversEveryWindowATokenVerifiesIn(t *testing.T) {
	if ReplayTTL < 3*windowSeconds*time.Second {
		t.Fatalf("ReplayTTL %s is shorter than the three windows Verify accepts", ReplayTTL)
	}
}

func TestReplayGuardFailsClosedWhenFull(t *testing.T) {
	g := NewReplayGuard(3)
	now := time.Unix(1_700_000_000, 0)
	for _, k := range []string{"a", "b", "c"} {
		if !g.Admit(k, now) {
			t.Fatalf("%s should fit", k)
		}
	}
	if g.Admit("d", now) {
		t.Fatal("a full guard must refuse rather than forget something replayable")
	}
	if g.Admit("a", now) {
		t.Fatal("a remembered value must still be refused when full")
	}
	// Once the old values expire there is room again.
	if !g.Admit("d", now.Add(ReplayTTL+time.Second)) {
		t.Fatal("expired values should be swept to make room")
	}
}
