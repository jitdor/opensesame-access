package internal

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestCredentialKindsSignAndVerify(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	secret, err := ParseCredential("abc123")
	if err != nil || secret.IsKey() {
		t.Fatalf("a plain string is a shared secret: %v %v", secret, err)
	}
	if !VerifyWith("abc123", "m", secret.Sign("m", now), now) {
		t.Fatal("a shared secret verifies under itself")
	}

	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reparsed, err := ParseCredential(key.String())
	if err != nil || !reparsed.IsKey() || reparsed.PublicKey() != key.PublicKey() {
		t.Fatalf("a key round-trips through its string form: %v", err)
	}
	if !strings.HasPrefix(key.PublicKey(), KeyPrefix) || len(key.PublicKey()) != len(KeyPrefix)+64 {
		t.Fatalf("public key form: %q", key.PublicKey())
	}
	sig := key.Sign("m", now)
	if !VerifyWith(key.PublicKey(), "m", sig, now) {
		t.Fatal("a key signature verifies under its public key")
	}
	if VerifyWith(key.PublicKey(), "other", sig, now) || VerifyWith(key.PublicKey(), "m", sig, now.Add(3*time.Minute)) {
		t.Fatal("a key signature is bound to its message and window")
	}
	other, _ := GenerateKey()
	if VerifyWith(other.PublicKey(), "m", sig, now) {
		t.Fatal("another key must not verify it")
	}
	if VerifyWith(key.String(), "m", sig, now) {
		t.Fatal("a seed stored where a public key belongs must not verify (it is not a public key)")
	}
	for _, bad := range []string{"ed25519:", "ed25519:zz", KeyPrefix + strings.Repeat("0", 63)} {
		if _, err := ParseCredential(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestServerSigningKeyIsDerivedFromTheMaster(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := SigningKey(DeriveSigningSeed([]byte("master")))
	again := SigningKey(DeriveSigningSeed([]byte("master")))
	sig := SignWithKey(key, "list", now)
	pub2, err := ParsePublicKey(PublicKeyString(again.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyKey(pub2, "list", sig, now) {
		t.Fatal("the same master derives the same signing key")
	}
	if VerifyKey(pub2, "list", SignWithKey(SigningKey(DeriveSigningSeed([]byte("other"))), "list", now), now) {
		t.Fatal("another master derives another key")
	}
}

func TestWrapOpensOnlyUnderTheRightCredential(t *testing.T) {
	current := []byte("current-secret")
	next := []byte("next-secret")
	wrapped, err := Wrap(current, PurposeClient, "vq", 2, next)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(current, PurposeClient, "vq", 2, wrapped)
	if err != nil || string(got) != string(next) {
		t.Fatalf("unwrap: %q %v", got, err)
	}
	for name, try := range map[string]func() ([]byte, error){
		"other secret":  func() ([]byte, error) { return Unwrap([]byte("other"), PurposeClient, "vq", 2, wrapped) },
		"other purpose": func() ([]byte, error) { return Unwrap(current, PurposeAgent, "vq", 2, wrapped) },
		"other chamber": func() ([]byte, error) { return Unwrap(current, PurposeClient, "mr", 2, wrapped) },
		"other epoch":   func() ([]byte, error) { return Unwrap(current, PurposeClient, "vq", 3, wrapped) },
		"garbage":       func() ([]byte, error) { return Unwrap(current, PurposeClient, "vq", 2, "not base64!") },
	} {
		if _, err := try(); err == nil {
			t.Errorf("%s must not open the wrapped secret", name)
		}
	}
}
