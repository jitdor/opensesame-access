package internal

import (
	"testing"
	"time"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	secret := []byte("test-secret")
	now := time.Unix(1_700_000_000, 0)

	tok := Sign(secret, "4", now)
	if !Verify(secret, "4", tok, now) {
		t.Fatal("token from the current window should verify")
	}
}

func TestVerifyToleratesNeighbourWindows(t *testing.T) {
	secret := []byte("test-secret")
	base := time.Unix(1_700_000_000, 0)

	tok := Sign(secret, "4", base)
	for _, skew := range []time.Duration{-windowSeconds * time.Second, windowSeconds * time.Second} {
		if !Verify(secret, "4", tok, base.Add(skew)) {
			t.Fatalf("token should verify with %s of skew", skew)
		}
	}

	// Two windows away must fail.
	if Verify(secret, "4", tok, base.Add(2*windowSeconds*time.Second)) {
		t.Fatal("token two windows away should not verify")
	}
}

func TestVerifyRejectsWrongContext(t *testing.T) {
	secret := []byte("test-secret")
	now := time.Unix(1_700_000_000, 0)

	tok := Sign(secret, "4", now)
	if Verify(secret, "6", tok, now) {
		t.Fatal("a v4 token must not verify as v6")
	}
	if Verify([]byte("other-secret"), "4", tok, now) {
		t.Fatal("token must not verify under a different secret")
	}
	if Verify(secret, "4", "", now) {
		t.Fatal("empty token must not verify")
	}
}
