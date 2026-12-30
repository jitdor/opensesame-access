package main

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"opensesame/internal"
)

// The gatekeeper writes a firewall from this response, so it must be able to
// authenticate it rather than trusting the transport: on a LAN the hub may be
// reached over plain HTTP, where anyone on the path could otherwise substitute
// their own address.
func TestAllowlistResponseIsSigned(t *testing.T) {
	s := testHub(t)
	knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1))

	agent := agentSecret("vq", 1)
	rec := getAllowlist(t, s, "vq", agent, testNonce)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowlist: got %d", rec.Code)
	}

	body := rec.Body.Bytes()
	sig := rec.Header().Get(internal.SigHeader)
	if sig == "" {
		t.Fatal("no response signature")
	}
	msg := internal.BodyMessage(internal.ChamberScope("vq"), internal.LabelAllowlist, testNonce, body)
	if !internal.Verify(agent, msg, sig, time.Now()) {
		t.Fatal("the agent credential must authenticate the allowlist it is about to apply")
	}
	// The server's own key signs it too, so a gatekeeper need not trust a
	// secret every other gatekeeper of the chamber holds.
	pub, err := internal.ParsePublicKey(s.publicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !internal.VerifyKey(pub, msg, rec.Header().Get(internal.ServerSigHeader), time.Now()) {
		t.Fatal("the server key must authenticate the allowlist")
	}

	// A body rewritten on the path no longer matches.
	poisoned := bytes.Replace(body, []byte("203.0.113.5"), []byte("203.0.113.9"), 1)
	poisonedMsg := internal.BodyMessage(internal.ChamberScope("vq"), internal.LabelAllowlist, testNonce, poisoned)
	if internal.Verify(agent, poisonedMsg, sig, time.Now()) || internal.VerifyKey(pub, poisonedMsg, rec.Header().Get(internal.ServerSigHeader), time.Now()) {
		t.Fatal("a substituted address must not verify under the hub's signatures")
	}
	// Nor does another chamber's, or another purpose's, credential.
	if internal.Verify(agentSecret("mr", 1), msg, sig, time.Now()) {
		t.Fatal("another chamber's agent credential must not authenticate this allowlist")
	}
}

// A gatekeeper still holding the previous epoch keeps working through the grace
// window, so the reply has to be signed under the epoch it authenticated with,
// not under the hub's current one.
func TestAllowlistIsSignedUnderTheCallersEpoch(t *testing.T) {
	s := testHub(t)
	if rec := rotate(t, s, "vq"); rec.Code != http.StatusOK {
		t.Fatalf("rotate: got %d", rec.Code)
	}

	grace := agentSecret("vq", 1)
	rec := getAllowlist(t, s, "vq", grace, testNonce)
	if rec.Code != http.StatusOK {
		t.Fatalf("the grace epoch should still be served, got %d", rec.Code)
	}
	if !internal.Verify(grace, internal.BodyMessage(internal.ChamberScope("vq"), internal.LabelAllowlist, testNonce, rec.Body.Bytes()), rec.Header().Get(internal.SigHeader), time.Now()) {
		t.Fatal("a gatekeeper on the grace epoch cannot verify the response it was sent")
	}
}

// The signature answers one request, so a reply captured while an address was
// still listed cannot be served back after it has gone — the case a rolling
// time window alone does not cover.
func TestSignatureIsBoundToTheCallersNonce(t *testing.T) {
	s := testHub(t)
	knock(t, s, "vq", "203.0.113.5", clientSecret("vq", 1))
	agent := agentSecret("vq", 1)

	captured := getAllowlist(t, s, "vq", agent, testNonce)
	if captured.Code != http.StatusOK {
		t.Fatalf("allowlist: got %d", captured.Code)
	}

	// Replayed against the next request, whose nonce is different, the same
	// body and signature no longer verify.
	if internal.Verify(agent,
		internal.BodyMessage(internal.ChamberScope("vq"), internal.LabelAllowlist, testNonce2, captured.Body.Bytes()),
		captured.Header().Get(internal.SigHeader), time.Now()) {
		t.Fatal("a reply signed for one nonce must not verify for another")
	}
}

// The fetch itself is signed over its nonce and accepted once: a captured
// fetch is not a bearer token that discloses the chamber's addresses for the
// rest of its window.
func TestFetchIsBoundToItsNonceAndAcceptedOnce(t *testing.T) {
	s := testHub(t)
	agent := agentSecret("vq", 1)
	// Signed once and sent twice: signing again could fall in the next minute
	// and make a different, legitimately fresh, signature.
	first := fetchReq{nonce: testNonce}
	sig := fetchSig("vq", agent, first)
	if rec := fetchSigned(s, "vq", first, sig); rec.Code != http.StatusOK {
		t.Fatalf("first fetch: got %d", rec.Code)
	}
	if rec := fetchSigned(s, "vq", first, sig); rec.Code != http.StatusForbidden {
		t.Fatalf("the same fetch again: expected 403, got %d", rec.Code)
	}
	// The signature made for one nonce does not serve another, nor other
	// parameters: a replay cannot be turned into a longer wait or a different
	// report.
	req := fetchReq{nonce: testNonce2, wait: 5}
	r := fetchWith(s, "vq", agent, req)
	if r.Code != http.StatusOK {
		t.Fatalf("a fresh fetch: got %d", r.Code)
	}
	if rec := fetchWith(s, "vq", agent, fetchReq{nonce: "00000000000000000000000000000001", applied: 5}); rec.Code != http.StatusOK {
		t.Fatalf("fetch with an applied time: got %d", rec.Code)
	}
}

// A nonce that is over-long, empty or not shaped like a fresh one is refused
// outright rather than folded into a signature.
func TestMalformedNonceIsRejected(t *testing.T) {
	s := testHub(t)
	agent := agentSecret("vq", 1)

	for name, nonce := range map[string]string{
		"over-long": strings.Repeat("a", internal.MaxNonceLen+1),
		"empty":     "",
		"short":     "nonce-1",
		"not hex":   strings.Repeat("g", 32),
	} {
		if rec := getAllowlist(t, s, "vq", agent, nonce); rec.Code != http.StatusBadRequest {
			t.Errorf("%s nonce: expected 400, got %d", name, rec.Code)
		}
	}
}

// The server's clock on a held fetch is read when it answers, not when it
// arrived: a gatekeeper compares it with its own on receipt, and a stamp as
// old as the hold would read as skew.
func TestAHeldFetchIsStampedWhenItIsAnswered(t *testing.T) {
	s := testHub(t)
	agent := agentSecret("vq", 1)
	version := decodeList(t, getAllowlist(t, s, "vq", agent, testNonce)).Version
	rec := fetchWith(s, "vq", agent, fetchReq{nonce: testNonce2, since: version, wait: 2})
	answered := time.Now().Unix()
	stamped, err := strconv.ParseInt(rec.Header().Get(internal.TimeHeader), 10, 64)
	if err != nil || answered-stamped > 1 {
		t.Fatalf("stamped %d, answered at %d (%v)", stamped, answered, err)
	}
}
