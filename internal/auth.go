package internal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// SigHeader carries the hub's signature over a response body. The request
// direction uses AuthHeader; a response is signed with the same credential in
// the other direction.
const SigHeader = "X-OpenSesame-Sig"

// NonceHeader carries a fresh random value chosen by the caller, which the hub
// folds into the signature over its reply. It is what makes a signed response
// answer *this* request: without it, a response captured inside the HMAC window
// could be played back later to restore an address that has since been removed.
const NonceHeader = "X-OpenSesame-Nonce"

// MaxNonceLen bounds what the hub will fold into a signature.
const MaxNonceLen = 64

// nonceLen is the length of a value produced by Nonce: 16 random bytes, hex.
const nonceLen = 32

// ValidNonce reports whether s is shaped like a value produced by Nonce. Servers
// insist on it for both directions, so a caller cannot choose a short or
// predictable value and so an empty nonce never reaches a signature.
func ValidNonce(s string) bool {
	if len(s) != nonceLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// AuthHeader carries the caller's token on requests that are not a JSON body.
const AuthHeader = "X-OpenSesame-Auth"

// LabelAllowlist names the allowlist in a body signature, so a signature minted
// over one kind of response can never be presented as another.
const LabelAllowlist = "allowlist"

// windowSeconds is the width of the rolling HMAC window. The timestamp itself
// is never transmitted: both sides derive the current window number from their
// own clock, so a token is only valid for roughly one window.
const windowSeconds = 60

// BodyMessage builds the value a response signature authenticates: the scope
// (the chamber or the gatekeeper the reply is for), a label naming the kind of
// response, the caller's nonce, and a hash of the exact bytes sent. It is passed through Sign/Verify like any other token, so a
// signature is bound to the current time window as well — but the nonce is what
// ties it to one request, so a captured reply cannot be served again even within
// that window.
func BodyMessage(scope, label, nonce string, body []byte) string {
	return scope + ":" + label + ":" + nonce + ":" + BodyHash(body)
}

// Nonce returns a fresh random value for one request. It fails rather than
// returning something predictable: a guessable nonce would let an attacker
// prepare a reply in advance.
func Nonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Sign produces the authentication token for msg at time at.
func Sign(secret []byte, msg string, at time.Time) string {
	return computeToken(secret, msg, at.Unix()/windowSeconds)
}

// Verify reports whether provided is a valid token for msg at time now. It
// accepts the current window plus the two neighbours so that a request made
// near a window boundary, or with modest clock skew, still validates.
func Verify(secret []byte, msg, provided string, now time.Time) bool {
	if provided == "" {
		return false
	}
	w := now.Unix() / windowSeconds
	for _, cand := range [...]int64{w, w - 1, w + 1} {
		if hmac.Equal([]byte(computeToken(secret, msg, cand)), []byte(provided)) {
			return true
		}
	}
	return false
}

func computeToken(secret []byte, msg string, window int64) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strconv.FormatInt(window, 10)))
	mac.Write([]byte{':'})
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// ReplayTTL is how long a verified signature must be remembered. Verify accepts
// the window a token was minted in plus one on either side, so one token can
// verify over three windows; the extra window is slack for the sweep interval.
const ReplayTTL = time.Duration(4*windowSeconds) * time.Second

// ReplayGuard remembers signatures that have already been accepted, so each can
// be accepted once. Callers must admit a value only after it has verified: that
// is what keeps an unauthenticated request from growing the set.
type ReplayGuard struct {
	mu        sync.Mutex
	seen      map[string]time.Time // key -> when it may be forgotten
	max       int
	lastSweep time.Time
}

// NewReplayGuard returns a guard that holds at most max values. When it is full
// it refuses new ones rather than forgetting old ones: a refused knock is
// retried by the client on its next interval, whereas a forgotten value can be
// replayed.
func NewReplayGuard(max int) *ReplayGuard {
	return &ReplayGuard{seen: make(map[string]time.Time), max: max}
}

// Admit records key and reports whether it is new. It returns false for a value
// seen within ReplayTTL, and when the guard is full of unexpired values.
func (g *ReplayGuard) Admit(key string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	if exp, ok := g.seen[key]; ok && now.Before(exp) {
		return false
	}
	if len(g.seen) >= g.max || now.Sub(g.lastSweep) >= time.Second {
		g.lastSweep = now
		for k, exp := range g.seen {
			if !now.Before(exp) {
				delete(g.seen, k)
			}
		}
		if len(g.seen) >= g.max {
			return false
		}
	}
	g.seen[key] = now.Add(ReplayTTL)
	return true
}

// Export returns every unexpired key with the time it may be forgotten, so the
// memory can outlive the process: a knock captured just before a restart is
// then no more replayable than any other.
func (g *ReplayGuard) Export(now time.Time) map[string]time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]time.Time, len(g.seen))
	for k, exp := range g.seen {
		if now.Before(exp) {
			out[k] = exp
		}
	}
	return out
}

// Import restores keys saved by Export, dropping any already expired and never
// growing past the guard's bound.
func (g *ReplayGuard) Import(saved map[string]time.Time, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, exp := range saved {
		if len(g.seen) >= g.max {
			return
		}
		if now.Before(exp) && exp.Sub(now) <= ReplayTTL {
			g.seen[k] = exp
		}
	}
}

// Snapshot returns the keys currently remembered, for tests and diagnostics.
func (g *ReplayGuard) Snapshot() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.seen))
	for k := range g.seen {
		out = append(out, k)
	}
	return out
}
