package internal

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// A credential is either a shared secret (hex, used with HMAC-SHA256 on both
// sides) or an Ed25519 key, written "ed25519:<64 hex>". A peer holds the seed
// of its key pair and the server holds only the public key, so a database that
// leaks hands out nothing a peer could be impersonated with. The same string
// form is used wherever a credential is read (environment, credential file,
// Portal), so an installation moves from one kind to the other without a new
// flag.
const KeyPrefix = "ed25519:"

// Credential signs requests on a peer's behalf.
type Credential struct {
	secret []byte
	key    ed25519.PrivateKey
}

// ParseCredential reads a credential in its string form.
func ParseCredential(s string) (Credential, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Credential{}, errors.New("empty credential")
	}
	if strings.HasPrefix(s, KeyPrefix) {
		seed, err := hex.DecodeString(s[len(KeyPrefix):])
		if err != nil || len(seed) != ed25519.SeedSize {
			return Credential{}, errors.New("an ed25519 credential is the prefix followed by 64 hex characters")
		}
		return Credential{key: ed25519.NewKeyFromSeed(seed)}, nil
	}
	return Credential{secret: []byte(s)}, nil
}

// SecretCredential wraps a shared secret.
func SecretCredential(secret []byte) Credential { return Credential{secret: secret} }

// IsKey reports whether this is a key pair rather than a shared secret.
func (c Credential) IsKey() bool { return c.key != nil }

// Secret returns the shared secret, or nil for a key pair.
func (c Credential) Secret() []byte { return c.secret }

// PublicKey returns the public half in its string form, or "" for a secret.
func (c Credential) PublicKey() string {
	if c.key == nil {
		return ""
	}
	return KeyPrefix + hex.EncodeToString(c.key.Public().(ed25519.PublicKey))
}

// String returns the credential in the form ParseCredential reads.
func (c Credential) String() string {
	if c.key != nil {
		return KeyPrefix + hex.EncodeToString(c.key.Seed())
	}
	return string(c.secret)
}

// Sign produces the token for msg at time at: an HMAC under a shared secret, or
// an Ed25519 signature under a key, both over the same windowed message.
func (c Credential) Sign(msg string, at time.Time) string {
	if c.key != nil {
		return hex.EncodeToString(ed25519.Sign(c.key, windowed(at.Unix()/windowSeconds, msg)))
	}
	return Sign(c.secret, msg, at)
}

// GenerateKey makes a fresh Ed25519 credential.
func GenerateKey() (Credential, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Credential{}, fmt.Errorf("generate key: %w", err)
	}
	return Credential{key: priv}, nil
}

// ParsePublicKey reads "ed25519:<64 hex>".
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, KeyPrefix) {
		return nil, errors.New("a public key is written ed25519:<64 hex characters>")
	}
	raw, err := hex.DecodeString(s[len(KeyPrefix):])
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("a public key is written ed25519:<64 hex characters>")
	}
	return ed25519.PublicKey(raw), nil
}

// VerifyKey reports whether sig is pub's signature over msg in the current
// window or one of its neighbours.
func VerifyKey(pub ed25519.PublicKey, msg, sig string, now time.Time) bool {
	raw, err := hex.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return false
	}
	w := now.Unix() / windowSeconds
	for _, cand := range [...]int64{w, w - 1, w + 1} {
		if ed25519.Verify(pub, windowed(cand, msg), raw) {
			return true
		}
	}
	return false
}

// VerifyWith checks sig against a stored credential string: the public key of
// a key pair, or a shared secret.
func VerifyWith(stored, msg, sig string, now time.Time) bool {
	if strings.HasPrefix(stored, KeyPrefix) {
		pub, err := ParsePublicKey(stored)
		if err != nil {
			return false
		}
		return VerifyKey(pub, msg, sig, now)
	}
	return Verify([]byte(stored), msg, sig, now)
}

func windowed(window int64, msg string) []byte {
	return []byte(strconv.FormatInt(window, 10) + ":" + msg)
}

// SigningKey is a server's Ed25519 key for signing replies. The Go server
// derives it from the master secret so it needs no storage and survives a
// restart; the Workers server generates and stores one.
func SigningKey(seed []byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(seed)
}

// DeriveSigningSeed produces the Go server's signing seed from its master.
func DeriveSigningSeed(master []byte) []byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte("signing-key"))
	return mac.Sum(nil)
}

// PublicKeyString renders a public key in its string form.
func PublicKeyString(pub ed25519.PublicKey) string {
	return KeyPrefix + hex.EncodeToString(pub)
}

// SignWithKey signs msg for the current window under a server signing key.
func SignWithKey(key ed25519.PrivateKey, msg string, at time.Time) string {
	return hex.EncodeToString(ed25519.Sign(key, windowed(at.Unix()/windowSeconds, msg)))
}
