package internal

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

// Protocol is the wire protocol generation every agent request announces in
// ProtocolHeader. A server answers a request from another generation with 426
// and the generations it speaks, so a mismatch is a clear message rather than
// a signature that silently fails to verify.
const Protocol = 2

// ProtocolHeader carries the protocol generation on every request and reply.
const ProtocolHeader = "X-OpenSesame-Protocol"

// TimeHeader carries the server's clock (Unix seconds) on every reply, so a
// client refused for any reason can tell a wrong clock from a wrong credential
// without guessing from the HTTP Date header.
const TimeHeader = "X-OpenSesame-Time"

// ServerSigHeader carries the server's Ed25519 signature over a reply body,
// under the server's own signing key rather than the caller's credential. It
// is what lets a gatekeeper trust a list without that trust resting on a secret
// every gatekeeper of the chamber also holds.
const ServerSigHeader = "X-OpenSesame-Server-Sig"

// AppliedHeader tells the server when a gatekeeper last installed a list
// successfully (Unix seconds, 0 before the first), and AppliedHashHeader which
// list that was (the fingerprint of the reply it applied). Both are bound into
// the fetch signature.
const (
	AppliedHeader     = "X-OpenSesame-Applied"
	AppliedHashHeader = "X-OpenSesame-Applied-Hash"
)

// Credential-free constants shared by the servers and the gatekeeper.
const (
	// LeaseSeconds bounds how far ahead any lease reaches: a gatekeeper that
	// stops hearing from its server stops allowing every address within this.
	LeaseSeconds = 120
	// MaxLeaseAheadSeconds is the furthest deadline a gatekeeper will install.
	// Anything beyond it is a clock problem or a forgery that slipped past the
	// signature.
	MaxLeaseAheadSeconds = 180
	// MaxWaitSeconds is the longest a long-poll may be held.
	MaxWaitSeconds = 60
)

// Scopes name whose credential a message is under. The Go server scopes by
// chamber; the Workers policy server by Device or Gatekeeper.
func ChamberScope(chamber string) string       { return "chamber:" + chamber }
func DeviceScope(device string) string         { return "device:" + device }
func GatekeeperScope(gatekeeper string) string { return "gatekeeper:" + gatekeeper }

// Labels name the kind of exchange inside a signed message, so a signature
// minted for one exchange can never be presented as another.
const (
	LabelKnock  = "knock"
	LabelLeave  = "leave"
	LabelFetch  = "fetch"
	LabelRotate = "rotate"
	LabelRevoke = "revoke"
)

// BodyHash is the hex SHA-256 of exact request or reply bytes.
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// RequestMessage is what a knock or a leave authenticates: the exchange, the
// scope, the address family the server observed, and a hash of the exact body
// bytes. Everything in the body (nonce, node, name, health, requested prefix
// and lifetime) is therefore signed, and a field added later is covered without
// another change here.
func RequestMessage(label, scope, family string, body []byte) string {
	return label + ":" + scope + ":" + family + ":" + BodyHash(body)
}

// FetchMessage is what an allowlist fetch authenticates. The nonce is bound so
// a captured fetch is not a bearer token for the rest of its window; since and
// wait are bound so a replay cannot be turned into a different request; the
// applied time and fingerprint are bound so what the gatekeeper reports about
// itself cannot be altered in transit.
func FetchMessage(scope, nonce string, since uint64, wait int, applied int64, appliedHash string) string {
	return LabelFetch + ":" + scope + ":" + nonce + ":" + strconv.FormatUint(since, 10) + ":" +
		strconv.Itoa(wait) + ":" + strconv.FormatInt(applied, 10) + ":" + appliedHash
}

// RotateMessage is what a rotation authenticates, under the master: the
// exchange, the chamber and a hash of the exact body bytes. The nonce in the
// body makes every signature distinct, so the server can accept each once, and
// the revoke flag is in the body so a captured plain rotation cannot be posted
// again as a revoking one.
func RotateMessage(chamber string, body []byte) string {
	return LabelRotate + ":" + ChamberScope(chamber) + ":" + BodyHash(body)
}

// RevokeMessage is what a node revocation authenticates, under the master:
// the exchange, the chamber and a hash of the exact body bytes, which name
// the node and carry a fresh nonce.
func RevokeMessage(chamber string, body []byte) string {
	return LabelRevoke + ":" + ChamberScope(chamber) + ":" + BodyHash(body)
}

// Lease is one allowed address with the moment it must stop being allowed.
// Prefix narrows or widens it to a network (an exact address is 32 or 128);
// Ports, when present, restricts it to those "tcp/22"-style services, and when
// absent means every port the referencing rule covers.
type Lease struct {
	IP        string   `json:"ip"`
	Prefix    int      `json:"prefix,omitempty"`
	Ports     []string `json:"ports,omitempty"`
	ExpiresAt int64    `json:"expires_at"`
}

// Key identifies a lease for membership purposes: the address, its prefix and
// its ports, but not its deadline, which every refresh moves.
func (l Lease) Key() string {
	k := l.IP + "/" + strconv.Itoa(l.Prefix)
	if len(l.Ports) > 0 {
		ports := append([]string(nil), l.Ports...)
		sort.Strings(ports)
		k += "|" + strings.Join(ports, ",")
	}
	return k
}

// Delta describes a reply that carries only what changed since the version the
// gatekeeper said it last applied: Entries then holds the leases added or
// changed, Removed the addresses gone, and every other lease the gatekeeper
// already holds is extended to the reply's LeaseUntil.
type Delta struct {
	Since   uint64   `json:"since"`
	Removed []string `json:"removed"`
}

// Rotation hands a peer the credential for the next epoch, wrapped under the
// credential it authenticated with, so a planned rotation needs no out-of-band
// handout. It is only ever sent to a peer still on the previous epoch after a
// plain (not revoking) rotation.
type Rotation struct {
	Epoch  uint32 `json:"epoch"`
	Secret string `json:"secret"`
}

// AllowlistReply is what a gatekeeper fetches from either server.
type AllowlistReply struct {
	Protocol    int       `json:"protocol"`
	Chamber     string    `json:"chamber"`
	Version     uint64    `json:"version,omitempty"`
	IssuedAt    int64     `json:"issued_at"`
	LeaseUntil  int64     `json:"lease_until"`
	Fingerprint string    `json:"fingerprint"`
	Entries     []Lease   `json:"entries"`
	Delta       *Delta    `json:"delta,omitempty"`
	Rotation    *Rotation `json:"rotation,omitempty"`
}

// Fingerprint summarises which leases a list holds, ignoring their deadlines:
// the hash of the sorted lease keys. A gatekeeper reports the fingerprint of
// the last list it applied, and a server may hold a fetch until the chamber's
// fingerprint differs from it.
func Fingerprint(entries []Lease) string {
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, e.Key())
	}
	sort.Strings(keys)
	return BodyHash([]byte(strings.Join(keys, "\n")))
}

// KnockReply tells the client what the server made of its knock.
type KnockReply struct {
	OK                bool      `json:"ok"`
	Protocol          int       `json:"protocol"`
	Address           string    `json:"address"`
	Family            string    `json:"family"`
	Prefix            int       `json:"prefix"`
	PresenceExpiresAt int64     `json:"presence_expires_at"`
	Interval          int       `json:"interval,omitempty"`
	Chambers          []string  `json:"chambers,omitempty"`
	Rotation          *Rotation `json:"rotation,omitempty"`
}

// ErrorReply is the body of every refusal, with the server's clock so a client
// can tell skew from a bad credential.
type ErrorReply struct {
	Error      string `json:"error"`
	Message    string `json:"message,omitempty"`
	ServerTime int64  `json:"server_time"`
	Supported  []int  `json:"supported,omitempty"`
}

// Error codes.
const (
	ErrProtocol    = "protocol_version"
	ErrCredentials = "invalid_credentials"
	ErrBadRequest  = "bad_request"
	ErrAddress     = "address"
)

// ValidPort reports whether s is a "tcp/22"-style service.
func ValidPort(s string) bool {
	proto, port, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}

// Family reports "4" or "6" for a parsed address that is known to be one or
// the other.
func Family(isV4 bool) string {
	if isV4 {
		return "4"
	}
	return "6"
}

// ExactPrefix is the prefix length that means one address.
func ExactPrefix(family string) int {
	if family == "4" {
		return 32
	}
	return 128
}

// KnockHealth is what a client tells the server about its own knocking: how
// often it means to knock, how many cycles failed outright before this one,
// how many attempts this one took, and why the last failure happened. It is
// covered by the knock signature like the rest of the body, and is shown to an
// administrator; no decision about access reads it.
type KnockHealth struct {
	Interval int    `json:"interval"`
	Failures int    `json:"failures"`
	Attempts int    `json:"attempts"`
	Reason   string `json:"reason,omitempty"`
}

// KnockReasons are the values Reason may take.
var KnockReasons = []string{"timeout", "network", "no-route", "rate-limited", "server-error", "refused", "clock-skew"}

// Valid reports whether a report is within the bounds a server accepts.
func (h *KnockHealth) Valid() bool {
	if h == nil {
		return true
	}
	if h.Interval < 1 || h.Interval > 86400 || h.Failures < 0 || h.Failures > 100000 || h.Attempts < 1 || h.Attempts > 100 {
		return false
	}
	if h.Reason == "" {
		return true
	}
	for _, r := range KnockReasons {
		if r == h.Reason {
			return true
		}
	}
	return false
}

// KnockRequest is the body of a knock. Every field is covered by the signature
// in AuthHeader, which is made over the exact bytes sent.
type KnockRequest struct {
	Nonce string `json:"nonce"`
	// Node identifies the machine across address changes, so a knock from a
	// new address replaces the node's previous one for that family instead of
	// leaving it allowed until it expires. On the Go server it also names the
	// credential a knock is verified under: a node credential is derived for
	// this name, so only its holder can knock as this node. A holder of the
	// chamber-wide credential, where the server still accepts one, can claim
	// any node.
	Node string `json:"node,omitempty"`
	// Name is a display label for notifications and status.
	Name string `json:"name,omitempty"`
	// Epoch says which credential generation signed this, so the Go server
	// verifies once instead of trying each live epoch.
	Epoch uint32 `json:"epoch,omitempty"`
	// TTL asks for a shorter presence than the server's default, in seconds.
	TTL int `json:"ttl,omitempty"`
	// Prefix asks for a network rather than one address (an IPv6 /64 whose
	// temporary addresses rotate, say); the server narrows it to what it allows.
	Prefix int          `json:"prefix,omitempty"`
	Health *KnockHealth `json:"health,omitempty"`
}

// LeaveRequest withdraws presence for the address the server observes.
type LeaveRequest struct {
	Nonce string `json:"nonce"`
	Node  string `json:"node,omitempty"`
}

// RevokeRequest is the body of a node revocation. Every field is covered by
// the master's signature over the exact bytes sent.
type RevokeRequest struct {
	Nonce string `json:"nonce"`
	Node  string `json:"node"`
}

// RotateRequest is the body of a rotation. Every field is covered by the
// master's signature over the exact bytes sent.
type RotateRequest struct {
	Nonce string `json:"nonce"`
	// Revoke retires the previous epoch at once instead of leaving it a grace
	// period: the epoch advances by two and nothing is handed out in band.
	Revoke bool `json:"revoke,omitempty"`
}
