package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"opensesame/internal"
)

// maxKnockBody bounds a knock or leave body. The signature is made over the
// exact bytes, so there is nothing to gain from a large one.
const maxKnockBody = 4096

// reply writes a JSON body with the headers every answer carries: the protocol
// generation, and the server's clock so a refused client can tell skew from a
// bad credential.
func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers a refusal. Every credential failure uses the same code and
// message, so a replay cannot be told from a forgery and an epoch from a
// mistyped secret.
func fail(w http.ResponseWriter, status int, code, message string) {
	reply(w, status, internal.ErrorReply{Error: code, Message: message, ServerTime: time.Now().Unix()})
}

func refuse(w http.ResponseWriter) {
	fail(w, http.StatusForbidden, internal.ErrCredentials, "invalid or expired signature")
}

// stamp adds the headers every response carries, and refuses a request from
// another protocol generation before anything else looks at it.
func stamp(agent bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(internal.ProtocolHeader, strconv.Itoa(internal.Protocol))
		w.Header().Set(internal.TimeHeader, strconv.FormatInt(time.Now().Unix(), 10))
		if agent {
			if v := r.Header.Get(internal.ProtocolHeader); v != strconv.Itoa(internal.Protocol) {
				reply(w, http.StatusUpgradeRequired, internal.ErrorReply{
					Error:      internal.ErrProtocol,
					Message:    "this server speaks OpenSesame protocol " + strconv.Itoa(internal.Protocol) + "; upgrade the client or gatekeeper",
					ServerTime: time.Now().Unix(),
					Supported:  []int{internal.Protocol},
				})
				return
			}
		}
		h(w, r)
	}
}

// readBody reads a bounded request body, returning the exact bytes a
// signature was made over.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKnockBody))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, internal.ErrBadRequest, "body too large")
		return nil, false
	}
	return body, true
}

func decodeStrict(body []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// observed returns the address a knock or leave is for, or answers the request
// when there is none to be had.
func (s *server) observed(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	ip := clientIP(r, s.ipHeader, s.trustedProxies)
	if ip == nil || !allowedIP(ip) {
		fail(w, http.StatusForbidden, internal.ErrAddress, "no public address observed")
		return "", "", false
	}
	return ip.String(), internal.Family(ip.To4() != nil), true
}

// rotation hands a peer that authenticated under the previous epoch the
// current one's secret, wrapped under the one it holds. secret derives the
// peer's own credential at a given epoch: the chamber-wide client or agent
// secret, or a node's. Only a plain rotation leaves a previous epoch anyone
// was ever issued, so a revocation never results in one of these: a peer
// verified under an older epoch, as one held across a revoking rotation can
// be, is offered nothing. The caller holds rotateMu for reading, so the
// current epoch is one that reached disk.
func (s *server) rotation(purpose, chamber string, verified uint32, secret func(epoch uint32) []byte) *internal.Rotation {
	current := s.epochOf(chamber)
	if verified+1 != current {
		return nil
	}
	old := secret(verified)
	next := secret(current)
	wrapped, err := internal.Wrap(old, purpose, chamber, current, next)
	if err != nil {
		log.Printf("[%s] could not wrap the epoch %d secret: %v", chamber, current, err)
		return nil
	}
	return &internal.Rotation{Epoch: current, Secret: wrapped}
}

// handleRegister authenticates a knock and records the caller's address.
//
// The chamber comes from the path and is never checked against a list: the hub
// derives the expected credential for that name, so a namespace exists exactly
// when somebody holds a key for it. The signature in the auth header is made
// over the exact body bytes, so every field in the body is authenticated.
func (s *server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, http.StatusMethodNotAllowed, internal.ErrBadRequest, "method not allowed")
		return
	}
	name, ok := chamberName(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req internal.KnockRequest
	if err := decodeStrict(body, &req); err != nil || !internal.ValidNonce(req.Nonce) || !req.Health.Valid() ||
		req.TTL < 0 || req.Prefix < 0 || req.Prefix > 128 {
		fail(w, http.StatusBadRequest, internal.ErrBadRequest, "malformed knock: a fresh nonce and well-formed fields are required")
		return
	}
	ip, family, ok := s.observed(w, r)
	if !ok {
		return
	}
	sig := r.Header.Get(internal.AuthHeader)
	// Held from verifying the credential until the address is recorded, so a
	// revocation lands wholly before or after this knock.
	s.rotateMu.RLock()
	cred, ok := s.verifyClient(name, req.Node, internal.RequestMessage(internal.LabelKnock, internal.ChamberScope(name), family, body), sig, req.Epoch)
	if !ok {
		s.rotateMu.RUnlock()
		refuse(w)
		return
	}
	epoch := cred.epoch
	// Only now, with the signature verified, is it worth remembering: the same
	// answer as a bad signature, so a replay cannot be told apart from a forgery.
	if !s.replay.Admit(internal.LabelKnock+":"+name+":"+sig, time.Now()) {
		s.rotateMu.RUnlock()
		refuse(w)
		return
	}
	s.store.markDirty() // the replay memory changed too

	now := time.Now()
	s.sawEpoch(name, epoch, now)
	prefix, expires := s.chamberFor(name).record(ip, family, req, now)
	// Wrapped under the caller's own credential, node or chamber-wide, and
	// labelled "client" either way, which is the purpose a client unwraps with.
	rotation := s.rotation(internal.PurposeClient, name, epoch, func(e uint32) []byte { return s.secret(name, cred, e) })
	s.rotateMu.RUnlock()
	reply(w, http.StatusOK, internal.KnockReply{
		OK:                true,
		Protocol:          internal.Protocol,
		Address:           ip,
		Family:            family,
		Prefix:            prefix,
		PresenceExpiresAt: expires.Unix(),
		Interval:          int(s.clientInterval / time.Second),
		Rotation:          rotation,
	})
}

// handleLeave withdraws the caller's address at once, so a machine shutting
// down or changing networks does not stay allowed until its presence expires.
func (s *server) handleLeave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, http.StatusMethodNotAllowed, internal.ErrBadRequest, "method not allowed")
		return
	}
	name, ok := chamberName(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req internal.LeaveRequest
	if err := decodeStrict(body, &req); err != nil || !internal.ValidNonce(req.Nonce) {
		fail(w, http.StatusBadRequest, internal.ErrBadRequest, "malformed leave: a fresh nonce is required")
		return
	}
	ip, family, ok := s.observed(w, r)
	if !ok {
		return
	}
	sig := r.Header.Get(internal.AuthHeader)
	cred, ok := s.verifyClient(name, req.Node, internal.RequestMessage(internal.LabelLeave, internal.ChamberScope(name), family, body), sig, 0)
	if !ok {
		refuse(w)
		return
	}
	epoch := cred.epoch
	if !s.replay.Admit(internal.LabelLeave+":"+name+":"+sig, time.Now()) {
		refuse(w)
		return
	}
	s.store.markDirty()
	s.sawEpoch(name, epoch, time.Now())
	left := false
	if c, ok := s.lookup(name); ok {
		left = c.leave(ip)
	}
	reply(w, http.StatusOK, map[string]any{"ok": true, "protocol": internal.Protocol, "address": ip, "left": left})
}

// handleAllowlist serves one chamber's leases to its gatekeepers.
//
// It authenticates with the chamber's *agent* credential, a different key space
// from the client one, so a client cannot enumerate who is allowed in. The
// request signature binds the nonce, the long-poll parameters and what the
// gatekeeper reports about itself, and is accepted once. With ?version=N
// matching the current version the request blocks for up to ?wait= seconds, so
// a newly admitted client reaches every gatekeeper within milliseconds rather
// than on the next poll; with N still in the chamber's history, only the
// changes since N are sent.
//
// The response is signed twice over the caller's nonce and its exact bytes:
// with the agent credential under the epoch the caller authenticated with, and
// with the server's own signing key. A gatekeeper given the server's public key
// trusts the second, so a list's authenticity does not rest on a secret every
// gatekeeper of the chamber also holds.
func (s *server) handleAllowlist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		fail(w, http.StatusMethodNotAllowed, internal.ErrBadRequest, "method not allowed")
		return
	}
	name, ok := chamberName(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	nonce := r.Header.Get(internal.NonceHeader)
	if !internal.ValidNonce(nonce) {
		fail(w, http.StatusBadRequest, internal.ErrBadRequest, "a fresh nonce is required")
		return
	}
	since, _ := strconv.ParseUint(r.URL.Query().Get("version"), 10, 64)
	wait := 0
	if v := r.URL.Query().Get("wait"); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
			wait = secs
		}
	}
	if wait > internal.MaxWaitSeconds {
		wait = internal.MaxWaitSeconds
	}
	applied, _ := strconv.ParseInt(r.Header.Get(internal.AppliedHeader), 10, 64)
	appliedHash := r.Header.Get(internal.AppliedHashHeader)
	if len(appliedHash) > 64 {
		fail(w, http.StatusBadRequest, internal.ErrBadRequest, "malformed applied fingerprint")
		return
	}

	scope := internal.ChamberScope(name)
	sig := r.Header.Get(internal.AuthHeader)
	epoch, ok := s.verify(internal.PurposeAgent, name, internal.FetchMessage(scope, nonce, since, wait, applied, appliedHash), sig, 0)
	if !ok {
		refuse(w)
		return
	}
	if !s.replay.Admit(internal.LabelFetch+":"+name+":"+sig, time.Now()) {
		refuse(w)
		return
	}
	s.store.markDirty()
	s.sawEpoch(name, epoch, time.Now())

	// Create on demand: a gatekeeper may legitimately start polling before the
	// chamber's first client has knocked.
	resp := s.chamberFor(name).allowlist(r.Context(), since, time.Duration(wait)*time.Second)
	// The hold may have outlasted the credential: a fetch verified before a
	// revoking rotation is answered like any other under a revoked one.
	s.rotateMu.RLock()
	if !s.epochLive(name, epoch) {
		s.rotateMu.RUnlock()
		refuse(w)
		return
	}
	resp.Rotation = s.rotation(internal.PurposeAgent, name, epoch, func(e uint32) []byte {
		return internal.DeriveSecret(s.master, internal.PurposeAgent, name, e)
	})
	s.rotateMu.RUnlock()

	// Sign the exact bytes that go on the wire, so the gatekeeper can hash what
	// it received and compare.
	body, err := json.Marshal(resp)
	if err != nil {
		fail(w, http.StatusInternalServerError, internal.ErrBadRequest, "internal error")
		return
	}
	now := time.Now()
	msg := internal.BodyMessage(scope, internal.LabelAllowlist, nonce, body)
	secret := internal.DeriveSecret(s.master, internal.PurposeAgent, name, epoch)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	// Stamped again: the one set on arrival is as old as the hold.
	w.Header().Set(internal.TimeHeader, strconv.FormatInt(now.Unix(), 10))
	w.Header().Set(internal.SigHeader, internal.Sign(secret, msg, now))
	w.Header().Set(internal.ServerSigHeader, internal.SignWithKey(s.signingKey, msg, now))
	_, _ = w.Write(body)
}

type rotateResponse struct {
	Chamber string `json:"chamber"`
	Epoch   uint32 `json:"epoch"`
	// PreviousEpochValid says whether credentials from before this rotation still
	// work. They do after a plain rotation, which is what lets peers be updated
	// one at a time (and lets them pick the new secret up in band); they do not
	// after a revoking rotation, which is the call to make when a credential has leaked.
	PreviousEpochValid bool   `json:"previous_epoch_valid"`
	ClientSecret       string `json:"client_secret"`
	AgentSecret        string `json:"agent_secret"`
	ServerKey          string `json:"server_key"`
}

// handleRotate re-keys a single chamber by bumping its epoch, and returns the
// new credentials to hand out.
//
// It authenticates with the master secret itself, so only
// the hub operator can call it — and returning the secrets leaks nothing, since
// anyone able to authenticate here holds the master and could derive them
// anyway. The previous epoch keeps working until the next rotation, so peers can
// be updated one at a time. With "revoke": true in the body the epoch advances
// by two, so the grace epoch is one nobody was ever given and every previously
// issued credential stops working at once.
//
// Like a knock, the request is signed over its exact body bytes, which carry a
// fresh nonce and the revoke flag, and the signature is accepted once. A
// captured rotation therefore cannot be posted again inside its window, and
// cannot be turned into a revocation, which would hand whoever posted it the
// chamber's new secrets while locking every issued credential out.
func (s *server) handleRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, http.StatusMethodNotAllowed, internal.ErrBadRequest, "method not allowed")
		return
	}

	name, ok := chamberName(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req internal.RotateRequest
	if err := decodeStrict(body, &req); err != nil || !internal.ValidNonce(req.Nonce) {
		fail(w, http.StatusBadRequest, internal.ErrBadRequest, "malformed rotation: a fresh nonce is required")
		return
	}
	// Rotation is authenticated with the master itself, not a derived key: the
	// master has no epoch, so the credential that authorises re-keying does not
	// move when a chamber is re-keyed.
	sig := r.Header.Get(internal.AuthHeader)
	if !internal.Verify(s.master, internal.RotateMessage(name, body), sig, time.Now()) {
		refuse(w)
		return
	}
	if !s.replay.Admit(internal.LabelRotate+":"+name+":"+sig, time.Now()) {
		refuse(w)
		return
	}
	s.store.markDirty() // the replay memory changed too

	// The rotation itself is one transaction, persisted before this answers:
	// the response hands out credentials that are only valid while the new
	// epoch stands. Without somewhere to write it, a new epoch lives only
	// until the next restart, so it is refused rather than handed out looking
	// durable.
	revoke := req.Revoke
	epoch, _, err := s.rotate(name, revoke, time.Now())
	if errors.Is(err, errNotDurable) {
		fail(w, http.StatusConflict, internal.ErrBadRequest, err.Error())
		return
	}
	if err != nil {
		log.Printf("[%s] rotation not persisted: %v", name, err)
		fail(w, http.StatusInternalServerError, internal.ErrBadRequest, "rotation not persisted")
		return
	}

	log.Printf("[%s] rotated to epoch %d (previous epoch revoked: %t)", name, epoch, revoke)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rotateResponse{
		Chamber:            name,
		Epoch:              epoch,
		PreviousEpochValid: !revoke,
		ClientSecret:       string(internal.DeriveSecret(s.master, internal.PurposeClient, name, epoch)),
		AgentSecret:        string(internal.DeriveSecret(s.master, internal.PurposeAgent, name, epoch)),
		ServerKey:          s.publicKey(),
	})
}

type revokeResponse struct {
	Chamber string `json:"chamber"`
	Node    string `json:"node"`
	// Generation is the node's new credential generation. The credential it
	// held, at the generation before, no longer verifies.
	Generation uint32 `json:"generation"`
	Epoch      uint32 `json:"epoch"`
	// ClientSecret is the node's credential at the new generation and the
	// chamber's current epoch: what to install if the machine is to come back,
	// and nothing anyone need keep otherwise.
	ClientSecret string `json:"client_secret"`
	// Evicted is how many addresses the node had registered and lost at once.
	Evicted int `json:"evicted"`
}

// handleRevoke retires one node's credential, leaving the rest of the chamber
// as it is. Like a rotation it is authenticated with the master over a signed
// body carrying a fresh nonce and the node, and the signature is accepted
// once.
func (s *server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, http.StatusMethodNotAllowed, internal.ErrBadRequest, "method not allowed")
		return
	}
	name, ok := chamberName(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req internal.RevokeRequest
	if err := decodeStrict(body, &req); err != nil || !internal.ValidNonce(req.Nonce) || !internal.ValidNode(req.Node) {
		fail(w, http.StatusBadRequest, internal.ErrBadRequest, "malformed revocation: a fresh nonce and a node name are required")
		return
	}
	sig := r.Header.Get(internal.AuthHeader)
	if !internal.Verify(s.master, internal.RevokeMessage(name, body), sig, time.Now()) {
		refuse(w)
		return
	}
	if !s.replay.Admit(internal.LabelRevoke+":"+name+":"+sig, time.Now()) {
		refuse(w)
		return
	}
	s.store.markDirty()

	evicted := 0
	if c, ok := s.lookup(name); ok {
		c.mu.Lock()
		for _, e := range c.entries {
			if e.node == req.Node {
				evicted++
			}
		}
		c.mu.Unlock()
	}
	gen, err := s.revokeNode(name, req.Node)
	if errors.Is(err, errNotDurable) {
		fail(w, http.StatusConflict, internal.ErrBadRequest, err.Error())
		return
	}
	if err != nil {
		log.Printf("[%s] revocation of node %q not persisted: %v", name, req.Node, err)
		fail(w, http.StatusInternalServerError, internal.ErrBadRequest, "revocation not persisted")
		return
	}
	epoch := s.epochOf(name)
	log.Printf("[%s] revoked node %q: generation %d, %d address(es) withdrawn", name, req.Node, gen, evicted)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(revokeResponse{
		Chamber:      name,
		Node:         req.Node,
		Generation:   gen,
		Epoch:        epoch,
		ClientSecret: string(internal.DeriveNodeSecret(s.master, name, req.Node, epoch, gen)),
		Evicted:      evicted,
	})
}
