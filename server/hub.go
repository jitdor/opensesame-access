package main

import (
	"crypto/ed25519"
	"errors"
	"log"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"opensesame/internal"
)

// server is the hub. It holds one master secret and derives every chamber's
// credentials on demand, so it needs no list of chambers: a namespace comes into
// existence the first time somebody authenticates for it, and a name nobody
// holds a key for simply never verifies.
type server struct {
	master       []byte
	expiry       time.Duration
	syncInterval time.Duration
	ipHeader     string
	notify       *notifier
	statusToken  string
	store        *stateStore

	// signingKey signs every allowlist reply in addition to the agent
	// credential. It is derived from the master, so it needs no storage and
	// never changes unless the master does.
	signingKey ed25519.PrivateKey

	// clientInterval is the knock cadence the server recommends to clients.
	clientInterval time.Duration
	// minPrefix4 and minPrefix6 are the widest networks a knock may lease.
	minPrefix4, minPrefix6 int

	// trustedProxies are the networks the connection must come from for ipHeader
	// to be believed. Empty means no check, which is only appropriate when the
	// listener is unreachable except through the proxy.
	trustedProxies []*net.IPNet

	// replay remembers knock, leave and fetch signatures already accepted. It is
	// written to the state file with everything else, so a restart does not
	// forget it.
	replay *internal.ReplayGuard

	// rotateEvery is how often routine rotation re-keys each chamber in
	// band; zero disables it.
	rotateEvery time.Duration
	// requireNode refuses the chamber-wide client credential, so every client
	// must knock under its own node credential and can be revoked alone.
	requireNode bool

	mu       sync.Mutex
	chambers map[string]*chamber
	epochs   map[string]uint32 // chamber -> current credential epoch (default 1)
	// rotated is when each chamber's epoch last moved, or when the hub first
	// saw the chamber, and so also the registry of chambers routine rotation
	// considers.
	rotated map[string]time.Time
	// graceSeen is when a peer last authenticated under the previous epoch
	// since the current rotation. While that is recent the peer has not
	// adopted the current secret, and another rotation would lock it out.
	graceSeen map[string]time.Time
	// nodeGens is each revoked node's current credential generation, by
	// chamber: a node absent here is at generation 0. Bumping it is what
	// revokes a node, since the credential it held no longer derives.
	nodeGens map[string]map[string]uint32

	// rotateMu makes a rotation one transaction — allocate the epoch, persist
	// it, answer — instead of three steps other rotations can interleave with.
	// It is separate from mu, which must not be held across a disk write.
	// Requests read-lock it from verifying a credential to acting on it, so a
	// rotation or revocation cannot land in between: a knock verified under a
	// credential just revoked does not register afterwards, and no reply hands
	// out an epoch that has not reached disk.
	rotateMu sync.RWMutex
}

// errNotDurable refuses a rotation that could not outlive a restart.
var errNotDurable = errors.New("rotation requires --state-file: the new epoch would be lost on restart")

// graceQuiet is how long no peer must have authenticated under the previous
// epoch before routine rotation moves a chamber on again. Peers knock every
// couple of minutes and fetch every half minute, so one still on the old
// secret shows itself well within this.
const graceQuiet = time.Hour

// firstEpoch is the epoch a chamber starts at before any rotation.
const firstEpoch uint32 = 1

func newServer(master []byte, expiry, syncInterval time.Duration, ipHeader string, n *notifier) *server {
	return &server{
		master:         master,
		expiry:         expiry,
		syncInterval:   syncInterval,
		ipHeader:       ipHeader,
		notify:         n,
		signingKey:     internal.SigningKey(internal.DeriveSigningSeed(master)),
		clientInterval: 2 * time.Minute,
		minPrefix4:     32,
		minPrefix6:     128,
		chambers:       make(map[string]*chamber),
		epochs:         make(map[string]uint32),
		rotated:        make(map[string]time.Time),
		graceSeen:      make(map[string]time.Time),
		nodeGens:       make(map[string]map[string]uint32),
		replay:         internal.NewReplayGuard(maxReplayEntries),
	}
}

// maxReplayEntries bounds the replay memory. Only signatures that verified are
// stored, so the bound is reached by credential holders alone: at one knock per
// client per family per interval it is far beyond any real deployment.
const maxReplayEntries = 100_000

// publicKey is the server's signing key in the form a gatekeeper is given.
func (s *server) publicKey() string {
	return internal.PublicKeyString(s.signingKey.Public().(ed25519.PublicKey))
}

// epochOf returns a chamber's current credential epoch.
func (s *server) epochOf(name string) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epochLocked(name)
}

func (s *server) epochLocked(name string) uint32 {
	if e, ok := s.epochs[name]; ok && e >= firstEpoch {
		return e
	}
	return firstEpoch
}

// verify checks sig against the credential derived for this chamber and purpose,
// accepting the current epoch and the one before it, and reports which epoch
// matched. The grace of one epoch means a rotation does not have to be a flag
// day: freshly re-keyed and not-yet-updated peers both work until the next
// rotation. The matched epoch matters to callers that sign a reply — they must
// answer under the same generation the caller authenticated with — and to the
// in-band rotation a peer on the previous epoch is offered.
//
// hint, when it names one of the live epochs, is the only one tried: a peer
// that says which generation it holds costs one HMAC instead of two.
func (s *server) verify(purpose, chamber, msg, sig string, hint uint32) (uint32, bool) {
	if sig == "" {
		return 0, false
	}
	now := time.Now()
	for _, e := range s.liveEpochs(chamber, hint) {
		secret := internal.DeriveSecret(s.master, purpose, chamber, e)
		if internal.Verify(secret, msg, sig, now) {
			return e, true
		}
	}
	return 0, false
}

// liveEpochs is the epochs a credential may currently be under: the current
// one and the one before, or just the one a hint names when it is live.
func (s *server) liveEpochs(chamber string, hint uint32) []uint32 {
	current := s.epochOf(chamber)
	if hint == current || (hint == current-1 && hint >= firstEpoch) {
		return []uint32{hint}
	}
	if current == firstEpoch {
		return []uint32{current} // there is no predecessor
	}
	return []uint32{current, current - 1}
}

// epochLive reports whether a credential under epoch still verifies: the
// current epoch or the one before it.
func (s *server) epochLive(chamber string, epoch uint32) bool {
	current := s.epochOf(chamber)
	return epoch == current || (epoch == current-1 && epoch >= firstEpoch)
}

// clientCredential says which client credential a request verified under: the
// epoch, and for a node credential the node and its generation. It is what a
// reply signed or wrapped for that caller must be made with.
type clientCredential struct {
	epoch uint32
	node  string // "" for the chamber-wide credential
	gen   uint32
}

// secret derives the credential's bytes, at its own epoch or another.
func (s *server) secret(chamber string, c clientCredential, epoch uint32) []byte {
	if c.node != "" {
		return internal.DeriveNodeSecret(s.master, chamber, c.node, epoch, c.gen)
	}
	return internal.DeriveSecret(s.master, internal.PurposeClient, chamber, epoch)
}

// nodeGen is the generation a node's credential is currently derived at.
func (s *server) nodeGen(chamber, node string) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nodeGens[chamber][node]
}

// verifyClient checks a knock or leave. A request that names a node is tried
// under that node's credential first, at its current generation and each live
// epoch; a revoked node's old credential derives for no generation the hub
// still tries, so it fails like any wrong secret. Then, unless the hub
// requires node credentials, the chamber-wide client credential is tried, so a
// deployment can move to node credentials one machine at a time.
func (s *server) verifyClient(chamber, node, msg, sig string, hint uint32) (clientCredential, bool) {
	if sig == "" {
		return clientCredential{}, false
	}
	now := time.Now()
	epochs := s.liveEpochs(chamber, hint)
	if internal.ValidNode(node) {
		gen := s.nodeGen(chamber, node)
		for _, e := range epochs {
			if internal.Verify(internal.DeriveNodeSecret(s.master, chamber, node, e, gen), msg, sig, now) {
				return clientCredential{epoch: e, node: node, gen: gen}, true
			}
		}
	}
	if s.requireNode {
		return clientCredential{}, false
	}
	for _, e := range epochs {
		if internal.Verify(internal.DeriveSecret(s.master, internal.PurposeClient, chamber, e), msg, sig, now) {
			return clientCredential{epoch: e}, true
		}
	}
	return clientCredential{}, false
}

// revokeNode retires one node's credential by moving its generation on, and
// drops the presence it had, so the address it registered is withdrawn from
// every gatekeeper at once rather than at expiry. Nothing else in the chamber
// changes: no epoch moves and no other peer notices. It is persisted before
// returning, like a rotation, and returns the new generation, whose
// credential is what to hand the machine if it is to come back.
func (s *server) revokeNode(chamber, node string) (uint32, error) {
	if !s.store.durable() {
		return 0, errNotDurable
	}
	s.rotateMu.Lock()
	defer s.rotateMu.Unlock()

	s.mu.Lock()
	previous := s.nodeGens[chamber][node]
	if s.nodeGens[chamber] == nil {
		s.nodeGens[chamber] = make(map[string]uint32)
	}
	s.nodeGens[chamber][node] = previous + 1
	s.mu.Unlock()

	// Withdraw first: even if the write below fails, the revoked node is not
	// left allowed while the operator retries.
	if c, ok := s.lookup(chamber); ok {
		c.evictNode(node)
	}
	if err := s.store.flush(); err != nil {
		s.mu.Lock()
		if previous == 0 {
			delete(s.nodeGens[chamber], node)
		} else {
			s.nodeGens[chamber][node] = previous
		}
		s.mu.Unlock()
		return 0, err
	}
	return previous + 1, nil
}

// sawEpoch notes which epoch a verified request was under. One under the
// previous epoch means a peer that has not adopted the current secret yet,
// which holds routine rotation off that chamber.
func (s *server) sawEpoch(name string, epoch uint32, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch < s.epochLocked(name) {
		s.graceSeen[name] = now
	}
}

// rotate moves a chamber's epoch on, by one or, revoking, by two, and persists
// it before returning. It is one transaction: concurrent rotations queue, so
// no two callers are handed the same epoch and none is told of an epoch that
// did not reach disk. A chamber that was just rotated has, by definition, no
// peer seen under its new grace epoch yet.
func (s *server) rotate(name string, revoke bool, now time.Time) (epoch, previous uint32, err error) {
	if !s.store.durable() {
		return 0, 0, errNotDurable
	}
	s.rotateMu.Lock()
	defer s.rotateMu.Unlock()

	s.mu.Lock()
	previous = s.epochLocked(name)
	epoch = previous + 1
	if revoke {
		epoch = previous + 2
	}
	rotatedAt, hadClock := s.rotated[name]
	graceAt, hadGrace := s.graceSeen[name]
	s.epochs[name] = epoch
	s.rotated[name] = now
	delete(s.graceSeen, name)
	s.mu.Unlock()

	// Persist before answering rather than scheduling a coalesced write: a
	// crash in the window before the write would roll the epoch back and
	// invalidate a rotation the caller was told had succeeded.
	if err := s.store.flush(); err != nil {
		// rotateMu is held, so nothing else can have moved this chamber.
		s.mu.Lock()
		s.epochs[name] = previous
		if hadClock {
			s.rotated[name] = rotatedAt
		} else {
			delete(s.rotated, name)
		}
		if hadGrace {
			s.graceSeen[name] = graceAt
		}
		s.mu.Unlock()
		return 0, 0, err
	}
	return epoch, previous, nil
}

// rotateDue performs the routine rotations that are due at now: every chamber
// whose clock is older than rotateEvery, unless a peer has authenticated under
// its previous epoch within graceQuiet, in which case that peer has not picked
// the current secret up and another rotation would lock it out. Such a
// chamber is left as it is and said so, every time, until the peer is fixed.
func (s *server) rotateDue(now time.Time) {
	if s.rotateEvery <= 0 {
		return
	}
	s.mu.Lock()
	var due []string
	for name, at := range s.rotated {
		if now.Sub(at) >= s.rotateEvery {
			due = append(due, name)
		}
	}
	s.mu.Unlock()
	sort.Strings(due)

	for _, name := range due {
		s.mu.Lock()
		current := s.epochLocked(name)
		seen, ok := s.graceSeen[name]
		s.mu.Unlock()
		if ok && now.Sub(seen) < graceQuiet {
			log.Printf("[%s] routine rotation postponed: a peer authenticated under epoch %d %s ago and has not adopted epoch %d; give it --credential-file or re-key it with --derive",
				name, current-1, now.Sub(seen).Round(time.Second), current)
			continue
		}
		epoch, _, err := s.rotate(name, false, now)
		if err != nil {
			log.Printf("[%s] routine rotation failed: %v", name, err)
			continue
		}
		log.Printf("[%s] routine rotation to epoch %d; peers pick the new secret up in band, epoch %d keeps working until the next", name, epoch, epoch-1)
	}
}

// routineRotator runs rotateDue on a cadence. It waits one quiet window first,
// so a peer still on a previous epoch has shown itself after a restart before
// anything is rotated from under it.
func (s *server) routineRotator() {
	time.Sleep(graceQuiet)
	ticker := time.NewTicker(graceQuiet)
	defer ticker.Stop()
	for {
		s.rotateDue(time.Now())
		<-ticker.C
	}
}

// chamberFor returns the live chamber, creating it on first use. Callers must
// only reach this after a signature has verified, so an unauthenticated request
// can never allocate state. A chamber seen for the first time starts its
// rotation clock.
func (s *server) chamberFor(name string) *chamber {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.chambers[name]; ok {
		return c
	}
	c := newChamber(name, s.expiry, s.ipHeader, s.notify)
	c.minPrefix4, c.minPrefix6 = s.minPrefix4, s.minPrefix6
	c.dirty = s.store.markDirty
	s.chambers[name] = c
	if _, ok := s.rotated[name]; !ok {
		s.rotated[name] = time.Now()
	}
	go c.synchronizer(s.syncInterval)
	return c
}

// lookup returns an existing chamber without creating one.
func (s *server) lookup(name string) (*chamber, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.chambers[name]
	return c, ok
}

// chamberName pulls the chamber out of the request path and rejects anything
// that is not a well-formed name, so a bad path never reaches the crypto.
func chamberName(r *http.Request) (string, bool) {
	name := r.PathValue("chamber")
	if !internal.ValidChamber(name) {
		return "", false
	}
	return name, true
}
