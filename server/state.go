package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"opensesame/internal"
)

// State persistence exists because a hub has no firewall to adopt from. Without
// it, a hub restart would serve an empty allowlist and every gatekeeper would
// simultaneously wipe its host. The file is written atomically whenever the
// allowlist changes and re-read at startup.

type persistedEntry struct {
	Name      string                `json:"name,omitempty"`
	Node      string                `json:"node,omitempty"`
	Prefix    int                   `json:"prefix,omitempty"`
	LastSeen  time.Time             `json:"last_seen"`
	ExpiresAt time.Time             `json:"expires_at"`
	Health    *internal.KnockHealth `json:"health,omitempty"`
}

type persistedState struct {
	Chambers map[string]map[string]persistedEntry `json:"chambers"`
	// Epochs is the only thing the hub knows about a chamber besides its live
	// entries: which credential generation is currently valid.
	Epochs map[string]uint32 `json:"epochs,omitempty"`
	// Replay is the memory of signatures already accepted, with when each may
	// be forgotten, so a restart does not reopen the window a captured request
	// could be posted again in.
	Replay map[string]time.Time `json:"replay,omitempty"`
	// Rotated is when each chamber's epoch last moved, or when the hub first
	// saw the chamber: the clock routine rotation runs on.
	Rotated map[string]time.Time `json:"rotated,omitempty"`
	// Nodes is each revoked node's credential generation, by chamber. A node
	// not listed is at generation 0.
	Nodes map[string]map[string]uint32 `json:"nodes,omitempty"`
}

// loaded is what a state file held, checked and ready to adopt.
type loaded struct {
	chambers map[string]map[string]entry
	epochs   map[string]uint32
	replay   map[string]time.Time
	rotated  map[string]time.Time
	nodes    map[string]map[string]uint32
}

// stateStore serialises writes to the state file and coalesces bursts, so a
// flurry of registrations produces one write rather than many.
type stateStore struct {
	path string

	mu      sync.Mutex
	pending bool
	stopped bool
	timer   *time.Timer
	snap    func() persistedState
	// timers counts coalesced writes scheduled and not yet finished, so stop
	// can wait for one already under way.
	timers sync.WaitGroup

	// writeMu serialises the snapshot-and-replace, so a synchronous flush and a
	// coalesced timer write can never interleave over the same temp file or land
	// out of order.
	writeMu sync.Mutex
}

func newStateStore(path string, snap func() persistedState) *stateStore {
	return &stateStore{path: path, snap: snap}
}

// markDirty schedules a write shortly after the most recent change.
func (s *stateStore) markDirty() {
	if s == nil || s.path == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending {
		return
	}
	if s.stopped {
		return
	}
	s.pending = true
	s.timers.Add(1)
	s.timer = time.AfterFunc(time.Second, func() {
		defer s.timers.Done()
		s.mu.Lock()
		s.pending = false
		s.mu.Unlock()
		if err := s.write(); err != nil {
			log.Printf("state: %v", err)
		}
	})
}

// stop cancels a pending coalesced write, waits for one already under way,
// and schedules none after: once it returns, nothing writes the file unless
// flush is called.
func (s *stateStore) stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.stopped = true
	if s.timer != nil && s.timer.Stop() {
		s.timers.Done() // it will never run
	}
	s.pending = false
	s.mu.Unlock()
	s.timers.Wait()
}

// durable reports whether this store actually writes anywhere. Callers whose
// answer is only true if it survives a restart — rotation — check it first.
func (s *stateStore) durable() bool {
	return s != nil && s.path != ""
}

// flush writes the current state before returning, cancelling any pending
// coalesced write. Callers that must not report success until the change is on
// disk — rotation, whose response hands out credentials that are only valid
// while the new epoch stands — use this instead of markDirty.
func (s *stateStore) flush() error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	if s.timer != nil && s.timer.Stop() {
		s.timers.Done() // it will never run
	}
	s.pending = false
	s.mu.Unlock()
	return s.write()
}

func (s *stateStore) write() error {
	// Snapshot under the same lock that guards the replacement: otherwise two
	// writers could snapshot in one order and rename in the other, leaving the
	// older state on disk.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	body, err := json.MarshalIndent(s.snap(), "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	// Write-and-rename so a crash mid-write cannot leave a truncated file, and
	// fsync the file and its directory so a write that has returned survives one.
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return fmt.Errorf("write state: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync state: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// loadState reads persisted entries and epochs, dropping entries that already
// expired while the process was down. A missing file is not an error — it is the
// first run.
func loadState(path string, expiry time.Duration) (loaded, error) {
	if path == "" {
		return loaded{}, nil
	}
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return loaded{}, nil
	}
	if err != nil {
		return loaded{}, fmt.Errorf("read state: %w", err)
	}

	var state persistedState
	if err := json.Unmarshal(body, &state); err != nil {
		return loaded{}, fmt.Errorf("parse state: %w", err)
	}

	// The file is data the process is about to act on — its addresses end up in
	// firewalls — so it gets the scrutiny a request would: a chamber name or
	// address that could not have been registered is dropped, not published.
	now := time.Now()
	out := make(map[string]map[string]entry, len(state.Chambers))
	dropped := 0
	for name, entries := range state.Chambers {
		if !internal.ValidChamber(name) {
			dropped += len(entries)
			continue
		}
		restored := make(map[string]entry, len(entries))
		for ip, pe := range entries {
			parsed := net.ParseIP(ip)
			if parsed == nil || !allowedIP(parsed) {
				dropped++
				continue
			}
			// A timestamp in the future would keep an entry alive past its expiry.
			lastSeen := pe.LastSeen
			if lastSeen.After(now) {
				lastSeen = now
			}
			// Older files carry no deadline: derive one from the refresh.
			expires := pe.ExpiresAt
			if expires.IsZero() || expires.After(lastSeen.Add(expiry)) {
				expires = lastSeen.Add(expiry)
			}
			if !now.Before(expires) {
				continue // expired while we were down
			}
			prefix := pe.Prefix
			if exact := internal.ExactPrefix(internal.Family(parsed.To4() != nil)); prefix <= 0 || prefix > exact {
				prefix = exact
			}
			if !pe.Health.Valid() {
				pe.Health = nil
			}
			restored[parsed.String()] = entry{name: sanitizeName(pe.Name), node: sanitizeName(pe.Node), prefix: prefix, lastSeen: lastSeen, expires: expires, health: pe.Health}
		}
		if len(restored) > 0 {
			out[name] = restored
		}
	}
	if dropped > 0 {
		log.Printf("state: ignored %d invalid entr(ies) in %s", dropped, path)
	}
	epochs := make(map[string]uint32, len(state.Epochs))
	for name, e := range state.Epochs {
		if internal.ValidChamber(name) && e >= firstEpoch {
			epochs[name] = e
		}
	}
	replay := make(map[string]time.Time, len(state.Replay))
	for key, exp := range state.Replay {
		if now.Before(exp) {
			replay[key] = exp
		}
	}
	// A rotation time in the future would hold routine rotation off for that
	// long; it is clamped, like a last-seen time.
	rotated := make(map[string]time.Time, len(state.Rotated))
	for name, at := range state.Rotated {
		if !internal.ValidChamber(name) || at.IsZero() {
			continue
		}
		if at.After(now) {
			at = now
		}
		rotated[name] = at
	}
	nodes := make(map[string]map[string]uint32, len(state.Nodes))
	for name, gens := range state.Nodes {
		if !internal.ValidChamber(name) {
			continue
		}
		for node, gen := range gens {
			if !internal.ValidNode(node) || gen == 0 {
				continue
			}
			if nodes[name] == nil {
				nodes[name] = make(map[string]uint32)
			}
			nodes[name][node] = gen
		}
	}
	return loaded{chambers: out, epochs: epochs, replay: replay, rotated: rotated, nodes: nodes}, nil
}

// adopt takes a loaded state file into a fresh hub. A chamber the file knows
// an epoch or entries for but has no rotation time for (a file from before
// routine rotation existed) starts its clock now.
func (s *server) adopt(l loaded, now time.Time) {
	s.replay.Import(l.replay, now)
	s.mu.Lock()
	for name, e := range l.epochs {
		s.epochs[name] = e
	}
	for name, at := range l.rotated {
		s.rotated[name] = at
	}
	for name, gens := range l.nodes {
		s.nodeGens[name] = make(map[string]uint32, len(gens))
		for node, gen := range gens {
			s.nodeGens[name][node] = gen
		}
	}
	for name := range l.epochs {
		if _, ok := s.rotated[name]; !ok {
			s.rotated[name] = now
		}
	}
	s.mu.Unlock()
	for name, entries := range l.chambers {
		c := s.chamberFor(name)
		c.restore(entries)
		log.Printf("[%s] restored %d address(es) from state", name, len(entries))
	}
}

// snapshotState collects every chamber's entries and epoch for persistence.
func (s *server) snapshotState() persistedState {
	s.mu.Lock()
	chambers := make(map[string]*chamber, len(s.chambers))
	for name, c := range s.chambers {
		chambers[name] = c
	}
	epochs := make(map[string]uint32, len(s.epochs))
	for name, e := range s.epochs {
		epochs[name] = e
	}
	rotated := make(map[string]time.Time, len(s.rotated))
	for name, at := range s.rotated {
		rotated[name] = at
	}
	nodes := make(map[string]map[string]uint32, len(s.nodeGens))
	for name, gens := range s.nodeGens {
		if len(gens) == 0 {
			continue
		}
		nodes[name] = make(map[string]uint32, len(gens))
		for node, gen := range gens {
			nodes[name][node] = gen
		}
	}
	s.mu.Unlock()

	state := persistedState{
		Chambers: make(map[string]map[string]persistedEntry, len(chambers)),
		Epochs:   epochs,
		Replay:   s.replay.Export(time.Now()),
		Rotated:  rotated,
		Nodes:    nodes,
	}
	for name, c := range chambers {
		c.mu.Lock()
		entries := make(map[string]persistedEntry, len(c.entries))
		for ip, e := range c.entries {
			entries[ip] = persistedEntry{Name: e.name, Node: e.node, Prefix: e.prefix, LastSeen: e.lastSeen, ExpiresAt: e.expires, Health: e.health}
		}
		c.mu.Unlock()
		state.Chambers[name] = entries
	}
	return state
}
