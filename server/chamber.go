package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"opensesame/internal"
)

// entry is one allowlisted address: who presented it, how wide a network it
// stands for, and when it lapses.
type entry struct {
	name     string
	node     string
	prefix   int
	lastSeen time.Time
	expires  time.Time
	health   *internal.KnockHealth
}

// historyDepth is how many published versions a chamber remembers, so a
// gatekeeper that reports one of them can be sent only what changed since.
const historyDepth = 32

// published is one version of the address set, kept so a later fetch can be
// answered as a delta against it.
type published struct {
	version uint64
	leases  map[string]internal.Lease // lease key -> lease (deadline ignored)
}

// chamber is one namespace's live state. It holds no credentials: the hub
// derives those per request, so a chamber is created purely by somebody
// successfully authenticating for its name.
type chamber struct {
	name       string
	expiry     time.Duration
	ipHeader   string
	notify     *notifier
	minPrefix4 int
	minPrefix6 int

	mu      sync.Mutex
	entries map[string]entry // ip -> entry

	// version increments whenever the published address set changes; gatekeepers
	// long-poll on it. changed is closed and replaced on each bump to wake every
	// waiter at once. history keeps the last few published sets for deltas.
	version uint64
	changed chan struct{}
	history []published

	// syncMu serialises sync(), which is normally driven only by this chamber's
	// single synchronizer goroutine — but a sweep must stay one-at-a-time even
	// when something else asks for one directly.
	syncMu sync.Mutex

	// announced holds node labels currently reported as active. It is touched
	// only in sync(), and so is guarded by syncMu rather than by mu.
	announced map[string]bool
	wake      chan struct{}
	dirty     func() // called when persisted state should be written
}

func newChamber(name string, expiry time.Duration, ipHeader string, n *notifier) *chamber {
	return &chamber{
		name: name,
		// Versions are not persisted, so each run starts counting from its
		// own start time: a version a gatekeeper remembers from an earlier
		// run is then below every one this run publishes, and is answered in
		// full rather than as a delta against a different list.
		version:    uint64(time.Now().UnixMilli()),
		expiry:     expiry,
		ipHeader:   ipHeader,
		notify:     n,
		minPrefix4: 32,
		minPrefix6: 128,
		entries:    make(map[string]entry),
		changed:    make(chan struct{}),
		announced:  make(map[string]bool),
		wake:       make(chan struct{}, 1),
		dirty:      func() {},
	}
}

// restore seeds the allowlist from persisted state and marks every label as
// already announced, so a hub restart is invisible to clients and to Telegram.
func (c *chamber) restore(entries map[string]entry) {
	c.mu.Lock()
	for ip, e := range entries {
		c.entries[ip] = e
	}
	c.mu.Unlock()

	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	for ip, e := range entries {
		c.announced[nodeLabel(e.name, ip)] = true
	}
}

// grantPrefix narrows a requested prefix to what this chamber allows: never
// wider than the configured floor, never wider than an address of that family,
// and exact when nothing was asked for.
func (c *chamber) grantPrefix(family string, requested int) int {
	exact := internal.ExactPrefix(family)
	floor := c.minPrefix6
	if family == "4" {
		floor = c.minPrefix4
	}
	if requested <= 0 || requested > exact {
		return exact
	}
	if requested < floor {
		return floor
	}
	return requested
}

// record stamps an authenticated registration and returns the presence it
// granted. The caller has already verified the signature and validated the
// address. A node that knocks from a new address of the same family replaces
// its previous one, so a machine that moved networks does not leave its old
// address allowed until it expires.
func (c *chamber) record(ip, family string, req internal.KnockRequest, now time.Time) (prefix int, expires time.Time) {
	lifetime := c.expiry
	if req.TTL > 0 && time.Duration(req.TTL)*time.Second < lifetime {
		lifetime = time.Duration(req.TTL) * time.Second
	}
	prefix = c.grantPrefix(family, req.Prefix)
	expires = now.Add(lifetime)

	c.mu.Lock()
	previous, existed := c.entries[ip]
	moved := false
	if req.Node != "" {
		for other, e := range c.entries {
			if other != ip && e.node == req.Node && familyOf(other) == family {
				delete(c.entries, other)
				moved = true
			}
		}
	}
	c.entries[ip] = entry{name: sanitizeName(req.Name), node: sanitizeName(req.Node), prefix: prefix, lastSeen: now, expires: expires, health: req.Health}
	c.mu.Unlock()

	// Persist every refresh, not only a new address: the deadline is what
	// decides whether a restart keeps an entry, so a long-lived client whose
	// refreshed timestamp never reached the file would eventually be discarded
	// as expired even though it never went away. The store coalesces the
	// resulting bursts into one write.
	c.dirty()

	if !existed || moved || previous.prefix != prefix {
		c.signalSync() // publish promptly so gatekeepers admit the new address
	}
	return prefix, expires
}

// evictNode withdraws every address a node registered, at once rather than at
// expiry, and reports how many there were.
func (c *chamber) evictNode(node string) int {
	c.mu.Lock()
	n := 0
	for ip, e := range c.entries {
		if e.node == node {
			delete(c.entries, ip)
			n++
		}
	}
	c.mu.Unlock()
	if n > 0 {
		c.dirty()
		c.signalSync()
	}
	return n
}

// leave withdraws one address at once rather than at its expiry.
func (c *chamber) leave(ip string) bool {
	c.mu.Lock()
	_, existed := c.entries[ip]
	delete(c.entries, ip)
	c.mu.Unlock()
	if existed {
		c.dirty()
		c.signalSync()
	}
	return existed
}

// signalSync requests a sweep without blocking. The channel is buffered to one,
// so a burst of new registrations coalesces into a single pending wake.
func (c *chamber) signalSync() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *chamber) synchronizer(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-c.wake:
		}
		c.sync()
	}
}

// sync expires stale entries, publishes the resulting address set (waking any
// long-polling gatekeepers), and fires node-level notifications for activation
// and expiry transitions.
func (c *chamber) sync() {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()

	now := time.Now()

	c.mu.Lock()
	for ip, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, ip)
		}
	}
	active := make(map[string]bool, len(c.entries)) // node label -> present
	for ip, e := range c.entries {
		active[nodeLabel(e.name, ip)] = true
	}
	changed := c.publishLocked()
	c.mu.Unlock()

	if changed {
		c.dirty()
	}

	// A node (identified by its label) activates when its first address appears
	// and expires when its last one is swept, so a dual-stack node yields one
	// message rather than two.
	var activated, expired []string
	for label := range active {
		if !c.announced[label] {
			c.announced[label] = true
			activated = append(activated, label)
		}
	}
	for label := range c.announced {
		if !active[label] {
			delete(c.announced, label)
			expired = append(expired, label)
		}
	}

	for _, label := range activated {
		c.notify.notify(fmt.Sprintf("[%s]的芝麻密令已激活", label))
	}
	for _, label := range expired {
		c.notify.notify(fmt.Sprintf("[%s]的芝麻密令已失效", label))
	}
}

// leasesLocked renders the current entries as leases at time now. Each
// deadline is the entry's own expiry, bounded by the lease the server grants
// ahead, so a gatekeeper that stops hearing from the server stops allowing the
// address within that bound. Callers must hold c.mu.
func (c *chamber) leasesLocked(now time.Time) ([]internal.Lease, int64) {
	until := now.Unix() + internal.LeaseSeconds
	byKey := make(map[string]internal.Lease, len(c.entries))
	for ip, e := range c.entries {
		if !now.Before(e.expires) {
			continue
		}
		deadline := e.expires.Unix()
		if deadline > until {
			deadline = until
		}
		l := internal.Lease{IP: networkOf(ip, e.prefix), Prefix: e.prefix, ExpiresAt: deadline}
		if prev, ok := byKey[l.Key()]; ok && prev.ExpiresAt > deadline {
			continue // two addresses in one leased network: keep the later deadline
		}
		byKey[l.Key()] = l
	}
	out := make([]internal.Lease, 0, len(byKey))
	for _, l := range byKey {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, until
}

// publishLocked bumps the version if the lease set differs from the last one
// published, waking every long-polling gatekeeper. Callers must hold c.mu.
func (c *chamber) publishLocked() bool {
	leases, _ := c.leasesLocked(time.Now())
	keys := make(map[string]internal.Lease, len(leases))
	for _, l := range leases {
		keys[l.Key()] = l
	}
	if n := len(c.history); n > 0 && sameKeys(c.history[n-1].leases, keys) {
		return false
	}
	c.version++
	c.history = append(c.history, published{version: c.version, leases: keys})
	if len(c.history) > historyDepth {
		c.history = c.history[len(c.history)-historyDepth:]
	}
	close(c.changed)
	c.changed = make(chan struct{})
	return true
}

func sameKeys(a, b map[string]internal.Lease) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// allowlist returns the current leases and their version. When since matches
// the current version it waits up to wait for a change, so a gatekeeper learns
// about a new client within milliseconds instead of on its next poll. When
// since names a version still in the chamber's history, the reply carries only
// what changed since it.
func (c *chamber) allowlist(ctx context.Context, since uint64, wait time.Duration) internal.AllowlistReply {
	c.mu.Lock()
	if c.version != since || wait <= 0 {
		defer c.mu.Unlock()
		return c.replyLocked(since)
	}
	changed := c.changed
	c.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-changed:
	case <-timer.C:
	case <-ctx.Done():
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.replyLocked(since)
}

func (c *chamber) replyLocked(since uint64) internal.AllowlistReply {
	now := time.Now()
	leases, until := c.leasesLocked(now)
	reply := internal.AllowlistReply{
		Protocol:    internal.Protocol,
		Chamber:     c.name,
		Version:     c.version,
		IssuedAt:    now.Unix(),
		LeaseUntil:  until,
		Fingerprint: internal.Fingerprint(leases),
		Entries:     leases,
	}
	if since == 0 || since >= c.version {
		return reply
	}
	for _, p := range c.history {
		if p.version != since {
			continue
		}
		// The gatekeeper holds exactly p.leases: send what it lacks, name
		// what it must drop, and send again any lease whose own deadline is
		// sooner than the bound; everything else it extends to LeaseUntil. A
		// lease left out is therefore always one it is safe to extend.
		var added []internal.Lease
		for _, l := range leases {
			if _, held := p.leases[l.Key()]; !held || l.ExpiresAt < until {
				added = append(added, l)
			}
		}
		current := make(map[string]bool, len(leases))
		for _, l := range leases {
			current[l.Key()] = true
		}
		removed := []string{}
		for key, l := range p.leases {
			if !current[key] {
				removed = append(removed, l.IP)
			}
		}
		sort.Strings(removed)
		if added == nil {
			added = []internal.Lease{}
		}
		reply.Entries = added
		reply.Delta = &internal.Delta{Since: since, Removed: removed}
		return reply
	}
	return reply
}

func familyOf(ip string) string {
	return internal.Family(net.ParseIP(ip).To4() != nil)
}

// networkOf masks ip to its prefix, so two temporary addresses in one leased
// network become one lease.
func networkOf(ip string, prefix int) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		if prefix >= 32 {
			return v4.String()
		}
		return v4.Mask(net.CIDRMask(prefix, 32)).String()
	}
	if prefix >= 128 {
		return parsed.String()
	}
	return parsed.Mask(net.CIDRMask(prefix, 128)).String()
}

// snapshot returns a stable, read-only view of the chamber's allowlist.
func (c *chamber) snapshot(now time.Time) []clientStatus {
	c.mu.Lock()
	defer c.mu.Unlock()

	out := make([]clientStatus, 0, len(c.entries))
	for ip, e := range c.entries {
		remaining := int(e.expires.Sub(now).Seconds())
		if remaining < 0 {
			remaining = 0
		}
		out = append(out, clientStatus{
			IP:        ip,
			Prefix:    e.prefix,
			Name:      e.name,
			Node:      e.node,
			LastSeen:  e.lastSeen.UTC().Format(time.RFC3339),
			ExpiresIn: remaining,
			Health:    e.health,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// clientIP returns the address to allowlist. When ipHeader is set (e.g.
// CF-Connecting-IP behind a Cloudflare Tunnel) that header is authoritative and
// no fallback is used: a request that arrives without it is treated as having no
// address and rejected. The header is only believed when the connection itself
// came from one of trusted — the proxy — so a listener that ends up reachable
// from elsewhere cannot be talked into allowlisting an address of the caller's
// choosing. An empty trusted list skips that check. With ipHeader empty, the
// transport peer is used directly.
func clientIP(r *http.Request, ipHeader string, trusted []*net.IPNet) net.IP {
	peer := peerIP(r)
	if ipHeader == "" {
		return peer
	}
	if len(trusted) > 0 && !inNets(peer, trusted) {
		return nil
	}
	return net.ParseIP(strings.TrimSpace(r.Header.Get(ipHeader)))
}

func peerIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// parseNets parses a comma-separated list of CIDR ranges.
func parseNets(list string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", part)
		}
		out = append(out, n)
	}
	return out, nil
}

// allowedIP rejects addresses that must never be added to the allowlist.
func allowedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	return ip.IsGlobalUnicast()
}

// nodeLabel is the human-facing identifier used in notifications: the
// client-supplied name when present, otherwise the IP. Using the name as the key
// collapses a node's IPv4 and IPv6 entries into a single node.
func nodeLabel(name, ip string) string {
	if name != "" {
		return name
	}
	return ip
}

// sanitizeName trims a client-supplied label, strips characters that cannot be
// shown faithfully — control characters (so it cannot inject newlines into a
// notification) and Unicode format characters such as bidirectional overrides
// and zero-width joiners (so it cannot reorder or hide the text around it) — and
// caps its length.
func sanitizeName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 96 {
			break
		}
	}
	return b.String()
}
