package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"opensesame/internal"
	"opensesame/internal/fw"
)

// gatekeeper is one chamber's enforcement loop and what it remembers between
// fetches.
type gatekeeper struct {
	chamber    string
	scope      string
	endpoint   string
	purpose    string // the Go hub's agent purpose; "" on the policy server
	credential internal.Credential
	serverKey  string
	credFile   string
	firewall   fw.Firewall
	caps       fw.Capabilities

	// What was last applied: the leases themselves (so a delta can be built
	// on them), the version and fingerprint they came as, and when.
	held        map[string]internal.Lease
	version     uint64
	fingerprint string
	applied     time.Time

	warned map[string]bool
	skew   time.Time
}

// run fetches, applies and repeats until stop is closed (nil runs for good).
// A reply that reports a change is followed at once by the next fetch, so the
// server can hold it until the next change; an unchanged reply that came back
// quickly is followed after poll.
func (g *gatekeeper) run(stop <-chan struct{}, client *http.Client, wait, poll, retry time.Duration) {
	pause := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-stop:
			return false
		case <-t.C:
			return true
		}
	}
	for {
		select {
		case <-stop:
			return
		default:
		}
		started := time.Now()
		reply, err := g.fetch(client, wait)
		if err != nil {
			log.Printf("fetch: %v (keeping current leases; the kernel expires them)", err)
			if !pause(retry) {
				return
			}
			continue
		}
		changed := reply.Fingerprint != g.fingerprint || reply.Version != g.version
		if err := g.apply(reply, time.Now()); err != nil {
			log.Printf("firewall: %v", err)
			if !pause(retry) {
				return
			}
			continue
		}
		if !changed {
			if rest := poll - time.Since(started); rest > 0 && !pause(rest) {
				return
			}
		}
	}
}

// fetch performs one authenticated fetch and verifies the signature over the
// exact bytes returned, bound to the nonce minted for this request. Binding the
// nonce is what makes the reply answer this request: an older reply, captured
// while an address was still listed, no longer verifies once that address is
// gone.
func (g *gatekeeper) fetch(client *http.Client, wait time.Duration) (internal.AllowlistReply, error) {
	var reply internal.AllowlistReply
	nonce, err := internal.Nonce()
	if err != nil {
		return reply, err
	}
	waitSecs := int(wait / time.Second)
	var applied int64
	if !g.applied.IsZero() {
		applied = g.applied.Unix()
	}
	q := url.Values{}
	q.Set("version", strconv.FormatUint(g.version, 10))
	q.Set("wait", strconv.Itoa(waitSecs))
	req, err := http.NewRequest(http.MethodGet, g.endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return reply, err
	}
	req.Header.Set("User-Agent", "opensesame-gatekeeper/"+internal.Version)
	req.Header.Set(internal.ProtocolHeader, strconv.Itoa(internal.Protocol))
	req.Header.Set(internal.NonceHeader, nonce)
	req.Header.Set(internal.AppliedHeader, strconv.FormatInt(applied, 10))
	req.Header.Set(internal.AppliedHashHeader, g.fingerprint)
	req.Header.Set(internal.AuthHeader, g.credential.Sign(internal.FetchMessage(g.scope, nonce, g.version, waitSecs, applied, g.fingerprint), time.Now()))

	resp, err := client.Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	g.noteServerTime(resp.Header.Get(internal.TimeHeader))

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return reply, fmt.Errorf("server returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return reply, fmt.Errorf("read allowlist: %w", err)
	}
	msg := internal.BodyMessage(g.scope, internal.LabelAllowlist, nonce, body)
	now := time.Now()
	verified := false
	if g.serverKey != "" {
		pub, _ := internal.ParsePublicKey(g.serverKey)
		if !internal.VerifyKey(pub, msg, resp.Header.Get(internal.ServerSigHeader), now) {
			return reply, fmt.Errorf("the server's signature did not verify: a server with another key, a skewed clock, or a tampered response")
		}
		verified = true
	}
	if !g.credential.IsKey() {
		if !internal.Verify(g.credential.Secret(), msg, resp.Header.Get(internal.SigHeader), now) {
			return reply, fmt.Errorf("allowlist signature did not verify: a server too old to sign its replies, a skewed clock, or a tampered response")
		}
		verified = true
	}
	if !verified {
		return reply, fmt.Errorf("no way to verify the reply")
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return reply, fmt.Errorf("decode allowlist: %w", err)
	}
	if err := g.validate(reply, now); err != nil {
		return reply, err
	}
	if reply.Rotation != nil {
		g.rotate(reply.Rotation)
	}
	return reply, nil
}

// noteServerTime says, at most every ten minutes, that this host's clock is
// far enough from the server's that signatures are about to start failing.
func (g *gatekeeper) noteServerTime(v string) {
	t, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return
	}
	skew := time.Until(time.Unix(t, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew >= 30*time.Second && time.Since(g.skew) > 10*time.Minute {
		g.skew = time.Now()
		log.Printf("this host's clock differs from the server's by %s; signatures only verify within about a minute, so fix the clock (NTP)", skew.Round(time.Second))
	}
}

// validate refuses a reply that is not a lease list for this chamber, or that
// would have the kernel hold an address for longer than any lease the server
// grants.
func (g *gatekeeper) validate(list internal.AllowlistReply, now time.Time) error {
	if list.Protocol != internal.Protocol || list.Entries == nil || !internal.ValidChamber(list.Chamber) {
		return fmt.Errorf("reply is not a protocol %d lease list", internal.Protocol)
	}
	if list.Chamber != g.chamber {
		return fmt.Errorf("server assigns this gatekeeper to chamber %q but this host enforces %q", list.Chamber, g.chamber)
	}
	limit := now.Add(internal.MaxLeaseAheadSeconds * time.Second).Unix()
	if list.LeaseUntil <= 0 || list.LeaseUntil > limit {
		return fmt.Errorf("lease bound reaches too far ahead (%d)", list.LeaseUntil)
	}
	if d := time.Duration(list.IssuedAt-now.Unix()) * time.Second; d > 30*time.Second || d < -30*time.Second {
		if time.Since(g.skew) > 10*time.Minute {
			g.skew = time.Now()
			log.Printf("the list was issued %s away from this host's clock; check NTP on both ends", d.Round(time.Second))
		}
	}
	seen := make(map[string]bool, len(list.Entries))
	for _, e := range list.Entries {
		if err := validLease(e, limit); err != nil {
			return err
		}
		if seen[e.Key()] {
			return fmt.Errorf("duplicate lease %q", e.Key())
		}
		seen[e.Key()] = true
	}
	if list.Delta != nil {
		if list.Delta.Since != g.version || g.held == nil {
			return fmt.Errorf("delta since version %d but this host holds version %d", list.Delta.Since, g.version)
		}
		for _, ip := range list.Delta.Removed {
			if net.ParseIP(ip) == nil {
				return fmt.Errorf("invalid removed address %q", ip)
			}
		}
	}
	return nil
}

func validLease(e internal.Lease, limit int64) error {
	ip := net.ParseIP(e.IP)
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return fmt.Errorf("invalid lease address %q", e.IP)
	}
	exact := internal.ExactPrefix(internal.Family(ip.To4() != nil))
	if e.Prefix < 0 || e.Prefix > exact || (e.Prefix != 0 && e.Prefix < 8) {
		return fmt.Errorf("invalid prefix %d for %s", e.Prefix, e.IP)
	}
	for _, p := range e.Ports {
		if !internal.ValidPort(p) {
			return fmt.Errorf("invalid port %q for %s", p, e.IP)
		}
	}
	if e.ExpiresAt <= 0 || e.ExpiresAt > limit {
		return fmt.Errorf("lease for %s reaches too far ahead (%d)", e.IP, e.ExpiresAt)
	}
	return nil
}

// rotate adopts the credential for the next epoch, handed over wrapped under
// the current one.
func (g *gatekeeper) rotate(r *internal.Rotation) {
	if g.credential.IsKey() || g.purpose == "" {
		return
	}
	next, err := internal.Unwrap(g.credential.Secret(), g.purpose, g.chamber, r.Epoch, r.Secret)
	if err != nil {
		log.Printf("rotation to epoch %d offered but not usable: %v", r.Epoch, err)
		return
	}
	g.credential = internal.SecretCredential(next)
	if g.credFile != "" {
		if err := writeCredential(g.credFile, g.credential, g.serverKey); err != nil {
			log.Printf("rotated to epoch %d in memory, but could not update %s: %v", r.Epoch, g.credFile, err)
			return
		}
		log.Printf("rotated to epoch %d; %s updated", r.Epoch, g.credFile)
		return
	}
	log.Printf("rotated to epoch %d in memory; update the credential in the environment before this process restarts (or use --credential-file)", r.Epoch)
}

// apply reconciles the local sets against a reply, which is either a full
// list or a delta on what this host already holds.
func (g *gatekeeper) apply(reply internal.AllowlistReply, now time.Time) error {
	leases := make(map[string]internal.Lease, len(reply.Entries))
	if reply.Delta != nil {
		removed := g.removedKeys(reply)
		for key, l := range g.held {
			if removed[key] {
				continue
			}
			// Extended, as the server promised: a delta carries every retained
			// lease whose own deadline is sooner than the bound, so one left out
			// is safe to extend.
			l.ExpiresAt = reply.LeaseUntil
			leases[key] = l
		}
	}
	for _, l := range reply.Entries {
		leases[l.Key()] = l
	}
	// Two leases may install the same element (one port of two port sets, or
	// two port-scoped leases falling back to the address set): it is allowed
	// until the later of their deadlines, since either alone allows it.
	keep := func(set map[string]time.Time, elem string, deadline time.Time) {
		if prev, ok := set[elem]; !ok || deadline.After(prev) {
			set[elem] = deadline
		}
	}

	desired := map[string]map[string]time.Time{fw.Set4: {}, fw.Set6: {}, fw.Set4Ports: {}, fw.Set6Ports: {}}
	for _, l := range leases {
		fam := internal.Family(net.ParseIP(l.IP).To4() != nil)
		exact := l.Prefix == 0 || l.Prefix == internal.ExactPrefix(fam)
		deadline := time.Unix(l.ExpiresAt, 0)
		switch {
		case len(l.Ports) > 0 && g.caps.Ports[fam]:
			if !exact {
				g.warnOnce("ports+prefix", "a port-scoped lease covers one address, not a network: %s/%d is installed as %s", l.IP, l.Prefix, l.IP)
			}
			for _, p := range l.Ports {
				keep(desired[fam+"p"], l.IP+"|"+p, deadline)
			}
		case len(l.Ports) > 0:
			g.warnOnce("ports", "the server scopes some leases to ports, but there is no opensesame%sp_%s set; allowing every port the rules cover instead (declare the port set to enforce it)", fam, g.chamber)
			fallthrough
		default:
			if exact {
				keep(desired[fam], l.IP, deadline)
			} else if g.caps.Intervals[fam] {
				keep(desired[fam], l.IP+"/"+strconv.Itoa(l.Prefix), deadline)
			} else {
				g.warnOnce("prefix", "the server leases networks (%s/%d) but set opensesame%s_%s has no `flags interval`; those leases are not installed", l.IP, l.Prefix, fam, g.chamber)
			}
		}
	}
	// Each set is its own transaction. One the kernel refuses is reported, but
	// the others are still refreshed: otherwise their leases would lapse too.
	var errs []error
	for _, set := range []string{fw.Set4, fw.Set6, fw.Set4Ports, fw.Set6Ports} {
		if strings.HasSuffix(set, "p") && !g.caps.Ports[set[:1]] {
			continue
		}
		added, removed, err := fw.Reconcile(g.firewall, set, desired[set], now)
		if err != nil {
			errs = append(errs, fmt.Errorf("set %s: %w", set, err))
			continue
		}
		if added != 0 || removed != 0 {
			log.Printf("%s: +%d -%d (%d leased)", set, added, removed, len(desired[set]))
		}
	}
	if len(errs) > 0 {
		// What is held stays as it was, so the retry applies this reply again.
		return errors.Join(errs...)
	}
	g.held = leases
	g.version = reply.Version
	g.fingerprint = internal.Fingerprint(values(leases))
	g.applied = time.Now()
	if g.fingerprint != reply.Fingerprint {
		// What this host holds is not what the server thinks it holds. Nothing
		// was installed that the server did not send, but the next fetch asks
		// for the whole list rather than build further on this.
		log.Printf("applied list fingerprint %s differs from the server's %s; asking for a full list", g.fingerprint[:8], reply.Fingerprint[:min(8, len(reply.Fingerprint))])
		g.version = 0
		g.fingerprint = ""
	}
	return nil
}

// removedKeys works out which held leases a delta removes. The delta names
// each removed lease by its address alone, which is ambiguous when this host
// holds several leases on one address: a /64 and a /48 that both start at
// 2001:db8:1::, or an address leased with and without ports. A lease the delta
// sends again is still current; every other lease on a named address is
// removed. When that takes one too many, the result misses the fingerprint,
// and the next fetch, made at once, asks for the full list.
func (g *gatekeeper) removedKeys(reply internal.AllowlistReply) map[string]bool {
	named := make(map[string]bool, len(reply.Delta.Removed))
	for _, ip := range reply.Delta.Removed {
		named[ip] = true
	}
	sent := make(map[string]bool, len(reply.Entries))
	for _, l := range reply.Entries {
		sent[l.Key()] = true
	}
	removed := map[string]bool{}
	for key, l := range g.held {
		if named[l.IP] && !sent[key] {
			removed[key] = true
		}
	}
	return removed
}

func values(m map[string]internal.Lease) []internal.Lease {
	out := make([]internal.Lease, 0, len(m))
	for _, l := range m {
		out = append(out, l)
	}
	return out
}

func (g *gatekeeper) warnOnce(key, format string, args ...any) {
	if g.warned == nil {
		g.warned = map[string]bool{}
	}
	if g.warned[key] {
		return
	}
	g.warned[key] = true
	log.Printf("warning: "+format, args...)
}
