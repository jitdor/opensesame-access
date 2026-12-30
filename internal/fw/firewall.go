// Package fw applies an allowlist of addresses to a host's nftables sets.
//
// It is used by opensesame-gatekeeper, which runs on the host that gates the
// traffic. Everything above this package — chambers, signatures, policy — is
// independent of how the sets are actually written. On Linux the sets are
// driven over netlink; elsewhere a logging stub stands in.
//
// A chamber has two required sets, one per address family, and may have two
// optional port-scoped ones:
//
//	opensesame4_<chamber>   ipv4_addr                           flags timeout[, interval]
//	opensesame6_<chamber>   ipv6_addr                           flags timeout[, interval]
//	opensesame4p_<chamber>  ipv4_addr . inet_proto . inet_service  flags timeout
//	opensesame6p_<chamber>  ipv6_addr . inet_proto . inet_service  flags timeout
//
// An element is written as a string: "203.0.113.5" or "2001:db8::/64" in an
// address set (a prefix needs `flags interval`), and "203.0.113.5|tcp/22" in a
// port set.
package fw

import (
	"sort"
	"time"
)

// Logical set names. The implementation maps each to the chamber's set.
const (
	Set4      = "4"
	Set6      = "6"
	Set4Ports = "4p"
	Set6Ports = "6p"
)

// Capabilities reports what the declared sets can hold beyond single
// addresses: whether each family's address set accepts prefixes, and whether
// a port-scoped set exists for it.
type Capabilities struct {
	Intervals map[string]bool // Set4/Set6 -> accepts "addr/prefix"
	Ports     map[string]bool // Set4/Set6 -> Set4Ports/Set6Ports exists
}

// Firewall is the whole surface that touches nftables.
type Firewall interface {
	// Verify checks that both of the chamber's address sets exist with the
	// right element type and, when timeouts is set, that they accept
	// per-element timeouts (`flags timeout`); it reports what else they can
	// hold. It runs once at startup so a missing declaration fails loudly
	// rather than as a repeating reconcile error.
	Verify(timeouts bool) (Capabilities, error)
	// Current returns the set's elements and when the kernel will drop each
	// one; a zero time means it stays until removed.
	Current(set string) (map[string]time.Time, error)
	// Apply removes and then adds, as one transaction. An element may appear
	// in both: deleting and re-adding it is how its timeout is refreshed. A
	// zero time adds the element without a timeout.
	Apply(set string, remove []string, add map[string]time.Time) error
}

// expiryGrace is how close to its kernel expiry an element is left alone: a
// delete racing the kernel's own removal would fail the whole transaction, and
// the kernel is about to do the work anyway.
const expiryGrace = 2 * time.Second

// Reconcile brings one set in line with desired, where each value is the time
// the element must stop being allowed (zero for no deadline). It sends only
// the changes needed — never a flush and re-add — and reads the live set each
// time, so it also corrects drift caused by anything else editing the ruleset.
//
// Elements with a deadline are re-added on every call so the kernel timeout
// tracks the latest lease; elements without one are added only when missing.
// The counts report elements that appeared and disappeared, not refreshes.
// Elements an address set cannot hold together are thinned first (see
// dropOverlaps).
func Reconcile(f Firewall, set string, desired map[string]time.Time, now time.Time) (added, removed int, err error) {
	current, err := f.Current(set)
	if err != nil {
		return 0, 0, err
	}

	want := make(map[string]time.Time, len(desired))
	for elem, deadline := range desired {
		if deadline.IsZero() || deadline.After(now) {
			want[elem] = deadline
		}
	}

	// What the kernel is about to drop is left alone rather than deleted (see
	// expiryGrace), so for this round it still occupies its addresses.
	lingering := make(map[string]bool)
	for elem, expiry := range current {
		if _, ok := want[elem]; !ok && !expiry.IsZero() && expiry.Sub(now) <= expiryGrace {
			lingering[elem] = true
		}
	}
	dropOverlaps(set, want, current, lingering)

	var remove []string
	add := make(map[string]time.Time)
	for elem, deadline := range want {
		expiry, present := current[elem]
		if !present {
			add[elem] = deadline
			added++
			continue
		}
		if deadline.IsZero() {
			continue // no deadline and already there: nothing to refresh
		}
		// Refresh: delete and re-add in one transaction. If the kernel is about
		// to drop it anyway, just re-add — the add is harmless if it still exists.
		if expiry.IsZero() || expiry.Sub(now) > expiryGrace {
			remove = append(remove, elem)
		}
		add[elem] = deadline
	}
	for elem := range current {
		if _, ok := want[elem]; ok {
			continue
		}
		if lingering[elem] {
			continue // the kernel removes it momentarily
		}
		remove = append(remove, elem)
		removed++
	}
	if len(add) == 0 && len(remove) == 0 {
		return 0, 0, nil
	}
	sort.Strings(remove)
	if err := f.Apply(set, remove, add); err != nil {
		return 0, 0, err
	}
	return added, removed, nil
}

// dropOverlaps removes from want what an address set cannot hold alongside
// the rest. An interval set refuses two elements that share addresses, and
// the refusal fails the whole transaction ("file exists"), yet the server may
// well lease a network and, separately, an address inside it: one device
// knocking with --prefix6 64 and another from an address in that /64.
//
// An element covered by a wider network in want is dropped, and the network
// is installed with its own deadline. The address rides on the network until
// then; when the network's lease ends first, the address is without its own
// element until the next reconcile, which the server's expiry sweep prompts.
// Stretching the network to the address's later deadline instead would allow
// the whole network for longer than anything leased it.
//
// An element that is not installed yet and overlaps one the kernel is about to
// drop (lingering) waits for the next reconcile too: the lingering one cannot
// be deleted without racing the kernel, and adding beside it would fail.
func dropOverlaps(set string, want, current map[string]time.Time, lingering map[string]bool) {
	if ports(set) {
		return // tuples of one address each: nothing overlaps
	}
	parsed := make(map[string]element, len(want))
	var wide []element
	for elem := range want {
		e, err := parseElement(family(set), elem)
		if err != nil {
			continue // Apply reports it
		}
		parsed[elem] = e
		if !e.exact() {
			wide = append(wide, e)
		}
	}
	var held []element
	for elem := range lingering {
		if e, err := parseElement(family(set), elem); err == nil {
			held = append(held, e)
		}
	}
	for elem, e := range parsed {
		for _, n := range wide {
			if n.prefix < e.prefix && n.contains(e) {
				delete(want, elem)
				break
			}
		}
		if _, installed := current[elem]; installed {
			continue
		}
		for _, l := range held {
			if l.contains(e) || e.contains(l) {
				delete(want, elem)
				break
			}
		}
	}
}
