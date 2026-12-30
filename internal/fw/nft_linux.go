//go:build linux

package fw

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/google/nftables"
)

// nftFirewall drives nftables over netlink, the same interface the nft tool
// uses, so no external binary is involved and every Apply is one kernel
// transaction.
type nftFirewall struct {
	table *nftables.Table
	sets  map[string]string // logical set -> set name
}

func New(table, chamber string) Firewall {
	return &nftFirewall{
		table: &nftables.Table{Family: nftables.TableFamilyINet, Name: table},
		sets: map[string]string{
			Set4:      "opensesame4_" + chamber,
			Set6:      "opensesame6_" + chamber,
			Set4Ports: "opensesame4p_" + chamber,
			Set6Ports: "opensesame6p_" + chamber,
		},
	}
}

// orphanPrefix marks an interval end marker whose start has gone.
const orphanPrefix = "end:"

// keyType is the element type a logical set must have.
func keyType(set string) nftables.SetDatatype {
	addr := nftables.TypeIPAddr
	if family(set) == Set6 {
		addr = nftables.TypeIP6Addr
	}
	if ports(set) {
		return nftables.MustConcatSetType(addr, nftables.TypeInetProto, nftables.TypeInetService)
	}
	return addr
}

// set looks up one logical set and checks it holds the right element type.
// OpenSesame does not create sets: they must be declared in the ruleset next
// to the rule that references them (see README), or that rule cannot load.
func (n *nftFirewall) set(conn *nftables.Conn, set string) (*nftables.Set, error) {
	name := n.sets[set]
	s, err := conn.GetSetByName(n.table, name)
	if err != nil {
		return nil, fmt.Errorf("nftables set %q not found in table inet %s; declare it in your ruleset (see README): %w", name, n.table.Name, err)
	}
	if want := keyType(set); s.KeyType.Name != want.Name {
		return nil, fmt.Errorf("nftables set %q has type %s, want %s", name, s.KeyType.Name, want.Name)
	}
	return s, nil
}

func (n *nftFirewall) Verify(timeouts bool) (Capabilities, error) {
	caps := Capabilities{Intervals: map[string]bool{}, Ports: map[string]bool{}}
	conn, err := nftables.New()
	if err != nil {
		return caps, fmt.Errorf("open netlink: %w", err)
	}
	for _, fam := range []string{Set4, Set6} {
		s, err := n.set(conn, fam)
		if err != nil {
			return caps, err
		}
		if timeouts && !s.HasTimeout {
			return caps, fmt.Errorf("nftables set %q needs `flags timeout` to hold leases (see README)", s.Name)
		}
		caps.Intervals[fam] = s.Interval
		// The port set is optional; when it is declared it must be usable.
		if _, err := conn.GetSetByName(n.table, n.sets[fam+"p"]); err != nil {
			continue
		}
		p, err := n.set(conn, fam+"p")
		if err != nil {
			return caps, err
		}
		if timeouts && !p.HasTimeout {
			return caps, fmt.Errorf("nftables set %q needs `flags timeout` to hold leases (see README)", p.Name)
		}
		if p.Interval {
			return caps, fmt.Errorf("nftables set %q must not have `flags interval`", p.Name)
		}
		caps.Ports[fam] = true
	}
	return caps, nil
}

func (n *nftFirewall) Current(set string) (map[string]time.Time, error) {
	conn, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	s, err := n.set(conn, set)
	if err != nil {
		return nil, err
	}
	elems, err := conn.GetSetElements(s)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", s.Name, err)
	}
	now := time.Now()
	addrLen := net.IPv4len
	if family(set) == Set6 {
		addrLen = net.IPv6len
	}
	expiry := func(e nftables.SetElement) time.Time {
		if e.Expires > 0 {
			return now.Add(e.Expires)
		}
		return time.Time{}
	}
	out := make(map[string]time.Time, len(elems))
	if ports(set) {
		for _, e := range elems {
			if el, ok := fromConcatKey(addrLen, e.Key); ok {
				out[el.String()] = expiry(e)
			}
		}
		return out, nil
	}
	if !s.Interval {
		for _, e := range elems {
			if len(e.Key) != addrLen {
				continue
			}
			out[net.IP(e.Key).String()] = expiry(e)
		}
		return out, nil
	}
	// An interval set lists each network as a start element and an end marker
	// at the first address after it. Pair them up in key order. Only the start
	// carries the timeout (the kernel refuses one on the marker), so a marker
	// whose start has expired lingers; it allows nothing by itself, but it
	// would cut a wider network added later in two, so it is reported as an
	// orphan for the reconciler to remove.
	var starts, ends []nftables.SetElement
	for _, e := range elems {
		if len(e.Key) != addrLen {
			continue
		}
		if e.IntervalEnd {
			ends = append(ends, e)
		} else {
			starts = append(starts, e)
		}
	}
	less := func(a, b nftables.SetElement) bool { return bytes.Compare(a.Key, b.Key) < 0 }
	sort.Slice(starts, func(i, j int) bool { return less(starts[i], starts[j]) })
	sort.Slice(ends, func(i, j int) bool { return less(ends[i], ends[j]) })
	used := make(map[string]bool, len(ends))
	for i, st := range starts {
		var end []byte
		for _, en := range ends {
			if bytes.Compare(en.Key, st.Key) > 0 {
				end = en.Key
				break
			}
		}
		if next := i + 1; next < len(starts) && (end == nil || bytes.Compare(starts[next].Key, end) < 0) {
			end = starts[next].Key // no marker between: the next range starts here
		} else if end != nil {
			used[string(end)] = true
		}
		out[fromRange(st.Key, end)] = expiry(st)
	}
	for _, en := range ends {
		if !used[string(en.Key)] {
			out[orphanPrefix+net.IP(en.Key).String()] = time.Time{}
		}
	}
	return out, nil
}

func (n *nftFirewall) Apply(set string, remove []string, add map[string]time.Time) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open netlink: %w", err)
	}
	s, err := n.set(conn, set)
	if err != nil {
		return err
	}
	encode := func(elem string, ttl time.Duration) ([]nftables.SetElement, error) {
		if strings.HasPrefix(elem, orphanPrefix) {
			if ttl != 0 || !s.Interval {
				return nil, fmt.Errorf("%q is a stray end marker and cannot be added", elem)
			}
			ip := net.ParseIP(elem[len(orphanPrefix):])
			if family(set) == Set4 {
				ip = ip.To4()
			}
			if ip == nil {
				return nil, fmt.Errorf("invalid end marker %q", elem)
			}
			return []nftables.SetElement{{Key: ip, IntervalEnd: true}}, nil
		}
		if i := strings.IndexByte(elem, '-'); i > 0 && !ports(set) && s.Interval {
			// A range that is not one network, read back from the kernel: encode
			// it as its own pair so it can be removed.
			start, last := net.ParseIP(elem[:i]), net.ParseIP(elem[i+1:])
			if start == nil || last == nil {
				return nil, fmt.Errorf("invalid range %q", elem)
			}
			if family(set) == Set4 {
				start, last = start.To4(), last.To4()
			}
			end := make([]byte, len(last))
			copy(end, last)
			for j := len(end) - 1; j >= 0; j-- {
				end[j]++
				if end[j] != 0 {
					break
				}
			}
			return []nftables.SetElement{{Key: start, Timeout: ttl}, {Key: end, IntervalEnd: true}}, nil
		}
		e, err := parseElement(family(set), elem)
		if err != nil {
			return nil, err
		}
		if ports(set) != e.ports {
			return nil, fmt.Errorf("element %q does not belong in set %s", elem, s.Name)
		}
		if e.ports {
			return []nftables.SetElement{{Key: e.concatKey(), Timeout: ttl}}, nil
		}
		if !s.Interval {
			if !e.exact() {
				return nil, fmt.Errorf("set %s has no `flags interval`, so it cannot hold %q", s.Name, elem)
			}
			return []nftables.SetElement{{Key: e.ip, Timeout: ttl}}, nil
		}
		// Interval sets hold even a single address as a one-address range. The
		// timeout goes on the start alone: the kernel refuses one on the marker.
		out := []nftables.SetElement{{Key: e.ip, Timeout: ttl}}
		if end := e.rangeEnd(); end != nil {
			out = append(out, nftables.SetElement{Key: end, IntervalEnd: true})
		}
		return out, nil
	}
	if len(remove) > 0 {
		var elems []nftables.SetElement
		for _, elem := range remove {
			encoded, err := encode(elem, 0)
			if err != nil {
				return err
			}
			elems = append(elems, encoded...)
		}
		if err := conn.SetDeleteElements(s, elems); err != nil {
			return fmt.Errorf("delete from %s: %w", s.Name, err)
		}
	}
	if len(add) > 0 {
		var elems []nftables.SetElement
		now := time.Now()
		for elem, deadline := range add {
			var ttl time.Duration
			if !deadline.IsZero() {
				ttl = deadline.Sub(now)
				if ttl <= 0 {
					continue // its deadline passed while we were building the batch
				}
			}
			encoded, err := encode(elem, ttl)
			if err != nil {
				return err
			}
			elems = append(elems, encoded...)
		}
		if len(elems) > 0 {
			if err := conn.SetAddElements(s, elems); err != nil {
				return fmt.Errorf("add to %s: %w", s.Name, err)
			}
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nftables transaction on %s: %w", s.Name, err)
	}
	return nil
}
