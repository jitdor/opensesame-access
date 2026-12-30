//go:build !linux

package fw

import (
	"log"
	"time"
)

// stubFirewall lets the gatekeeper compile and run on non-Linux hosts (e.g.
// for local development) by logging what it would do instead of touching
// nftables. It enforces nothing, in either mode, and claims every capability.
type stubFirewall struct {
	elems map[string]map[string]time.Time // set -> element -> expiry
}

func New(table, chamber string) Firewall {
	log.Printf("nft: not on Linux, using logging stub (table=%s chamber=%s, no firewall changes)", table, chamber)
	return &stubFirewall{elems: map[string]map[string]time.Time{Set4: {}, Set6: {}, Set4Ports: {}, Set6Ports: {}}}
}

func (s *stubFirewall) Verify(bool) (Capabilities, error) {
	return Capabilities{Intervals: map[string]bool{Set4: true, Set6: true}, Ports: map[string]bool{Set4: true, Set6: true}}, nil
}

func (s *stubFirewall) Current(set string) (map[string]time.Time, error) {
	out := make(map[string]time.Time, len(s.elems[set]))
	now := time.Now()
	for elem, expiry := range s.elems[set] {
		if !expiry.IsZero() && !expiry.After(now) {
			delete(s.elems[set], elem) // what the kernel would have done
			continue
		}
		out[elem] = expiry
	}
	return out, nil
}

func (s *stubFirewall) Apply(set string, remove []string, add map[string]time.Time) error {
	for _, elem := range remove {
		delete(s.elems[set], elem)
	}
	for elem, expiry := range add {
		s.elems[set][elem] = expiry
	}
	log.Printf("nft stub %s: remove=%v add=%v", set, remove, add)
	return nil
}
