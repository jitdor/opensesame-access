package fw

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// family is the address family a logical set holds.
func family(set string) string {
	if strings.HasPrefix(set, Set6) {
		return Set6
	}
	return Set4
}

func ports(set string) bool { return strings.HasSuffix(set, "p") }

// element is the decoded form of a set element string.
type element struct {
	ip     net.IP // network address, 4 or 16 bytes
	prefix int    // bits; exact when equal to the address length in bits
	proto  uint8  // 6 or 17 when a port is set
	port   uint16
	ports  bool
}

// parseElement reads "addr", "addr/prefix" or "addr|tcp/port" for one family.
func parseElement(family, s string) (element, error) {
	var e element
	addr := s
	if i := strings.IndexByte(s, '|'); i >= 0 {
		addr = s[:i]
		proto, port, ok := strings.Cut(s[i+1:], "/")
		n, err := strconv.Atoi(port)
		if !ok || err != nil || n < 1 || n > 65535 {
			return e, fmt.Errorf("invalid port element %q", s)
		}
		switch proto {
		case "tcp":
			e.proto = 6
		case "udp":
			e.proto = 17
		default:
			return e, fmt.Errorf("invalid protocol in %q", s)
		}
		e.port, e.ports = uint16(n), true
	}
	bits := 32
	if family == Set6 {
		bits = 128
	}
	e.prefix = bits
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		n, err := strconv.Atoi(addr[i+1:])
		if err != nil || n < 0 || n > bits {
			return e, fmt.Errorf("invalid prefix in %q", s)
		}
		e.prefix = n
		addr = addr[:i]
	}
	parsed := net.ParseIP(addr)
	if parsed == nil {
		return e, fmt.Errorf("invalid address %q", s)
	}
	if family == Set4 {
		v4 := parsed.To4()
		if v4 == nil {
			return e, fmt.Errorf("%q is not an IPv4 address", s)
		}
		e.ip = v4.Mask(net.CIDRMask(e.prefix, 32))
	} else {
		if parsed.To4() != nil {
			return e, fmt.Errorf("%q is not an IPv6 address", s)
		}
		e.ip = parsed.To16().Mask(net.CIDRMask(e.prefix, 128))
	}
	return e, nil
}

// String renders an element in the form parseElement reads.
func (e element) String() string {
	s := e.ip.String()
	if e.prefix < len(e.ip)*8 {
		s += "/" + strconv.Itoa(e.prefix)
	}
	if e.ports {
		proto := "tcp"
		if e.proto == 17 {
			proto = "udp"
		}
		s += "|" + proto + "/" + strconv.Itoa(int(e.port))
	}
	return s
}

// exact reports whether the element is one address rather than a network.
func (e element) exact() bool { return e.prefix == len(e.ip)*8 }

// contains reports whether every address of o is inside e. Both are elements
// of one address set.
func (e element) contains(o element) bool {
	return len(e.ip) == len(o.ip) && e.prefix <= o.prefix && o.ip.Mask(net.CIDRMask(e.prefix, len(e.ip)*8)).Equal(e.ip)
}

// rangeEnd is the first address after the element's network, for an interval
// set's end marker. Nil when the network reaches the end of the address space.
func (e element) rangeEnd() []byte {
	end := make([]byte, len(e.ip))
	copy(end, e.ip)
	// Set the host bits to one, then add one.
	host := len(e.ip)*8 - e.prefix
	for i := len(end) - 1; i >= 0 && host > 0; i-- {
		if host >= 8 {
			end[i] = 0xff
			host -= 8
		} else {
			end[i] |= byte(1<<host) - 1
			host = 0
		}
	}
	for i := len(end) - 1; i >= 0; i-- {
		end[i]++
		if end[i] != 0 {
			return end
		}
	}
	return nil
}

// concatKey encodes an address with a protocol and port for a concatenated
// set: each part padded to the 4-byte register the kernel expects.
func (e element) concatKey() []byte {
	key := make([]byte, 0, len(e.ip)+8)
	key = append(key, e.ip...)
	key = append(key, e.proto, 0, 0, 0)
	var port [4]byte
	binary.BigEndian.PutUint16(port[:2], e.port)
	return append(key, port[:]...)
}

// fromConcatKey decodes concatKey for an address of n bytes.
func fromConcatKey(n int, key []byte) (element, bool) {
	if len(key) != n+8 {
		return element{}, false
	}
	e := element{ip: net.IP(append([]byte(nil), key[:n]...)), prefix: n * 8, proto: key[n], ports: true}
	e.port = binary.BigEndian.Uint16(key[n+4 : n+6])
	if e.proto != 6 && e.proto != 17 {
		return element{}, false
	}
	return e, true
}

// fromRange decodes an interval set's [start, end) pair back into a network.
// A pair that is not one network is reported as "start-last" so it can still
// be removed.
func fromRange(start, end []byte) string {
	n := len(start)
	// The prefix is the number of leading bits start and end-1 share, when
	// start is aligned to it and end-start is a power of two.
	last := make([]byte, n)
	if end == nil {
		for i := range last {
			last[i] = 0xff
		}
	} else {
		copy(last, end)
		for i := n - 1; i >= 0; i-- {
			last[i]--
			if last[i] != 0xff {
				break
			}
		}
	}
	prefix := 0
	for i := 0; i < n; i++ {
		x := start[i] ^ last[i]
		if x == 0 {
			prefix += 8
			continue
		}
		for b := 7; b >= 0; b-- {
			if x&(1<<b) != 0 {
				break
			}
			prefix++
		}
		break
	}
	e := element{ip: net.IP(start), prefix: prefix}
	if string(e.ip.Mask(net.CIDRMask(prefix, n*8))) != string(start) {
		return net.IP(start).String() + "-" + net.IP(last).String()
	}
	// Check the host bits of last are all ones.
	for i := 0; i < n; i++ {
		var want byte
		bits := prefix - i*8
		switch {
		case bits >= 8:
			want = start[i]
		case bits <= 0:
			want = 0xff
		default:
			want = start[i] | (byte(1<<(8-bits)) - 1)
		}
		if last[i] != want {
			return net.IP(start).String() + "-" + net.IP(last).String()
		}
	}
	return e.String()
}
