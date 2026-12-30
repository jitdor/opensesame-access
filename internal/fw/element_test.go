package fw

import "testing"

func TestElementsRoundTrip(t *testing.T) {
	for _, s := range []string{"203.0.113.5", "203.0.113.0/24", "2001:db8::5", "2001:db8:1:2::/64", "203.0.113.5|tcp/22", "2001:db8::5|udp/51820"} {
		fam := Set4
		if len(s) > 0 && (s[0] == '2') && s[4] == ':' {
			fam = Set6
		}
		e, err := parseElement(fam, s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if got := e.String(); got != s {
			t.Fatalf("%s rendered as %s", s, got)
		}
		if e.ports {
			back, ok := fromConcatKey(len(e.ip), e.concatKey())
			if !ok || back.String() != s {
				t.Fatalf("%s did not survive the concatenated key: %v %v", s, back, ok)
			}
		} else {
			if got := fromRange(e.ip, e.rangeEnd()); got != s {
				t.Fatalf("%s did not survive the interval pair: %s", s, got)
			}
		}
	}
	for _, bad := range []string{"", "203.0.113.5/33", "2001:db8::5/129", "203.0.113.5|icmp/1", "203.0.113.5|tcp/0", "nope"} {
		if _, err := parseElement(Set4, bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	if _, err := parseElement(Set4, "2001:db8::5"); err == nil {
		t.Error("an IPv6 address must not parse for the IPv4 set")
	}
	if e, _ := parseElement(Set4, "203.0.113.77/24"); e.String() != "203.0.113.0/24" {
		t.Errorf("a prefix is normalised to its network, got %s", e)
	}
	if got := fromRange([]byte{203, 0, 113, 5}, []byte{203, 0, 113, 9}); got != "203.0.113.5-203.0.113.8" {
		t.Errorf("a range that is not a network is reported as a range, got %s", got)
	}
	if got := fromRange([]byte{0, 0, 0, 0}, nil); got != "0.0.0.0/0" {
		t.Errorf("the whole space is /0, got %s", got)
	}
}
