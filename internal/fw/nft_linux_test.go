//go:build linux

package fw

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
)

// kernelTable creates a throwaway inet table with this chamber's two sets. It
// needs CAP_NET_ADMIN and an nftables-capable kernel; without them the test is
// skipped rather than failed.
func kernelTable(t *testing.T, chamber string, timeouts bool, extras ...string) string {
	t.Helper()
	interval, portSets := false, false
	for _, x := range extras {
		switch x {
		case "interval":
			interval = true
		case "ports":
			portSets = true
		}
	}
	conn, err := nftables.New()
	if err != nil {
		t.Skipf("netlink unavailable: %v", err)
	}
	name := fmt.Sprintf("opensesame_test_%d", os.Getpid())
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: name})
	for family, keyType := range map[string]nftables.SetDatatype{"4": nftables.TypeIPAddr, "6": nftables.TypeIP6Addr} {
		if err := conn.AddSet(&nftables.Set{
			Table:      table,
			Name:       "opensesame" + family + "_" + chamber,
			KeyType:    keyType,
			HasTimeout: timeouts,
			Interval:   interval,
		}, nil); err != nil {
			t.Fatal(err)
		}
		if portSets {
			if err := conn.AddSet(&nftables.Set{
				Table:         table,
				Name:          "opensesame" + family + "p_" + chamber,
				KeyType:       nftables.MustConcatSetType(keyType, nftables.TypeInetProto, nftables.TypeInetService),
				HasTimeout:    timeouts,
				Concatenation: true,
			}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := conn.Flush(); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOENT) {
			t.Skipf("cannot create nftables tables here: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		conn.DelTable(table)
		_ = conn.Flush()
	})
	return name
}

func TestKernelSetsHoldLeasesWithTimeouts(t *testing.T) {
	table := kernelTable(t, "leased", true)
	f := New(table, "leased")
	if _, err := f.Verify(true); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	now := time.Now()
	desired := map[string]time.Time{"203.0.113.5": now.Add(60 * time.Second)}
	if added, removed, err := Reconcile(f, "4", desired, now); err != nil || added != 1 || removed != 0 {
		t.Fatalf("first reconcile: +%d -%d %v", added, removed, err)
	}
	if _, _, err := Reconcile(f, "6", map[string]time.Time{"2001:db8::5": now.Add(60 * time.Second)}, now); err != nil {
		t.Fatalf("IPv6 reconcile: %v", err)
	}
	current, err := f.Current("4")
	if err != nil {
		t.Fatal(err)
	}
	expiry, ok := current["203.0.113.5"]
	if !ok || expiry.Before(now.Add(50*time.Second)) || expiry.After(now.Add(61*time.Second)) {
		t.Fatalf("kernel should hold the lease for about 60s, got %v (present=%v)", expiry.Sub(now), ok)
	}
	if v6, _ := f.Current("6"); len(v6) != 1 {
		t.Fatalf("IPv6 set should hold one lease, got %v", v6)
	}

	// Extending the lease is a delete-and-re-add inside one transaction.
	now = time.Now()
	if added, removed, err := Reconcile(f, "4", map[string]time.Time{"203.0.113.5": now.Add(100 * time.Second)}, now); err != nil || added != 0 || removed != 0 {
		t.Fatalf("refresh: +%d -%d %v", added, removed, err)
	}
	current, _ = f.Current("4")
	if expiry := current["203.0.113.5"]; expiry.Before(now.Add(90 * time.Second)) {
		t.Fatalf("lease should have been extended to ~100s, got %v", expiry.Sub(now))
	}

	// A short lease disappears on its own, with no gatekeeper involvement.
	now = time.Now()
	if _, _, err := Reconcile(f, "4", map[string]time.Time{"203.0.113.5": now.Add(1100 * time.Millisecond)}, now); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if current, _ = f.Current("4"); len(current) != 0 {
		t.Fatalf("kernel timeout should have removed the lease, still have %v", current)
	}

	// Revocation removes an address with time left.
	now = time.Now()
	if _, _, err := Reconcile(f, "4", map[string]time.Time{"203.0.113.9": now.Add(60 * time.Second)}, now); err != nil {
		t.Fatal(err)
	}
	if _, removed, err := Reconcile(f, "4", map[string]time.Time{}, time.Now()); err != nil || removed != 1 {
		t.Fatalf("revocation: -%d %v", removed, err)
	}
	if err := f.Apply("4", nil, map[string]time.Time{"2001:db8::1": {}}); err == nil {
		t.Fatal("an IPv6 address must not be accepted into the IPv4 set")
	}
}

func TestKernelPlainSetsRejectLeaseMode(t *testing.T) {
	table := kernelTable(t, "plain", false)
	f := New(table, "plain")
	if _, err := f.Verify(false); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := f.Verify(true); err == nil {
		t.Fatal("a set without `flags timeout` must be refused for leases")
	}
	now := time.Now()
	if added, _, err := Reconcile(f, "4", map[string]time.Time{"203.0.113.7": {}}, now); err != nil || added != 1 {
		t.Fatalf("plain add: +%d %v", added, err)
	}
	if _, _, err := Reconcile(f, "4", map[string]time.Time{"203.0.113.7": {}}, now); err != nil {
		t.Fatal(err)
	}
	current, _ := f.Current("4")
	if expiry, ok := current["203.0.113.7"]; !ok || !expiry.IsZero() {
		t.Fatalf("plain element should be present without expiry, got %v", current)
	}
	if _, err := New(table, "absent").Verify(false); err == nil {
		t.Fatal("undeclared sets must fail verification")
	}
}

// With `flags interval` an address set holds whole networks, and a port set
// holds (address, protocol, port) tuples; both carry kernel timeouts.
func TestKernelIntervalAndPortSets(t *testing.T) {
	table := kernelTable(t, "wide", true, "interval", "ports")
	f := New(table, "wide")
	caps, err := f.Verify(true)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !caps.Intervals[Set4] || !caps.Intervals[Set6] || !caps.Ports[Set4] || !caps.Ports[Set6] {
		t.Fatalf("capabilities not detected: %+v", caps)
	}
	now := time.Now()
	desired := map[string]time.Time{"2001:db8:1:2::/64": now.Add(60 * time.Second), "2001:db8::9": now.Add(60 * time.Second)}
	if added, _, err := Reconcile(f, Set6, desired, now); err != nil || added != 2 {
		t.Fatalf("interval add: +%d %v", added, err)
	}
	current, err := f.Current(Set6)
	if err != nil {
		t.Fatal(err)
	}
	if exp, ok := current["2001:db8:1:2::/64"]; !ok || exp.Before(now.Add(50*time.Second)) {
		t.Fatalf("the network should be held with its timeout, got %v", current)
	}
	if _, ok := current["2001:db8::9"]; !ok || len(current) != 2 {
		t.Fatalf("a single address in an interval set reads back as itself, got %v", current)
	}
	// A refresh and a removal work on networks as on addresses.
	if _, removed, err := Reconcile(f, Set6, map[string]time.Time{"2001:db8:1:2::/64": time.Now().Add(90 * time.Second)}, time.Now()); err != nil || removed != 1 {
		t.Fatalf("interval refresh/remove: -%d %v", removed, err)
	}
	if current, _ = f.Current(Set6); len(current) != 1 {
		t.Fatalf("expected one network left, got %v", current)
	}
	v4 := map[string]time.Time{"203.0.113.0/24": now.Add(60 * time.Second)}
	if _, _, err := Reconcile(f, Set4, v4, now); err != nil {
		t.Fatal(err)
	}
	if current, _ = f.Current(Set4); len(current) != 1 || current["203.0.113.0/24"].IsZero() {
		t.Fatalf("IPv4 network: %v", current)
	}

	portsWanted := map[string]time.Time{"203.0.113.5|tcp/22": now.Add(60 * time.Second), "203.0.113.5|udp/51820": now.Add(60 * time.Second)}
	if added, _, err := Reconcile(f, Set4Ports, portsWanted, now); err != nil || added != 2 {
		t.Fatalf("port add: +%d %v", added, err)
	}
	current, err = f.Current(Set4Ports)
	if err != nil {
		t.Fatal(err)
	}
	if len(current) != 2 || current["203.0.113.5|tcp/22"].IsZero() || current["203.0.113.5|udp/51820"].IsZero() {
		t.Fatalf("port elements: %v", current)
	}
	if _, removed, err := Reconcile(f, Set4Ports, map[string]time.Time{"203.0.113.5|tcp/22": time.Now().Add(60 * time.Second)}, time.Now()); err != nil || removed != 1 {
		t.Fatalf("port remove: -%d %v", removed, err)
	}
	if _, _, err := Reconcile(f, Set6Ports, map[string]time.Time{"2001:db8::5|tcp/443": now.Add(60 * time.Second)}, now); err != nil {
		t.Fatal(err)
	}
	if current, _ = f.Current(Set6Ports); len(current) != 1 {
		t.Fatalf("IPv6 port element: %v", current)
	}
	// A network whose lease the kernel has dropped leaves its end marker
	// behind; the reconciler reports it as an orphan and removes it.
	if _, _, err := Reconcile(f, Set4, map[string]time.Time{"203.0.113.0/24": time.Now().Add(1100 * time.Millisecond)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	current, _ = f.Current(Set4)
	if _, ok := current["end:203.0.114.0"]; !ok || len(current) != 1 {
		t.Fatalf("expected the stray end marker to be reported, got %v", current)
	}
	if _, removed, err := Reconcile(f, Set4, map[string]time.Time{}, time.Now()); err != nil || removed != 1 {
		t.Fatalf("orphan removal: -%d %v", removed, err)
	}
	if current, _ = f.Current(Set4); len(current) != 0 {
		t.Fatalf("expected an empty set, got %v", current)
	}

	// A network and an address inside it are both leased: the kernel would
	// refuse the pair, so the network alone is installed, replacing the
	// address it now covers.
	now = time.Now()
	if _, _, err := Reconcile(f, Set6, map[string]time.Time{"2001:db8:5::b": now.Add(time.Minute)}, now); err != nil {
		t.Fatal(err)
	}
	overlapping := map[string]time.Time{"2001:db8:5::/64": now.Add(time.Minute), "2001:db8:5::b": now.Add(time.Minute), "2001:db8:1:2::/64": now.Add(time.Minute)}
	if _, _, err := Reconcile(f, Set6, overlapping, now); err != nil {
		t.Fatalf("overlapping leases: %v", err)
	}
	if current, _ = f.Current(Set6); len(current) != 2 || current["2001:db8:5::/64"].IsZero() {
		t.Fatalf("expected the two networks, got %v", current)
	}

	// A plain address set refuses a network.
	plain := New(kernelTable(t, "narrow", true), "narrow")
	if _, _, err := Reconcile(plain, Set4, map[string]time.Time{"203.0.113.0/24": now.Add(time.Minute)}, now); err == nil {
		t.Fatal("a set without `flags interval` must refuse a network")
	}
}
