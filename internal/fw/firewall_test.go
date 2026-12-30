package fw

import (
	"testing"
	"time"
)

type fakeFirewall struct {
	set     map[string]time.Time
	applies int
	removed []string
}

func (f *fakeFirewall) Verify(bool) (Capabilities, error) { return Capabilities{}, nil }

func (f *fakeFirewall) Current(string) (map[string]time.Time, error) {
	out := make(map[string]time.Time, len(f.set))
	for ip, t := range f.set {
		out[ip] = t
	}
	return out, nil
}

func (f *fakeFirewall) Apply(_ string, remove []string, add map[string]time.Time) error {
	f.applies++
	f.removed = append(f.removed, remove...)
	for _, ip := range remove {
		delete(f.set, ip)
	}
	for ip, t := range add {
		f.set[ip] = t
	}
	return nil
}

var now = time.Unix(1_700_000_000, 0)

// Reconcile sends only the differences — never a flush and re-add.
func TestReconcileAppliesOnlyDeltas(t *testing.T) {
	f := &fakeFirewall{set: map[string]time.Time{"1.1.1.1": {}, "2.2.2.2": {}}}
	desired := map[string]time.Time{"2.2.2.2": {}, "3.3.3.3": {}}

	added, removed, err := Reconcile(f, "4", desired, now)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if added != 1 || removed != 1 {
		t.Fatalf("got +%d -%d, want +1 -1", added, removed)
	}
	if _, ok := f.set["3.3.3.3"]; !ok {
		t.Error("3.3.3.3 should have been added")
	}
	if _, ok := f.set["1.1.1.1"]; ok {
		t.Error("1.1.1.1 should have been removed")
	}
	if len(f.removed) != 1 || f.removed[0] != "1.1.1.1" {
		t.Errorf("2.2.2.2 was already correct and must be left alone, removed %v", f.removed)
	}
}

// A converged set produces no writes at all.
func TestReconcileNoopWhenConverged(t *testing.T) {
	f := &fakeFirewall{set: map[string]time.Time{"1.1.1.1": {}}}
	added, removed, err := Reconcile(f, "4", map[string]time.Time{"1.1.1.1": {}}, now)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if added != 0 || removed != 0 || f.applies != 0 {
		t.Fatalf("got +%d -%d in %d applies, want no changes", added, removed, f.applies)
	}
}

// Leased addresses are refreshed every time so the kernel deadline follows the
// latest lease, by deleting and re-adding in the same transaction.
func TestReconcileRefreshesLeases(t *testing.T) {
	f := &fakeFirewall{set: map[string]time.Time{"1.1.1.1": now.Add(60 * time.Second)}}
	later := now.Add(90 * time.Second)
	added, removed, err := Reconcile(f, "4", map[string]time.Time{"1.1.1.1": later}, now)
	if err != nil {
		t.Fatal(err)
	}
	if added != 0 || removed != 0 {
		t.Fatalf("a refresh is not a membership change, got +%d -%d", added, removed)
	}
	if f.applies != 1 || len(f.removed) != 1 || !f.set["1.1.1.1"].Equal(later) {
		t.Fatalf("expected one delete-and-re-add carrying the new deadline, got applies=%d removed=%v set=%v", f.applies, f.removed, f.set)
	}
}

// Addresses the kernel is about to drop are not deleted (the delete could race
// the expiry and fail the batch) and addresses already past their deadline are
// never installed.
func TestReconcileLeavesImminentExpiryToTheKernel(t *testing.T) {
	f := &fakeFirewall{set: map[string]time.Time{
		"1.1.1.1": now.Add(time.Second),      // leaving: expires on its own
		"2.2.2.2": now.Add(60 * time.Second), // leaving: must be deleted
		"3.3.3.3": now.Add(time.Second),      // staying: re-add without delete
	}}
	desired := map[string]time.Time{
		"3.3.3.3": now.Add(60 * time.Second),
		"4.4.4.4": now.Add(-time.Second), // already over
	}
	added, removed, err := Reconcile(f, "4", desired, now)
	if err != nil {
		t.Fatal(err)
	}
	if added != 0 || removed != 1 {
		t.Fatalf("got +%d -%d, want +0 -1", added, removed)
	}
	if len(f.removed) != 1 || f.removed[0] != "2.2.2.2" {
		t.Fatalf("only 2.2.2.2 needed an explicit delete, got %v", f.removed)
	}
	if _, ok := f.set["4.4.4.4"]; ok {
		t.Fatal("an expired lease must not be installed")
	}
	if !f.set["3.3.3.3"].Equal(now.Add(60 * time.Second)) {
		t.Fatal("3.3.3.3 should carry its new deadline")
	}
}

// An interval set cannot hold a network and an address inside it, so the
// address is left to the network that covers it, and an address the kernel
// already holds is swapped for the network in the same transaction.
func TestReconcileDropsElementsCoveredByANetwork(t *testing.T) {
	f := &fakeFirewall{set: map[string]time.Time{"203.0.113.7": now.Add(60 * time.Second)}}
	desired := map[string]time.Time{
		"203.0.113.0/24":  now.Add(60 * time.Second),
		"203.0.113.7":     now.Add(90 * time.Second), // covered: the network governs
		"203.0.113.9":     now.Add(30 * time.Second),
		"198.51.100.0/24": now.Add(-time.Second), // over: covers nothing any more
		"198.51.100.1":    now.Add(60 * time.Second),
	}
	if _, _, err := Reconcile(f, Set4, desired, now); err != nil {
		t.Fatal(err)
	}
	if len(f.set) != 2 || !f.set["203.0.113.0/24"].Equal(now.Add(60*time.Second)) || f.set["198.51.100.1"].IsZero() {
		t.Fatalf("want the /24 at its own deadline and 198.51.100.1, got %v", f.set)
	}
	if len(f.removed) != 1 || f.removed[0] != "203.0.113.7" {
		t.Fatalf("the covered address should have been deleted as the network went in, removed %v", f.removed)
	}

	f6 := &fakeFirewall{set: map[string]time.Time{}}
	desired = map[string]time.Time{
		"2001:db8:1::/48":   now.Add(60 * time.Second),
		"2001:db8:1:2::/64": now.Add(60 * time.Second),
		"2001:db8:1:2::b":   now.Add(60 * time.Second),
		"2001:db8:2::b":     now.Add(60 * time.Second),
	}
	if _, _, err := Reconcile(f6, Set6, desired, now); err != nil {
		t.Fatal(err)
	}
	if len(f6.set) != 2 || f6.set["2001:db8:1::/48"].IsZero() || f6.set["2001:db8:2::b"].IsZero() {
		t.Fatalf("only the widest network and the unrelated address belong, got %v", f6.set)
	}
}

// A network the kernel is about to drop on its own cannot be deleted without
// racing it, so an address inside it waits for the next reconcile rather than
// fail the whole transaction.
func TestReconcileDefersAddressesUnderALapsingNetwork(t *testing.T) {
	f := &fakeFirewall{set: map[string]time.Time{"203.0.113.0/24": now.Add(time.Second)}}
	desired := map[string]time.Time{"203.0.113.7": now.Add(60 * time.Second), "198.51.100.1": now.Add(60 * time.Second)}
	if _, _, err := Reconcile(f, Set4, desired, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.set["203.0.113.7"]; ok || len(f.removed) != 0 || f.set["198.51.100.1"].IsZero() {
		t.Fatalf("the address should wait for the network to lapse, got set=%v removed=%v", f.set, f.removed)
	}
	// Once it has gone, the address goes in.
	delete(f.set, "203.0.113.0/24")
	if added, _, err := Reconcile(f, Set4, desired, now.Add(2*time.Second)); err != nil || added != 1 {
		t.Fatalf("+%d %v", added, err)
	}
}
