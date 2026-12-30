package main

import (
	"net"
	"sort"
	"strings"
	"time"
)

// A client that knocks every couple of minutes is wrong for up to a whole
// interval after its network changes or its machine wakes: the address the
// server has on record is no longer the one it is using. The watcher notices
// both and asks for a knock at once. It needs nothing from the platform beyond
// the standard library, so it behaves the same on Linux and macOS: it looks at
// the machine's own addresses every few seconds, and at whether the wall clock
// moved further than the process's own sense of time.

// watchInterval is how often the machine's addresses and clock are checked.
const watchInterval = 5 * time.Second

// resumeSlack is how much more the wall clock may advance than the process's
// monotonic clock before the difference is called a sleep. Clock steps from
// NTP are far smaller than this.
const resumeSlack = 10 * time.Second

// reading is one look at both clocks. The wall clock jumps over a suspended
// machine and a monotonic one usually does not, which is what tells a resume
// from an ordinary pause between ticks.
type reading struct {
	wall time.Time
	mono time.Duration
}

var processStart = time.Now()

func nowReading() reading {
	return reading{wall: time.Now().Round(0), mono: time.Since(processStart)}
}

// networkWatcher decides, one check at a time, whether something happened that
// warrants a knock before the next interval.
type networkWatcher struct {
	addrs func() string // a fingerprint of this machine's usable addresses
	clock func() reading
	last  reading
	print string
}

func newNetworkWatcher(addrs func() string, clock func() reading) *networkWatcher {
	return &networkWatcher{addrs: addrs, clock: clock, last: clock(), print: addrs()}
}

// check returns why a knock is due now, or "" if nothing changed.
func (w *networkWatcher) check() string {
	now, print := w.clock(), w.addrs()
	wall, mono := now.wall.Sub(w.last.wall), now.mono-w.last.mono
	w.last = now
	changed := print != w.print
	w.print = print
	switch {
	case wall-mono > resumeSlack:
		// Whatever the addresses say, they may be stale: a wake often returns
		// the old ones for a moment before the network has really come back.
		return "resumed from sleep"
	case mono > 4*watchInterval:
		// The process itself was not scheduled for far longer than it asked to
		// be, which is what a suspend looks like where both clocks stop.
		return "resumed from sleep"
	case changed:
		return "network addresses changed"
	}
	return ""
}

// localFingerprint summarises the addresses a knock could originate from: those
// of up, non-loopback interfaces that are neither link-local nor multicast, for
// the families being knocked. With --source-ip only those addresses count, so
// the fingerprint changes when the NIC the client is pinned to comes or goes.
func localFingerprint(families []string, pinned map[string]*net.TCPAddr) func() string {
	want := map[string]bool{}
	for _, f := range families {
		want[f] = true
	}
	return func() string {
		ifaces, err := net.Interfaces()
		if err != nil {
			return ""
		}
		var out []string
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := ifc.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				if !ok || !ipn.IP.IsGlobalUnicast() {
					continue
				}
				fam := "6"
				if ipn.IP.To4() != nil {
					fam = "4"
				}
				if !want[fam] {
					continue
				}
				if p, ok := pinned[fam]; ok && !p.IP.Equal(ipn.IP) {
					continue
				}
				out = append(out, ifc.Name+"="+ipn.IP.String())
			}
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
}

// watch checks every watchInterval and sends the reason on trigger whenever a
// knock is due. A trigger already waiting is enough; the loop never blocks.
func watch(w *networkWatcher, trigger chan<- string, stop <-chan struct{}) {
	t := time.NewTicker(watchInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if why := w.check(); why != "" {
				select {
				case trigger <- why:
				default:
				}
			}
		}
	}
}
