// Command opensesame-client periodically registers this host in a named chamber
// on an OpenSesame server, keeping the host's public IPv4 and IPv6 addresses in
// the server's firewall allowlist. It is silent on success and only writes to
// stderr when a registration fails.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"opensesame/internal"
)

func main() {
	var (
		serverURL   = flag.String("server", "", "base URL of the OpenSesame server, e.g. https://gate.example.com")
		deviceID    = flag.String("device", "", "this Device's ID on the Workers policy server (uses OPENSESAME_DEVICE_SECRET or --credential-file; omit --chamber)")
		chamberList = flag.String("chamber", "", "chamber(s) to register in, comma-separated (e.g. chamber-a or chamber-a,chamber-b)")
		name        = flag.String("name", "", "display name for this node in server notifications (optional)")
		node        = flag.String("node", "", "identity of this machine across address changes, so a knock from a new address replaces the old one (default: the hostname)")
		interval    = flag.Duration("interval", 2*time.Minute, "registration refresh interval")
		follow      = flag.Bool("follow-server-interval", true, "adopt the knock cadence the server recommends, unless --interval was given explicitly")
		ttl         = flag.Duration("ttl", 0, "ask for presence no longer than this (0: the server's default)")
		prefix4     = flag.Int("prefix4", 0, "ask to lease this IPv4 prefix length rather than one address (0: one address; the server may narrow it)")
		prefix6     = flag.Int("prefix6", 0, "ask to lease this IPv6 prefix length rather than one address, e.g. 64 for a host whose temporary addresses rotate (0: one address)")
		familySel   = flag.String("family", "both", `address families to register: "both", "4", or "6"`)
		sourceIP    = flag.String("source-ip", "", "bind outgoing connections to these local source IP(s), comma-separated; at most one per family (pins the process to a NIC)")
		retries     = flag.Int("retries", 3, "extra attempts, with backoff, when a knock fails for a reason that may pass (network error, 5xx, 429); 0 tries once per interval")
		netWatch    = flag.Bool("network-watch", true, "knock at once when the machine wakes from sleep or its network addresses change, instead of waiting for the next interval")
		leaveOnExit = flag.Bool("leave-on-exit", true, "withdraw presence when the process is told to stop, instead of leaving the address allowed until it expires")
		credFile    = flag.String("credential-file", "", "file holding the credential (mode 600) for --device or a single --chamber; rewritten when the server rotates it in band, and written by --enroll")
		enroll      = flag.String("enroll", "", "Workers policy server: enrol --device with this one-time code, generating a key pair into --credential-file, then exit")
		verbose     = flag.Bool("verbose", false, "log successful registrations")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("opensesame-client %s (%s) %s/%s protocol %d\n", internal.Version, internal.BuildHash, runtime.GOOS, runtime.GOARCH, internal.Protocol)
		return
	}
	// The bounds are the servers': a knock outside them is refused as
	// malformed, every time, and never retried.
	if *interval < time.Second || *interval > maxSeconds*time.Second {
		fatal("--interval must be between 1s and 24h")
	}
	if *retries < 0 || *retries > 10 {
		fatal("--retries must be between 0 and 10")
	}
	if *ttl < 0 || *ttl > maxSeconds*time.Second {
		fatal("--ttl must be between 0 (the server's default) and 24h")
	}
	if *prefix4 < 0 || *prefix4 > 32 || *prefix6 < 0 || *prefix6 > 128 {
		fatal("--prefix4 must be within 0..32 and --prefix6 within 0..128")
	}
	if !validLabel(*name) {
		fatal(fmt.Sprintf("--name must be at most %d characters", maxLabel))
	}
	var chambers []string
	var err error
	if *deviceID != "" {
		if !internal.ValidChamber(*deviceID) || *chamberList != "" {
			fatal("--device requires a valid Device ID and cannot be combined with --chamber")
		}
	} else {
		chambers, err = parseChambers(*chamberList)
		if err != nil {
			fatal(err.Error())
		}
		if *credFile != "" && len(chambers) > 1 {
			fatal("--credential-file holds one credential: use it with a single --chamber")
		}
	}
	families := familyList(*familySel)
	if families == nil {
		fatal(fmt.Sprintf("invalid --family %q (want both, 4, or 6)", *familySel))
	}
	sources, err := parseSourceIPs(*sourceIP)
	if err != nil {
		fatal(err.Error())
	}
	// A bound source address is family-specific, so when --source-ip is given we
	// can only knock the families we have an address for; intersect with --family.
	if len(sources) > 0 {
		var eff []string
		for _, f := range families {
			if _, ok := sources[f]; ok {
				eff = append(eff, f)
			}
		}
		if len(eff) == 0 {
			fatal("--source-ip provides no address for the requested --family")
		}
		families = eff
	}
	base, err := internal.ParseServerURL(*serverURL, false)
	if err != nil {
		fatal(err.Error())
	}
	root := strings.TrimRight(base.String(), "/")

	if *enroll != "" {
		if *deviceID == "" || *credFile == "" {
			fatal("--enroll needs --device and --credential-file")
		}
		key, err := enrol(&http.Client{Timeout: 15 * time.Second}, root+"/v1/devices/"+*deviceID+"/enroll", *enroll, *credFile)
		if err != nil {
			fatal("enrol: " + err.Error())
		}
		fmt.Printf("enrolled %s with key %s; credential written to %s\n", *deviceID, key.PublicKey(), *credFile)
		return
	}

	// Each chamber has its own derived secret, so a node that must be allowed on
	// several networks runs one client, not one per chamber.
	targets := make([]*target, 0, len(chambers))
	for _, name := range chambers {
		var cred internal.Credential
		if *credFile != "" {
			cred, err = readCredential(*credFile)
			if err != nil {
				fatal(err.Error())
			}
		} else {
			secret := internal.SecretForChamber(name)
			if len(secret) == 0 {
				fatal("no secret for chamber " + name + ": set OPENSESAME_SECRET_" + internal.EnvSuffix(name) + " (or OPENSESAME_SECRET), or pass --credential-file")
			}
			cred = internal.SecretCredential(secret)
		}
		targets = append(targets, &target{
			label:      name,
			scope:      internal.ChamberScope(name),
			purpose:    internal.PurposeClient,
			endpoint:   root + "/" + name,
			credential: cred,
			credFile:   *credFile,
		})
	}

	// A managed Device knocks one endpoint; the policy server works out which
	// chambers that opens.
	if *deviceID != "" {
		var cred internal.Credential
		if *credFile != "" {
			cred, err = readCredential(*credFile)
		} else {
			cred, err = internal.ParseCredential(os.Getenv("OPENSESAME_DEVICE_SECRET"))
			if err != nil {
				err = fmt.Errorf("set OPENSESAME_DEVICE_SECRET to the credential issued for --device, or pass --credential-file")
			}
		}
		if err != nil {
			fatal(err.Error())
		}
		targets = append(targets, &target{
			label:      *deviceID,
			scope:      internal.DeviceScope(*deviceID),
			device:     true,
			endpoint:   root + "/v1/devices/" + *deviceID,
			credential: cred,
			credFile:   *credFile,
		})
	}

	// Build one HTTP client per family, each forced onto its address family and
	// optionally bound to a local source address.
	clients := make(map[string]*http.Client, len(families))
	for _, f := range families {
		network := "tcp4"
		if f == "6" {
			network = "tcp6"
		}
		var local net.Addr
		if a, ok := sources[f]; ok {
			local = a
		}
		clients[f] = familyClient(network, local)
	}

	nodeID := *node
	if nodeID == "" {
		nodeID, _ = os.Hostname()
	}
	if !validLabel(nodeID) {
		fatal(fmt.Sprintf("--node (by default the hostname) must be at most %d characters", maxLabel))
	}
	explicitInterval := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "interval" {
			explicitInterval = true
		}
	})

	cycle := &cycle{
		targets:  targets,
		name:     *name,
		node:     nodeID,
		ttl:      int(*ttl / time.Second),
		prefix:   map[string]int{"4": *prefix4, "6": *prefix6},
		families: families,
		clients:  clients,
		verbose:  *verbose,
		interval: *interval,
		follow:   *follow && !explicitInterval,
		policy:   newRetryPolicy(*retries, *interval),
		streams:  map[string]*stream{},
	}
	cycle.policy.notify = cycle.onRetry

	// A stop can come at any moment, the first knock included, and in the
	// middle of a knock or its backoff: the signal cancels whatever is in
	// flight, so the leave goes out well within a service manager's stop
	// timeout instead of the process being killed first.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	var stopSignal os.Signal
	go func() {
		stopSignal = <-signals
		cancel()
	}()
	exit := func() {
		if *leaveOnExit {
			log.Printf("%s: withdrawing presence before exit", stopSignal)
			cycle.leaveAll()
		}
	}

	// Register immediately so a freshly started client is let in without
	// waiting a full interval, then on every tick, and whenever the machine
	// wakes or its addresses change.
	cycle.run(ctx)
	if ctx.Err() != nil {
		exit()
		return
	}

	ticker := time.NewTicker(cycle.currentInterval())
	defer ticker.Stop()
	var events chan string
	if *netWatch {
		events = make(chan string, 1)
		w := newNetworkWatcher(localFingerprint(families, sources), nowReading)
		go watch(w, events, nil)
	}
	for {
		select {
		case <-ticker.C:
		case why := <-events:
			if *verbose {
				log.Printf("%s; knocking now", why)
			}
			// A fleet that wakes together should not knock together, and a
			// network that has just come up is not always ready.
			if !sleep(ctx, time.Duration(rand.Int63n(int64(3*time.Second)))) {
				exit()
				return
			}
			select {
			case <-events:
			default:
			}
			cycle.dropIdle()
		case <-ctx.Done():
			exit()
			return
		}
		cycle.run(ctx)
		if ctx.Err() != nil {
			exit()
			return
		}
		ticker.Reset(cycle.currentInterval())
		select {
		case <-ticker.C:
		default:
		}
	}
}

// target is one registration this client refreshes: a chamber on the Go hub,
// or (device) this Device's presence on the policy server. label names it in
// logs: the chamber, or the Device ID.
type target struct {
	label    string
	scope    string
	purpose  string // the Go hub's client purpose; "" for a Device
	device   bool
	endpoint string
	credFile string

	mu         sync.Mutex
	credential internal.Credential
	epoch      uint32 // the epoch the credential is known to be, once a rotation said so
}

func (t *target) cred() (internal.Credential, uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.credential, t.epoch
}

// rotate adopts the next epoch's secret, handed over wrapped under the current
// one, and keeps it when there is a file to keep it in.
func (t *target) rotate(r *internal.Rotation) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.credential.IsKey() || t.purpose == "" || t.epoch == r.Epoch {
		return
	}
	next, err := internal.Unwrap(t.credential.Secret(), t.purpose, t.label, r.Epoch, r.Secret)
	if err != nil {
		log.Printf("[%s] rotation to epoch %d offered but not usable: %v", t.label, r.Epoch, err)
		return
	}
	t.credential = internal.SecretCredential(next)
	t.epoch = r.Epoch
	if t.credFile != "" {
		if err := writeCredential(t.credFile, t.credential); err != nil {
			log.Printf("[%s] rotated to epoch %d in memory, but could not update %s: %v", t.label, r.Epoch, t.credFile, err)
			return
		}
		log.Printf("[%s] rotated to epoch %d; %s updated", t.label, r.Epoch, t.credFile)
		return
	}
	log.Printf("[%s] rotated to epoch %d in memory; update the credential in the environment before this process restarts (or use --credential-file)", t.label, r.Epoch)
}

func readCredential(path string) (internal.Credential, error) {
	c, _, err := internal.ReadCredentialFile(path)
	if err != nil {
		return c, fmt.Errorf("--credential-file: %w", err)
	}
	return c, nil
}

func writeCredential(path string, c internal.Credential) error {
	return internal.WriteCredentialFile(path, c, nil)
}

// enrol generates a key pair and registers its public half under a one-time
// enrollment code, so no secret ever travels to this machine.
func enrol(client *http.Client, endpoint, code, credFile string) (internal.Credential, error) {
	key, _, err := internal.Enrol(client, endpoint, code, credFile, "opensesame-client/"+internal.Version, nil)
	return key, err
}

// parseChambers splits and validates the comma-separated --chamber list.
func parseChambers(list string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !internal.ValidChamber(name) {
			return nil, fmt.Errorf("invalid chamber %q: only letters, digits, _ and - are allowed", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate chamber %q", name)
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--chamber is required (one name, or several comma-separated)")
	}
	// Per-chamber secrets are read from OPENSESAME_SECRET_<SUFFIX>, and the
	// suffix folds case and punctuation — so vq and VQ, or my-isp and my_isp,
	// are different chambers that would share one variable. One process cannot
	// hold distinct secrets for them, so say so rather than knock both with the
	// same key and fail with a bare 403.
	if a, b, conflict := internal.EnvSuffixConflict(out); conflict {
		return nil, fmt.Errorf("chambers %q and %q would both read OPENSESAME_SECRET_%s: run them as separate clients, or rename one",
			a, b, internal.EnvSuffix(a))
	}
	return out, nil
}

// maxSeconds is the longest interval or ttl the servers take, a day.
const maxSeconds = 86400

// maxLabel is the longest --name or --node the Workers policy server takes,
// counted the way it counts: in UTF-16 units, after trimming.
const maxLabel = 96

func validLabel(s string) bool {
	return len(utf16.Encode([]rune(strings.TrimSpace(s)))) <= maxLabel
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(2)
}

// familyList maps the --family selector to the families to register. A host
// that lacks a stack (e.g. no IPv6) can select "4" to avoid logging failures
// for the family it cannot reach. It returns nil for an invalid selector.
func familyList(sel string) []string {
	switch sel {
	case "both":
		return []string{"4", "6"}
	case "4":
		return []string{"4"}
	case "6":
		return []string{"6"}
	default:
		return nil
	}
}

// cycle is the client's running state: what it knocks, how, and what it
// remembers about each knock between cycles.
type cycle struct {
	targets  []*target
	name     string
	node     string
	ttl      int
	prefix   map[string]int
	families []string
	clients  map[string]*http.Client
	verbose  bool
	follow   bool
	policy   retryPolicy
	streams  map[string]*stream

	mu       sync.Mutex
	interval time.Duration
}

func (c *cycle) currentInterval() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.interval
}

// retryPolicy is the policy for a knock starting now. adoptInterval changes
// its budget from whichever knock hears a new cadence first, so it is read
// under the same lock.
func (c *cycle) retryPolicy() retryPolicy {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.policy
}

// dropIdle closes the connections kept alive from earlier knocks. After a wake
// from sleep or a change of network they are usually dead, and a knock sent
// down one fails into backoff instead of dialling afresh.
func (c *cycle) dropIdle() {
	for _, client := range c.clients {
		client.CloseIdleConnections()
	}
}

// adoptInterval takes the cadence the server recommends, bounded to something
// sane, so an operator can tune a fleet from the server.
func (c *cycle) adoptInterval(secs int) {
	if !c.follow || secs < 10 || secs > 3600 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	d := time.Duration(secs) * time.Second
	if d != c.interval {
		log.Printf("knocking every %s, as the server recommends", d)
		c.interval = d
		c.policy.budget = d
	}
}

// onRetry says why a knock is waiting, when the reason is one an administrator
// can do something about. Routine retries are only worth a line when verbose.
func (c *cycle) onRetry(n int, f *knockFailure, d time.Duration) {
	if f.reason == reasonRateLimited || c.verbose {
		log.Printf("attempt %d failed (%s); retrying in %s", n, f.describe(), d.Round(time.Second))
	}
}

func (c *cycle) stream(t *target, family string) *stream {
	k := t.label + "/" + family
	if c.streams[k] == nil {
		c.streams[k] = &stream{}
	}
	return c.streams[k]
}

// run knocks every chamber over every selected address family, all in
// parallel: one chamber being unreachable never delays another. Cancelling
// ctx stops every knock and backoff in flight.
func (c *cycle) run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range c.targets {
		for _, family := range c.families {
			st := c.stream(t, family)
			wg.Add(1)
			go func(t *target, family string, st *stream) {
				defer wg.Done()
				c.one(ctx, t, family, st)
			}(t, family, st)
		}
	}
	wg.Wait()
}

// leaveAll withdraws every registration, with a short overall deadline: a
// machine being shut down does not wait on an unreachable server.
func (c *cycle) leaveAll() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, t := range c.targets {
		for _, family := range c.families {
			wg.Add(1)
			go func(t *target, family string) {
				defer wg.Done()
				if err := leave(ctx, t, c.node, family, c.clients[family]); err != nil {
					log.Printf("[%s] ipv%s: leave: %v", t.label, family, err)
				} else if c.verbose {
					log.Printf("[%s] ipv%s: presence withdrawn", t.label, family)
				}
			}(t, family)
		}
	}
	wg.Wait()
}

// one runs a single knock to completion, retries included, and keeps the
// stream's memory of it.
func (c *cycle) one(ctx context.Context, t *target, family string, st *stream) {
	policy := c.retryPolicy()
	if st.noRoute {
		// A family with no route is not going to get one in the next few
		// seconds; ask once per interval and say nothing until that changes.
		policy.retries = 0
	}
	var reply internal.KnockReply
	attempts, err := policy.do(ctx, func(n int) error {
		req := internal.KnockRequest{
			Node:   c.node,
			Name:   c.name,
			TTL:    c.ttl,
			Prefix: c.prefix[family],
			Health: &internal.KnockHealth{
				Interval: int(c.currentInterval() / time.Second),
				Failures: min(st.failures, maxReportedFailures),
				Attempts: n,
				Reason:   st.reason,
			},
		}
		var err error
		reply, err = knock(ctx, t, family, req, c.clients[family])
		return err
	})
	if ctx.Err() != nil {
		return // stopping: not a failure of this stream
	}
	if err == nil {
		if st.failures > 0 || st.noRoute {
			log.Printf("[%s] ipv%s recovered after %d failed cycle(s)", t.label, family, st.failures)
		}
		previous := st.address
		*st = stream{address: reply.Address}
		if previous != "" && previous != reply.Address {
			log.Printf("[%s] ipv%s address changed: %s -> %s", t.label, family, previous, reply.Address)
		}
		if c.verbose {
			log.Printf("[%s] ipv%s registered as %s/%d until %s (attempt %d)%s", t.label, family, reply.Address, reply.Prefix,
				time.Unix(reply.PresenceExpiresAt, 0).Format(time.RFC3339), attempts, chambersNote(reply))
		}
		c.adoptInterval(reply.Interval)
		if reply.Rotation != nil {
			t.rotate(reply.Rotation)
		}
		return
	}
	f := asFailure(err)
	if f == nil {
		f = &knockFailure{reason: reasonNetwork, err: err}
	}
	st.failures++
	st.reason = f.reason
	if f.reason == reasonNoRoute {
		if !st.noRoute {
			st.noRoute = true
			log.Printf("[%s] ipv%s: %s; will keep trying quietly every interval", t.label, family, f.describe())
		}
		return
	}
	st.noRoute = false
	if shouldLog(st.failures) {
		log.Printf("[%s] ipv%s: %s (%d failed cycle(s) so far)", t.label, family, f.describe(), st.failures)
	}
}

func chambersNote(r internal.KnockReply) string {
	if r.Chambers == nil {
		return ""
	}
	if len(r.Chambers) == 0 {
		return "; no chamber grants access to this Device yet"
	}
	return "; opens " + strings.Join(r.Chambers, ", ")
}

// knock performs a single registration for one address family ("4" or "6").
// The body carries a fresh nonce and everything the client wants to say, and
// the signature in the auth header is made over its exact bytes: the server
// accepts each signature once, so a captured body cannot be posted again from
// elsewhere.
func knock(ctx context.Context, t *target, family string, req internal.KnockRequest, client *http.Client) (internal.KnockReply, error) {
	var reply internal.KnockReply
	nonce, err := internal.Nonce()
	if err != nil {
		return reply, err
	}
	req.Nonce = nonce
	cred, epoch := t.cred()
	if !t.device {
		req.Epoch = epoch
	}
	body, err := json.Marshal(req)
	if err != nil {
		return reply, err
	}
	endpoint := t.endpoint
	if t.device {
		endpoint += "/knock"
	}
	sig := cred.Sign(internal.RequestMessage(internal.LabelKnock, t.scope, family, body), time.Now())
	raw, err := post(ctx, client, endpoint, body, sig)
	if err != nil {
		return reply, err
	}
	if err := json.Unmarshal(raw, &reply); err != nil || !reply.OK {
		return reply, fmt.Errorf("server answered 200 without a knock reply")
	}
	return reply, nil
}

// leave withdraws this family's presence at once.
func leave(ctx context.Context, t *target, node, family string, client *http.Client) error {
	nonce, err := internal.Nonce()
	if err != nil {
		return err
	}
	body, err := json.Marshal(internal.LeaveRequest{Nonce: nonce, Node: node})
	if err != nil {
		return err
	}
	endpoint := t.endpoint + "/leave"
	cred, _ := t.cred()
	sig := cred.Sign(internal.RequestMessage(internal.LabelLeave, t.scope, family, body), time.Now())
	_, err = post(ctx, client, endpoint, body, sig)
	return err
}

// clockNotes keeps the client from repeating a complaint about its own clock.
type clockNotes struct {
	mu   sync.Mutex
	last time.Time
}

var skewNotes clockNotes

// note logs, at most every ten minutes, that this machine's clock differs from
// the server's by enough that signatures are about to start failing.
func (c *clockNotes) note(skew time.Duration) {
	if abs(skew) < skewWarnThreshold {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.last) < 10*time.Minute {
		return
	}
	c.last = time.Now()
	log.Printf("this machine's clock differs from the server's by %s; signatures only verify within about a minute, so fix the clock (NTP) before knocks start failing", abs(skew).Round(time.Second))
}

// post sends one signed request and returns the reply body. A failure carries
// what the caller needs to decide whether another attempt is worth making.
func post(ctx context.Context, client *http.Client, endpoint string, body []byte, sig string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "opensesame-client/"+internal.Version)
	req.Header.Set(internal.ProtocolHeader, strconv.Itoa(internal.Protocol))
	req.Header.Set(internal.AuthHeader, sig)
	resp, err := client.Do(req)
	if err != nil {
		return nil, classifyError(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if t, ok := serverTime(resp.Header); ok {
		skewNotes.note(t.Sub(time.Now()))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, classifyStatus(resp.StatusCode, raw, resp.Header, time.Now())
	}
	return raw, nil
}

// serverTime reads the server's clock from a reply: its own header when it
// is an OpenSesame server, the HTTP Date otherwise.
func serverTime(h http.Header) (time.Time, bool) {
	if v, err := strconv.ParseInt(h.Get(internal.TimeHeader), 10, 64); err == nil && v > 0 {
		return time.Unix(v, 0), true
	}
	if d, err := http.ParseTime(h.Get("Date")); err == nil {
		return d, true
	}
	return time.Time{}, false
}

// parseSourceIPs parses a comma-separated list of local source addresses and
// buckets them by address family. At most one address per family is allowed.
func parseSourceIPs(s string) (map[string]*net.TCPAddr, error) {
	out := map[string]*net.TCPAddr{}
	if strings.TrimSpace(s) == "" {
		return out, nil
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		ip := net.ParseIP(part)
		if ip == nil {
			return nil, fmt.Errorf("invalid --source-ip %q", part)
		}
		fam := "4"
		if ip.To4() == nil {
			fam = "6"
		}
		if _, dup := out[fam]; dup {
			return nil, fmt.Errorf("more than one IPv%s address given to --source-ip", fam)
		}
		out[fam] = &net.TCPAddr{IP: ip}
	}
	return out, nil
}

// familyClient returns an HTTP client that always dials over the given network
// ("tcp4" or "tcp6"), regardless of what the URL would otherwise resolve to. If
// localAddr is non-nil, connections are bound to that local source address.
func familyClient(network string, localAddr net.Addr) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, LocalAddr: localAddr}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, address)
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}
