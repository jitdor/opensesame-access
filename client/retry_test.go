package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"opensesame/internal"
)

// fakeClock lets a test watch the delays a policy asks for without waiting.
type fakeClock struct {
	t      time.Time
	slept  []time.Duration
	jitter float64
}

func (c *fakeClock) policy(retries int, budget time.Duration) retryPolicy {
	p := newRetryPolicy(retries, budget)
	p.sleep = func(_ context.Context, d time.Duration) { c.slept = append(c.slept, d); c.t = c.t.Add(d) }
	p.now = func() time.Time { return c.t }
	p.rand = func() float64 { return c.jitter }
	return p
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0), jitter: 1} }

func fail(reason string, retry bool, wait time.Duration) error {
	return &knockFailure{reason: reason, retry: retry, wait: wait, err: errors.New(reason)}
}

func TestRetriesBackOffExponentiallyAndStopAtTheCap(t *testing.T) {
	c := newClock()
	p := c.policy(6, time.Hour)
	n, err := p.do(context.Background(), func(int) error { return fail(reasonNetwork, true, 0) })
	if err == nil || n != 7 {
		t.Fatalf("want 7 attempts and an error, got %d, %v", n, err)
	}
	want := []time.Duration{1, 2, 4, 8, 15, 15}
	for i, d := range want {
		if c.slept[i] != d*time.Second {
			t.Fatalf("delay %d: got %v want %v (all: %v)", i, c.slept[i], d*time.Second, c.slept)
		}
	}
}

func TestRetryDelaysAreJitteredBetweenHalfAndAll(t *testing.T) {
	c := newClock()
	c.jitter = 0
	p := c.policy(1, time.Hour)
	p.do(context.Background(), func(int) error { return fail(reasonTimeout, true, 0) })
	if c.slept[0] != 500*time.Millisecond {
		t.Fatalf("lowest jitter should halve the delay, got %v", c.slept[0])
	}
}

func TestOnlyFailuresThatMayPassAreRetried(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"refused", fail(reasonRefused, false, 0), 1},
		{"no route", fail(reasonNoRoute, false, 0), 1},
		{"clock", fail(reasonClockSkew, false, 0), 1},
		{"not a classified failure", errors.New("boom"), 1},
		{"network", fail(reasonNetwork, true, 0), 4},
		{"server error", fail(reasonServerError, true, 0), 4},
	} {
		c := newClock()
		n, _ := c.policy(3, time.Hour).do(context.Background(), func(int) error { return tc.err })
		if n != tc.want {
			t.Errorf("%s: %d attempts, want %d", tc.name, n, tc.want)
		}
	}
}

func TestRetryStopsAtOnceOnSuccessAndNumbersTheAttempt(t *testing.T) {
	c := newClock()
	var seen []int
	n, err := c.policy(3, time.Hour).do(context.Background(), func(n int) error {
		seen = append(seen, n)
		if n < 3 {
			return fail(reasonNetwork, true, 0)
		}
		return nil
	})
	if err != nil || n != 3 || len(seen) != 3 {
		t.Fatalf("got n=%d err=%v seen=%v", n, err, seen)
	}
}

func TestAServerRequestedWaitOutranksBackoffAndNeverOverrunsTheBudget(t *testing.T) {
	c := newClock()
	p := c.policy(3, 2*time.Minute)
	n, err := p.do(context.Background(), func(n int) error {
		if n == 1 {
			return fail(reasonRateLimited, true, 60*time.Second)
		}
		return nil
	})
	if err != nil || n != 2 || c.slept[0] != 60*time.Second {
		t.Fatalf("should wait the full 60s once: n=%d err=%v slept=%v", n, err, c.slept)
	}
	// The next interval would start before this wait ends, so leave it to that.
	c = newClock()
	n, err = c.policy(3, 30*time.Second).do(context.Background(), func(int) error { return fail(reasonRateLimited, true, 60*time.Second) })
	if err == nil || n != 1 || len(c.slept) != 0 {
		t.Fatalf("a wait beyond the budget should not be started: n=%d slept=%v", n, c.slept)
	}
}

func TestClassifiesDialFailuresByWhetherRetryingCanHelp(t *testing.T) {
	dial := func(e error) error {
		return &net.OpError{Op: "dial", Net: "tcp6", Err: &net.OpError{Op: "connect", Err: e}}
	}
	for _, e := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EAFNOSUPPORT, syscall.EADDRNOTAVAIL} {
		if f := classifyError(dial(e)); f.reason != reasonNoRoute || f.retry {
			t.Errorf("%v: got %+v", e, f)
		}
	}
	if f := classifyError(&net.AddrError{Err: "no suitable address found", Addr: "x"}); f.reason != reasonNoRoute {
		t.Errorf("a host without an address of this family: %+v", f)
	}
	if f := classifyError(dial(syscall.ECONNREFUSED)); f.reason != reasonNetwork || !f.retry {
		t.Errorf("refused connection should be retried: %+v", f)
	}
	if f := classifyError(&net.DNSError{Err: "i/o timeout", IsTimeout: true}); f.reason != reasonTimeout || !f.retry {
		t.Errorf("timeout: %+v", f)
	}
}

func TestClassifiesStatuses(t *testing.T) {
	now := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	date := func(offset time.Duration) http.Header {
		return http.Header{"Date": {now.Add(offset).Format(http.TimeFormat)}}
	}
	with := func(h http.Header, k, v string) http.Header { h.Set(k, v); return h }

	if f := classifyStatus(429, nil, with(date(0), "Retry-After", "45"), now); f.reason != reasonRateLimited || !f.retry || f.wait != 45*time.Second {
		t.Errorf("429 with Retry-After: %+v", f)
	}
	if f := classifyStatus(429, nil, date(0), now); f.wait != defaultRateLimitWait {
		t.Errorf("429 without Retry-After should assume the limiter's window, got %v", f.wait)
	}
	if f := classifyStatus(429, nil, with(date(0), "Retry-After", "86400"), now); f.wait != maxServerWait {
		t.Errorf("a day-long Retry-After must be bounded, got %v", f.wait)
	}
	if f := classifyStatus(503, nil, with(date(0), "Retry-After", now.Add(20*time.Second).Format(http.TimeFormat)), now); f.reason != reasonServerError || !f.retry || f.wait != 20*time.Second {
		t.Errorf("503 with an HTTP-date Retry-After: %+v", f)
	}
	if f := classifyStatus(500, nil, date(0), now); !f.retry || f.wait != 0 {
		t.Errorf("500: %+v", f)
	}
	if f := classifyStatus(403, nil, date(2*time.Second), now); f.reason != reasonRefused || f.retry {
		t.Errorf("403 with a good clock is a credential problem: %+v", f)
	}
	if f := classifyStatus(403, nil, date(5*time.Minute), now); f.reason != reasonClockSkew || f.retry {
		t.Errorf("403 with a clock five minutes behind: %+v", f)
	} else if d := f.describe(); !strings.Contains(d, "behind") || !strings.Contains(d, "NTP") {
		t.Errorf("clock advice should say which way and what to do: %s", d)
	}
	if f := classifyStatus(403, nil, date(-5*time.Minute), now); f.reason != reasonClockSkew || !strings.Contains(f.describe(), "ahead of") {
		t.Errorf("403 with a clock ahead: %+v", f)
	}
	if f := classifyStatus(403, nil, http.Header{}, now); f.reason != reasonRefused {
		t.Errorf("403 without a Date header cannot be blamed on the clock: %+v", f)
	}
	if f := classifyStatus(400, nil, date(0), now); f.reason != reasonRefused || f.retry || f.status != 400 {
		t.Errorf("400: %+v", f)
	}
	// The server's own clock header is exact and outranks the HTTP Date.
	if f := classifyStatus(403, nil, with(date(0), internal.TimeHeader, strconv.FormatInt(now.Add(5*time.Minute).Unix(), 10)), now); f.reason != reasonClockSkew {
		t.Errorf("403 with the server's clock header five minutes off: %+v", f)
	}
	if f := classifyStatus(426, nil, date(0), now); f.retry || !strings.Contains(f.describe(), "protocol") {
		t.Errorf("426 names the protocol and is not retried: %+v", f)
	}
}

func TestShouldLogThinsARunToPowersOfTwo(t *testing.T) {
	var logged []int
	for n := 0; n <= 20; n++ {
		if shouldLog(n) {
			logged = append(logged, n)
		}
	}
	if fmt.Sprint(logged) != "[1 2 4 8 16]" {
		t.Fatalf("got %v", logged)
	}
}

// server stands in for the policy server: it answers each knock with the next
// status in the script and records what it was sent.
type scripted struct {
	mu     sync.Mutex
	script []int
	header http.Header
	bodies []map[string]json.RawMessage
}

func (s *scripted) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var body map[string]json.RawMessage
	json.NewDecoder(r.Body).Decode(&body)
	s.bodies = append(s.bodies, body)
	status := http.StatusOK
	if len(s.script) > 0 {
		status, s.script = s.script[0], s.script[1:]
	}
	for k, v := range s.header {
		w.Header()[k] = v
	}
	w.WriteHeader(status)
	if status == http.StatusOK {
		_, _ = w.Write([]byte(`{"ok":true,"address":"203.0.113.5"}`))
	}
}

func testCycle(srv *httptest.Server, retries int) (*cycle, *fakeClock) {
	c := newClock()
	cy := &cycle{
		targets:  []*target{{label: "laptop", scope: internal.DeviceScope("laptop"), device: true, endpoint: srv.URL, credential: internal.SecretCredential([]byte("secret"))}},
		families: []string{"4"},
		clients:  map[string]*http.Client{"4": srv.Client()},
		interval: 2 * time.Minute,
		policy:   c.policy(retries, 2*time.Minute),
		streams:  map[string]*stream{},
	}
	return cy, c
}

func TestEachRetryIsANewKnockWithItsOwnNonce(t *testing.T) {
	s := &scripted{script: []int{500, 502}}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	defer srv.Close()
	cy, clock := testCycle(srv, 3)
	cy.run(context.Background())
	if len(s.bodies) != 3 {
		t.Fatalf("want 3 requests, got %d", len(s.bodies))
	}
	nonces := map[string]bool{}
	for _, b := range s.bodies {
		var n string
		json.Unmarshal(b["nonce"], &n)
		if !internal.ValidNonce(n) || nonces[n] {
			t.Fatalf("nonce %q is invalid or reused", n)
		}
		nonces[n] = true
	}
	if len(clock.slept) != 2 {
		t.Fatalf("two waits expected, got %v", clock.slept)
	}
}

func TestAKnockReportsItsOwnHealth(t *testing.T) {
	s := &scripted{script: []int{500}}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	defer srv.Close()
	cy, _ := testCycle(srv, 3)
	cy.run(context.Background())
	var h internal.KnockHealth
	json.Unmarshal(s.bodies[1]["health"], &h)
	if h.Interval != 120 || h.Attempts != 2 || h.Failures != 0 {
		t.Fatalf("the second attempt of a healthy stream: %+v", h)
	}

	// A cycle that fails outright is counted, and reported by the next success.
	s.script = []int{500, 500, 500, 500}
	cy.run(context.Background())
	st := cy.streams["laptop/4"]
	if st.failures != 1 || st.reason != reasonServerError {
		t.Fatalf("stream after a failed cycle: %+v", st)
	}
	s.bodies = nil
	cy.run(context.Background())
	json.Unmarshal(s.bodies[0]["health"], &h)
	if h.Failures != 1 || h.Reason != reasonServerError || h.Attempts != 1 {
		t.Fatalf("report on recovery: %+v", h)
	}
	if st := cy.streams["laptop/4"]; st.failures != 0 || st.reason != "" {
		t.Fatalf("a success should clear the stream: %+v", st)
	}
}

func TestRateLimitedKnockWaitsForRetryAfterAndSucceeds(t *testing.T) {
	s := &scripted{script: []int{429}, header: http.Header{"Retry-After": {"30"}}}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	defer srv.Close()
	cy, clock := testCycle(srv, 3)
	cy.run(context.Background())
	if len(s.bodies) != 2 || len(clock.slept) != 1 || clock.slept[0] != 30*time.Second {
		t.Fatalf("requests=%d slept=%v", len(s.bodies), clock.slept)
	}
	if st := cy.streams["laptop/4"]; st.failures != 0 {
		t.Fatalf("a knock that got through is not a failure: %+v", st)
	}
}

func TestAFamilyWithNoRouteIsTriedOnceQuietlyUntilItReturns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close() // nothing listens: the dial fails
	cy, clock := testCycle(srv, 3)
	dead := &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp6", Err: syscall.ENETUNREACH}
	})}
	cy.clients["4"] = dead
	cy.run(context.Background())
	st := cy.streams["laptop/4"]
	if !st.noRoute || st.failures != 1 || len(clock.slept) != 0 {
		t.Fatalf("a first no-route failure: %+v slept=%v", st, clock.slept)
	}
	// Later cycles make a single attempt with no backoff.
	calls := 0
	cy.clients["4"] = &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, &net.OpError{Op: "dial", Net: "tcp6", Err: syscall.ENETUNREACH}
	})}
	cy.run(context.Background())
	cy.run(context.Background())
	if calls != 2 || len(clock.slept) != 0 || cy.streams["laptop/4"].failures != 3 {
		t.Fatalf("calls=%d slept=%v stream=%+v", calls, clock.slept, cy.streams["laptop/4"])
	}
	// The route comes back: the stream resets and the next report carries it.
	s := &scripted{}
	live := httptest.NewServer(http.HandlerFunc(s.handler))
	defer live.Close()
	cy.clients["4"] = live.Client()
	cy.targets[0].endpoint = live.URL
	cy.run(context.Background())
	var h internal.KnockHealth
	json.Unmarshal(s.bodies[0]["health"], &h)
	if h.Failures != 3 || h.Reason != reasonNoRoute {
		t.Fatalf("recovery report: %+v", h)
	}
	if st := cy.streams["laptop/4"]; st.noRoute || st.failures != 0 {
		t.Fatalf("stream should reset: %+v", st)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A 403 that names the address is not blamed on the credential or the clock.
func TestAnAddressRefusalIsNotACredentialProblem(t *testing.T) {
	now := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	skewed := http.Header{"Date": {now.Add(5 * time.Minute).Format(http.TimeFormat)}}
	f := classifyStatus(403, []byte(`{"error":"address","message":"no public address observed"}`), skewed, now)
	if f.reason != reasonRefused || f.retry {
		t.Fatalf("an address refusal: %+v", f)
	}
	if d := f.describe(); !strings.Contains(d, "public address") || strings.Contains(d, "credential") || strings.Contains(d, "clock") {
		t.Fatalf("the advice should be about the address: %s", d)
	}
	if d := classifyStatus(403, []byte(`{"error":"invalid_credentials"}`), http.Header{}, now).describe(); !strings.Contains(d, "credential") {
		t.Fatalf("a credential refusal keeps its advice: %s", d)
	}
}

// adoptInterval changes the retry budget from one family's knock while the
// other family's knock reads it; with -race this fails without the lock. Each
// family has a transport of its own, sharing nothing that would order the two.
func TestAdoptingAnIntervalDoesNotRaceTheOtherFamily(t *testing.T) {
	answer := func() *http.Client {
		return &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Request: r,
				Body: io.NopCloser(strings.NewReader(`{"ok":true,"address":"203.0.113.5","interval":30}`))}, nil
		})}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	cy, _ := testCycle(srv, 3)
	cy.follow = true
	cy.families = []string{"4", "6"}
	cy.clients = map[string]*http.Client{"4": answer(), "6": answer()}
	// The read and the write only go unordered when one knock has finished
	// before another starts, so give that many chances.
	for i := 0; i < 100; i++ {
		cy.mu.Lock()
		cy.interval = 2 * time.Minute
		cy.mu.Unlock()
		cy.run(context.Background())
	}
	if cy.currentInterval() != 30*time.Second || cy.retryPolicy().budget != 30*time.Second {
		t.Fatalf("the recommended interval should be adopted: %v", cy.currentInterval())
	}
}

// Stopping cancels a knock that is waiting out its backoff, and does not count
// it as a failed cycle.
func TestStoppingCancelsAKnockInBackoff(t *testing.T) {
	s := &scripted{script: []int{500, 500, 500, 500}}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	defer srv.Close()
	cy, _ := testCycle(srv, 3)
	cy.policy = newRetryPolicy(3, 2*time.Minute)
	cy.policy.base = 10 * time.Second // the first retry would wait 5-10s
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	cy.run(ctx)
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("a stop should end the backoff at once, took %v", took)
	}
	if st := cy.streams["laptop/4"]; st.failures != 0 {
		t.Fatalf("a cancelled knock is not a failed cycle: %+v", st)
	}
}

// closeCounter is a transport that counts requests to drop idle connections.
type closeCounter struct {
	http.RoundTripper
	closed int
}

func (c *closeCounter) CloseIdleConnections() { c.closed++ }

func TestDropIdleClosesEveryFamilysKeptAliveConnections(t *testing.T) {
	four, six := &closeCounter{}, &closeCounter{}
	cy := &cycle{clients: map[string]*http.Client{"4": {Transport: four}, "6": {Transport: six}}}
	cy.dropIdle()
	if four.closed != 1 || six.closed != 1 {
		t.Fatalf("both families' idle connections should be closed: %d %d", four.closed, six.closed)
	}
}
