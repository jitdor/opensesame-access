package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"opensesame/internal"
)

// The reasons a client gives the server for a knock that did not get through.
// They match the server's list; anything else would be refused as malformed.
const (
	reasonTimeout     = "timeout"
	reasonNetwork     = "network"
	reasonNoRoute     = "no-route"
	reasonRateLimited = "rate-limited"
	reasonServerError = "server-error"
	reasonRefused     = "refused"
	reasonClockSkew   = "clock-skew"
	// reasonProtocol is kept local: the server names the generations it
	// speaks, and no retry will change that.
	reasonProtocol = "refused"
)

// Clock skew is only worth naming when it is big enough to matter. A token
// verifies in the minute it was made for and the one on either side, so a clock
// a few seconds out is harmless and one a minute out is not; the Date header
// has whole-second resolution and travels with the response, so half a minute
// is the smallest difference it can show with confidence.
const (
	skewRefusalThreshold = 30 * time.Second
	skewWarnThreshold    = 45 * time.Second
	defaultRateLimitWait = 60 * time.Second
	maxServerWait        = 2 * time.Minute
)

// knockFailure is why one attempt did not succeed, and what to do about it.
type knockFailure struct {
	reason string        // one of the reason* values
	status int           // HTTP status, or 0 when there was no response
	code   string        // the server's error code, when the reply carried one
	retry  bool          // another attempt might work
	wait   time.Duration // the server asked for at least this long before the next
	skew   time.Duration // server time minus local time, when a response carried one
	err    error
}

func (f *knockFailure) Error() string { return f.err.Error() }
func (f *knockFailure) Unwrap() error { return f.err }

// asFailure finds the knockFailure in err, if there is one.
func asFailure(err error) *knockFailure {
	var f *knockFailure
	if errors.As(err, &f) {
		return f
	}
	return nil
}

// noRouteError reports whether a dial failed because this host has no way to
// the server over the family it was forced onto, which no amount of retrying
// within a few seconds will change: no IPv6 on this network, an interface that
// is down, or a server with no address of that family.
func noRouteError(err error) bool {
	for _, e := range []syscall.Errno{
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EAFNOSUPPORT, syscall.EADDRNOTAVAIL,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	var addr *net.AddrError
	if errors.As(err, &addr) && strings.Contains(addr.Err, "no suitable address") {
		return true
	}
	return false
}

// classifyError describes a request that produced no response.
func classifyError(err error) *knockFailure {
	f := &knockFailure{err: err, retry: true, reason: reasonNetwork}
	var ne net.Error
	switch {
	case noRouteError(err):
		f.reason, f.retry = reasonNoRoute, false
	case errors.As(err, &ne) && ne.Timeout():
		f.reason = reasonTimeout
	}
	return f
}

// classifyStatus describes a response that was not a success. body is the
// reply, which names the refusal; header carries Retry-After and Date; now is
// the local time the response arrived.
func classifyStatus(status int, body []byte, header http.Header, now time.Time) *knockFailure {
	f := &knockFailure{status: status, err: fmt.Errorf("server returned %d %s", status, http.StatusText(status))}
	var reply internal.ErrorReply
	if json.Unmarshal(body, &reply) == nil {
		f.code = reply.Error
	}
	if t, ok := serverTime(header); ok {
		f.skew = t.Sub(now)
	}
	switch {
	case status == http.StatusForbidden && f.code == internal.ErrAddress:
		// Not the credential: the server saw no public address to allow.
		f.reason = reasonRefused
	case status == http.StatusUpgradeRequired:
		f.reason = reasonProtocol
		f.err = fmt.Errorf("server returned %d: it speaks another OpenSesame protocol generation than this client (%d); upgrade whichever is older", status, internal.Protocol)
	case status == http.StatusTooManyRequests:
		f.reason, f.retry = reasonRateLimited, true
		f.wait = retryAfter(header.Get("Retry-After"), now, defaultRateLimitWait)
	case status >= 500:
		f.reason, f.retry = reasonServerError, true
		f.wait = retryAfter(header.Get("Retry-After"), now, 0)
	case status == http.StatusForbidden && abs(f.skew) >= skewRefusalThreshold:
		// The server says one thing for every credential failure, so the only
		// way to tell a wrong clock from a wrong secret is the clock itself.
		f.reason = reasonClockSkew
	default:
		f.reason = reasonRefused
	}
	return f
}

// retryAfter reads a Retry-After header, either seconds or an HTTP date,
// bounded so a hostile or confused server cannot park the client.
func retryAfter(v string, now time.Time, fallback time.Duration) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	d := fallback
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	if d < 0 {
		d = 0
	}
	if d > maxServerWait {
		d = maxServerWait
	}
	return d
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// describe turns a failure into something an administrator can act on.
func (f *knockFailure) describe() string {
	switch f.reason {
	case reasonClockSkew:
		dir := "ahead of"
		if f.skew > 0 {
			dir = "behind"
		}
		return fmt.Sprintf("%v: this machine's clock is %s %s the server's, and signatures only verify within about a minute of server time; fix the clock (NTP)",
			f.err, abs(f.skew).Round(time.Second), dir)
	case reasonRefused:
		if f.status == http.StatusUpgradeRequired {
			return f.err.Error()
		}
		if f.status == http.StatusForbidden && f.code == internal.ErrAddress {
			return fmt.Sprintf("%v: the server saw no public address for this knock, so there is nothing to allow; this machine reaches it over a private network, or a proxy in front of it does not pass the client's address on", f.err)
		}
		if f.status == http.StatusForbidden {
			return fmt.Sprintf("%v: check that the credential is the current one for this Device or chamber, and that it is enabled", f.err)
		}
	case reasonRateLimited:
		return fmt.Sprintf("%v: the server is rate limiting this address", f.err)
	case reasonNoRoute:
		return fmt.Sprintf("%v: no route to the server over this address family", f.err)
	}
	return f.err.Error()
}

// retryPolicy bounds how hard one cycle tries before leaving the rest to the
// next interval. Every field a test needs to control is injectable.
type retryPolicy struct {
	retries int           // attempts after the first
	base    time.Duration // delay before the first retry; doubles each time
	max     time.Duration // longest delay between attempts
	budget  time.Duration // no retry may start later than this after the first attempt
	sleep   func(context.Context, time.Duration)
	rand    func() float64
	now     func() time.Time
	// notify is told about each retry that is about to wait.
	notify func(attempt int, f *knockFailure, delay time.Duration)
}

func newRetryPolicy(retries int, budget time.Duration) retryPolicy {
	return retryPolicy{
		retries: retries,
		base:    time.Second,
		max:     15 * time.Second,
		budget:  budget,
		sleep:   func(ctx context.Context, d time.Duration) { sleep(ctx, d) },
		rand:    rand.Float64,
		now:     time.Now,
	}
}

// delay is the wait before attempt n+1: exponential, with jitter between half
// and all of it, so a fleet that failed together does not retry together.
func (p retryPolicy) delay(n int) time.Duration {
	d := p.base << (n - 1)
	if d <= 0 || d > p.max {
		d = p.max
	}
	return time.Duration(float64(d) * (0.5 + p.rand()/2))
}

// do runs attempt until it succeeds, fails in a way that retrying cannot fix,
// runs out of attempts or time, or ctx is cancelled. It returns how many
// attempts it made. Each call to attempt is a whole new knock, with its own
// nonce and signature: the server accepts a signature once, so a request is
// never sent twice.
func (p retryPolicy) do(ctx context.Context, attempt func(n int) error) (int, error) {
	start := p.now()
	for n := 1; ; n++ {
		err := attempt(n)
		if err == nil {
			return n, nil
		}
		f := asFailure(err)
		if f == nil || !f.retry || n > p.retries {
			return n, err
		}
		d := p.delay(n)
		if f.wait > d {
			d = f.wait
		}
		if p.now().Sub(start)+d > p.budget {
			return n, err
		}
		if p.notify != nil {
			p.notify(n, f, d)
		}
		p.sleep(ctx, d)
		if ctx.Err() != nil {
			return n, err
		}
	}
}

// sleep waits for d, or until ctx is cancelled; it reports whether the full
// wait passed.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// maxReportedFailures is the most the server will take in a health report.
const maxReportedFailures = 100000

// stream is the memory of one knock: one target over one address family.
type stream struct {
	failures int    // consecutive cycles that failed outright
	reason   string // why the last one did
	noRoute  bool   // already reported as having no route
	address  string // the address the server last observed, to notice a move
}

// shouldLog thins a run of identical failures to the first and then each
// doubling, so a family that stays down for a day writes a dozen lines, not
// seven hundred.
func shouldLog(failures int) bool { return failures > 0 && failures&(failures-1) == 0 }
