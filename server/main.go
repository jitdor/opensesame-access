// Command opensesame-server is the OpenSesame hub: it accepts authenticated
// registrations for any chamber and maintains each chamber's allowlist of
// recently-seen clients.
//
// It holds state only — it never touches a firewall, needs no privileges and is
// not tied to Linux. Enforcement happens on the hosts that actually gate the
// traffic: each runs opensesame-gatekeeper, which long-polls
// /<chamber>/allowlist and reconciles its own nftables sets.
//
// The hub is not configured with a list of chambers. It holds one master secret
// and derives each chamber's credentials from its name:
//
//	client secret = HMAC(master, "client:<chamber>:<epoch>")
//	agent secret  = HMAC(master, "agent:<chamber>:<epoch>")
//
// A namespace therefore exists exactly when somebody holds a key for it: adding
// a chamber means handing out two derived secrets, with no hub change or
// restart. Rotating one chamber means bumping its epoch (POST
// /<chamber>/rotate, signed under the master over a body with a fresh nonce);
// the previous epoch keeps working until the next rotation so peers can be
// updated one at a time.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"time"

	"opensesame/internal"
)

// defaultTrustedProxies is loopback plus private ranges: where a tunnel daemon
// on the same host or the same private network connects from. Anything else
// presenting the header is a direct caller, not the proxy.
const defaultTrustedProxies = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"

func main() {
	var (
		listen       = flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
		expiry       = flag.Duration("expiry", 10*time.Minute, "how long a registration remains active without a refresh")
		syncInterval = flag.Duration("sync-interval", 15*time.Second, "expiry sweep interval")
		ipHeader     = flag.String("client-ip-header", "CF-Connecting-IP", "trusted header carrying the real client IP; empty to use the connection's source address directly")
		trustedProxy = flag.String("trusted-proxy", defaultTrustedProxies, "comma-separated CIDRs the connection must come from for --client-ip-header to be believed (the tunnel/proxy); empty disables the check")
		statePath    = flag.String("state-file", "", "path to persist allowlists and epochs across restarts (strongly recommended)")
		rotateEvery  = flag.Duration("rotate-every", 0, "re-key every chamber in band this often, e.g. 720h; peers pick the next secret up on their next knock or fetch (0 disables; needs --state-file)")
		derive       = flag.String("derive", "", "print the derived credentials for this chamber and exit; with --node, that node's client credential")
		node         = flag.String("node", "", "with --derive: the node to derive a client credential for; with --sign-revoke: the node to revoke")
		signRotate   = flag.String("sign-rotate", "", "print a signed rotation request for this chamber (valid about a minute) and exit")
		revoke       = flag.Bool("revoke", false, "with --sign-rotate: retire the previous epoch at once instead of leaving it a grace period")
		signRevoke   = flag.String("sign-revoke", "", "print a signed request revoking --node's credential in this chamber (valid about a minute) and exit")
		requireNode  = flag.Bool("require-node", false, "refuse the chamber-wide client credential: every client must knock under its own node credential (--derive <chamber> --node <node>)")
		clientIv     = flag.Duration("client-interval", 2*time.Minute, "knock cadence recommended to clients in every knock reply")
		minPrefix4   = flag.Int("min-prefix4", 32, "widest IPv4 network a knock may lease (32 = one address only)")
		minPrefix6   = flag.Int("min-prefix6", 128, "widest IPv6 network a knock may lease (128 = one address only; 64 lets a host lease its whole /64)")
		telegramChat = flag.String("telegram-chat-id", os.Getenv("OPENSESAME_TELEGRAM_CHAT_ID"), "Telegram group chat_id for activation/expiry notifications (bot token via OPENSESAME_TELEGRAM_TOKEN); empty disables")
		showVersion  = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("opensesame-server %s (%s) %s/%s\n", internal.Version, internal.BuildHash, runtime.GOOS, runtime.GOARCH)
		return
	}
	if *expiry <= 0 || *syncInterval <= 0 || *clientIv <= 0 {
		fatal("--expiry, --sync-interval and --client-interval must be greater than zero")
	}
	if *minPrefix4 < 8 || *minPrefix4 > 32 || *minPrefix6 < 32 || *minPrefix6 > 128 {
		fatal("--min-prefix4 must be within 8..32 and --min-prefix6 within 32..128")
	}
	if *clientIv >= *expiry {
		fatal("--client-interval must be shorter than --expiry, or a single missed knock evicts a client")
	}
	if *rotateEvery < 0 {
		fatal("--rotate-every must not be negative")
	}
	if *rotateEvery > 0 {
		if *statePath == "" {
			fatal("--rotate-every needs --state-file: a new epoch must outlive a restart")
		}
		if *rotateEvery < 2*graceQuiet {
			fatal("--rotate-every must be at least " + (2 * graceQuiet).String() + ": peers need a quiet window to pick the new secret up before the next rotation")
		}
	}

	master := []byte(os.Getenv("OPENSESAME_MASTER_SECRET"))
	if len(master) == 0 {
		fatal("set OPENSESAME_MASTER_SECRET (openssl rand -hex 32); every chamber credential is derived from it")
	}

	// --sign-rotate is the operator's side of POST /<chamber>/rotate: it signs
	// a body with a fresh nonce under the master, which is what the server
	// checks. It needs no state file, so it runs before one is read.
	if *signRotate != "" {
		printRotation(master, *signRotate, *revoke)
		return
	}
	if *signRevoke != "" {
		printRevocation(master, *signRevoke, *node)
		return
	}

	state, err := loadState(*statePath, *expiry)
	if err != nil {
		fatal(err.Error())
	}

	// --derive is a read-only helper for onboarding a chamber: it prints the two
	// secrets to hand to that chamber's clients and gatekeeper.
	if *derive != "" {
		printDerived(master, *derive, *node, state)
		return
	}

	proxies, err := parseNets(*trustedProxy)
	if err != nil {
		fatal("--trusted-proxy: " + err.Error())
	}

	s := newServer(master, *expiry, *syncInterval, *ipHeader, newNotifier(os.Getenv("OPENSESAME_TELEGRAM_TOKEN"), *telegramChat))
	s.trustedProxies = proxies
	s.statusToken = os.Getenv("OPENSESAME_STATUS_TOKEN")
	s.store = newStateStore(*statePath, s.snapshotState)
	s.clientInterval = *clientIv
	s.minPrefix4, s.minPrefix6 = *minPrefix4, *minPrefix6
	s.rotateEvery = *rotateEvery
	s.requireNode = *requireNode
	s.adopt(state, time.Now())

	mux := http.NewServeMux()
	// More specific patterns win, so the fixed endpoints are never shadowed by a
	// chamber whose name happens to collide.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/status", stamp(false, s.statusHandler))
	mux.HandleFunc("/{chamber}", stamp(true, s.handleRegister))
	mux.HandleFunc("/{chamber}/leave", stamp(true, s.handleLeave))
	mux.HandleFunc("/{chamber}/allowlist", stamp(true, s.handleAllowlist))
	mux.HandleFunc("/{chamber}/rotate", stamp(true, s.handleRotate))
	mux.HandleFunc("/{chamber}/revoke", stamp(true, s.handleRevoke))

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// WriteTimeout must exceed the longest long-poll, or a waiting
		// gatekeeper would be cut off mid-wait.
		WriteTimeout: (internal.MaxWaitSeconds + 15) * time.Second,
		IdleTimeout:  90 * time.Second,
	}
	if *ipHeader != "" {
		if len(proxies) > 0 {
			log.Printf("trusting %q for client IP, from connections within %s only", *ipHeader, *trustedProxy)
		} else {
			log.Printf("warning: trusting %q for client IP from any connection (--trusted-proxy is empty): "+
				"expose this listener only through your tunnel/proxy", *ipHeader)
		}
	}
	if s.notify != nil {
		log.Printf("telegram notifications enabled (chat_id=%s)", *telegramChat)
	}
	if s.statusToken != "" {
		log.Printf("/status enabled (bearer token required)")
	}
	if *statePath == "" {
		log.Printf("warning: no --state-file; a restart clears every allowlist (and every epoch) " +
			"and gatekeepers will empty their sets until clients re-register. " +
			"Rotation is refused without one, since the new epoch could not survive a restart")
	} else {
		log.Printf("persisting state to %s", *statePath)
	}
	if s.requireNode {
		log.Printf("node credentials required: the chamber-wide client credential is refused in every chamber")
	}
	if s.rotateEvery > 0 {
		log.Printf("routine rotation every %s: each chamber is re-keyed in band once its epoch is that old, "+
			"unless a peer is still on the previous one; peers should run with --credential-file", s.rotateEvery)
		go s.routineRotator()
	}
	log.Printf("opensesame-server %s listening on %s (protocol %d, chambers derived on demand, expiry=%s, server key %s)",
		internal.Version, *listen, internal.Protocol, s.expiry, s.publicKey())
	log.Fatal(httpServer.ListenAndServe())
}

func printDerived(master []byte, chamber, node string, state loaded) {
	if !internal.ValidChamber(chamber) {
		fatal("--derive: chamber may contain only letters, digits, _ and -")
	}
	if node != "" && !internal.ValidNode(node) {
		fatal("--node: a node name may contain only letters, digits, . _ and -, up to 64 of them")
	}
	epoch := firstEpoch
	if e, ok := state.epochs[chamber]; ok && e >= firstEpoch {
		epoch = e
	}
	serverKey := internal.PublicKeyString(internal.SigningKey(internal.DeriveSigningSeed(master)).Public().(ed25519.PublicKey))
	fmt.Printf("chamber:       %s\n", chamber)
	fmt.Printf("epoch:         %d\n", epoch)
	if node != "" {
		// The node's current generation: 0 unless it has been revoked, in which
		// case this is the credential that replaces the retired one.
		gen := state.nodes[chamber][node]
		fmt.Printf("node:          %s\n", node)
		fmt.Printf("generation:    %d\n", gen)
		fmt.Printf("client secret: %s\n", internal.DeriveNodeSecret(master, chamber, node, epoch, gen))
		fmt.Printf("server key:    %s\n", serverKey)
		return
	}
	fmt.Printf("client secret: %s\n", internal.DeriveSecret(master, internal.PurposeClient, chamber, epoch))
	fmt.Printf("agent secret:  %s\n", internal.DeriveSecret(master, internal.PurposeAgent, chamber, epoch))
	fmt.Printf("server key:    %s\n", serverKey)
}

// printRevocation prints the body and the master's signature for one node
// revocation, to be sent together to POST /<chamber>/revoke within about a
// minute.
func printRevocation(master []byte, chamber, node string) {
	if !internal.ValidChamber(chamber) {
		fatal("--sign-revoke: chamber may contain only letters, digits, _ and -")
	}
	if !internal.ValidNode(node) {
		fatal("--sign-revoke needs --node: a node name may contain only letters, digits, . _ and -, up to 64 of them")
	}
	nonce, err := internal.Nonce()
	if err != nil {
		fatal(err.Error())
	}
	body, err := json.Marshal(internal.RevokeRequest{Nonce: nonce, Node: node})
	if err != nil {
		fatal(err.Error())
	}
	fmt.Printf("chamber:   %s\n", chamber)
	fmt.Printf("node:      %s\n", node)
	fmt.Printf("path:      /%s/revoke\n", chamber)
	fmt.Printf("body:      %s\n", body)
	fmt.Printf("signature: %s\n", internal.Sign(master, internal.RevokeMessage(chamber, body), time.Now()))
}

// printRotation prints the body and the master's signature for one rotation
// request. The signature covers the exact body bytes in the current minute, so
// the two must be sent together, as printed, within about a minute.
func printRotation(master []byte, chamber string, revoke bool) {
	if !internal.ValidChamber(chamber) {
		fatal("--sign-rotate: chamber may contain only letters, digits, _ and -")
	}
	nonce, err := internal.Nonce()
	if err != nil {
		fatal(err.Error())
	}
	body, err := json.Marshal(internal.RotateRequest{Nonce: nonce, Revoke: revoke})
	if err != nil {
		fatal(err.Error())
	}
	fmt.Printf("chamber:   %s\n", chamber)
	fmt.Printf("revoke:    %t\n", revoke)
	fmt.Printf("body:      %s\n", body)
	fmt.Printf("signature: %s\n", internal.Sign(master, internal.RotateMessage(chamber, body), time.Now()))
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(2)
}
