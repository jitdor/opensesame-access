// Command opensesame-gatekeeper enforces one chamber's allowlist on the host
// that actually gates the traffic.
//
// It fetches its chamber's leases from the server and reconciles the local
// nftables sets with only the differences. Nothing needs to reach this host: the
// gatekeeper only makes outbound requests, so it works behind NAT and needs no
// inbound firewall exception of its own.
//
// Every lease carries the moment it must stop being allowed, which the
// gatekeeper installs as a kernel timeout, so a deadline holds even if the
// server becomes unreachable or this process stops. Two safety rules shape the
// loop:
//
//   - It never writes the sets until it has a valid list from the server, so an
//     outage or a gatekeeper restart cannot evict live clients.
//   - It re-reconciles on every cycle, not just on change, so drift introduced
//     by anything else editing the ruleset is corrected within one poll.
//
// The list itself is authenticated end to end: every fetch carries a fresh
// nonce, the server signs the response body together with that nonce, and a
// mismatch is treated as a failed fetch. With the server's public key the
// gatekeeper checks the server's own signature, so a list's authenticity does
// not rest on a secret every gatekeeper of the chamber also holds.
//
// Two servers speak to it. The Go hub (--chamber alone) derives one agent
// credential per chamber; the Workers policy server (--gatekeeper as well)
// enrols each gatekeeper with its own credential, a shared secret or a key
// pair. Both publish the same lease list.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"opensesame/internal"
	"opensesame/internal/fw"
)

func main() {
	var (
		hubURL       = flag.String("server", "", "base URL of the OpenSesame server, e.g. https://register.example.com")
		chamber      = flag.String("chamber", "", "chamber this host enforces (names the nftables sets)")
		gatekeeperID = flag.String("gatekeeper", "", "this Gatekeeper's ID on the Workers policy server (uses OPENSESAME_GATEKEEPER_SECRET or --credential-file)")
		table        = flag.String("table", "filter", "nftables inet table holding the allow sets")
		wait         = flag.Duration("wait", 30*time.Second, "how long the server may hold a fetch waiting for a change")
		poll         = flag.Duration("poll", 30*time.Second, "how often to refresh leases when the server answers at once (the lease is 120s)")
		retry        = flag.Duration("retry", 5*time.Second, "delay before retrying after a failed fetch")
		credFile     = flag.String("credential-file", "", "file holding the credential (mode 600); rewritten when the server rotates it in band, and written by --enroll")
		serverKey    = flag.String("server-key", os.Getenv("OPENSESAME_SERVER_KEY"), "the server's public signing key (ed25519:…); when set, lists must carry the server's signature")
		enroll       = flag.String("enroll", "", "Workers policy server: enrol with this one-time code, generating a key pair into --credential-file, then exit")
		showVersion  = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("opensesame-gatekeeper %s (%s) %s/%s protocol %d\n", internal.Version, internal.BuildHash, runtime.GOOS, runtime.GOARCH, internal.Protocol)
		return
	}
	if !internal.ValidChamber(*chamber) {
		fatal("--chamber is required and may contain only letters, digits, _ and -")
	}
	base, err := internal.ParseServerURL(*hubURL, true)
	if err != nil {
		fatal(err.Error())
	}
	if *wait < 0 || *retry <= 0 || *poll <= 0 || *wait > internal.MaxWaitSeconds*time.Second {
		fatal(fmt.Sprintf("--poll and --retry must be greater than zero and --wait within 0..%ds", internal.MaxWaitSeconds))
	}
	if base.Scheme == "http" {
		log.Printf("warning: reaching the server over plain HTTP — the credential and the " +
			"allowlist cross the network unencrypted (their integrity is still " +
			"protected by the response signature); prefer an https server URL")
	}
	root := strings.TrimRight(base.String(), "/")
	httpClient := &http.Client{Timeout: *wait + 30*time.Second}

	var g gatekeeper
	g.chamber = *chamber
	g.firewall = fw.New(*table, *chamber)
	g.credFile = *credFile
	if *gatekeeperID != "" {
		if !internal.ValidChamber(*gatekeeperID) {
			fatal("--gatekeeper may contain only letters, digits, _ and -")
		}
		g.scope = internal.GatekeeperScope(*gatekeeperID)
		g.endpoint = root + "/v1/gatekeepers/" + *gatekeeperID + "/allowlist"
		g.purpose = ""
		if *enroll != "" {
			if *credFile == "" {
				fatal("--enroll needs --credential-file to write the generated key to")
			}
			key, err := enrol(httpClient, root+"/v1/gatekeepers/"+*gatekeeperID+"/enroll", *enroll, *credFile)
			if err != nil {
				fatal("enrol: " + err.Error())
			}
			fmt.Printf("enrolled %s with key %s; credential written to %s\n", *gatekeeperID, key.PublicKey(), *credFile)
			return
		}
		g.credential, g.serverKey, err = loadCredential(*credFile, "OPENSESAME_GATEKEEPER_SECRET")
		if err != nil {
			fatal(err.Error())
		}
	} else {
		g.scope = internal.ChamberScope(*chamber)
		g.endpoint = root + "/" + *chamber + "/allowlist"
		g.purpose = internal.PurposeAgent
		g.credential, g.serverKey, err = loadCredential(*credFile, "OPENSESAME_AGENT_SECRET_"+internal.EnvSuffix(*chamber), "OPENSESAME_AGENT_SECRET")
		if err != nil {
			fatal(err.Error())
		}
	}
	if *serverKey != "" {
		g.serverKey = strings.TrimSpace(*serverKey)
	}
	if g.serverKey != "" {
		if _, err := internal.ParsePublicKey(g.serverKey); err != nil {
			fatal("--server-key: " + err.Error())
		}
	}
	if g.credential.IsKey() && g.serverKey == "" {
		fatal("a key-pair credential cannot verify the server's replies by itself: set --server-key (or OPENSESAME_SERVER_KEY) to the server's public key")
	}
	caps, err := g.firewall.Verify(true)
	if err != nil {
		log.Fatalf("firewall preflight: %v", err)
	}
	g.caps = caps
	how := "the agent credential"
	if g.serverKey != "" {
		how = "the server key " + g.serverKey
	}
	log.Printf("opensesame-gatekeeper %s enforcing chamber %s from %s (protocol %d, replies verified with %s)", internal.Version, *chamber, g.endpoint, internal.Protocol, how)
	g.run(nil, httpClient, *wait, *poll, *retry)
}

// loadCredential reads the credential from the file when given, otherwise
// from the first of the named environment variables that is set. A file may
// carry the server's public key on a second line, as --enroll writes it.
func loadCredential(path string, envs ...string) (internal.Credential, string, error) {
	if path != "" {
		c, extra, err := internal.ReadCredentialFile(path)
		if err != nil {
			return internal.Credential{}, "", fmt.Errorf("--credential-file: %w", err)
		}
		return c, extra["server-key"], nil
	}
	var raw string
	for _, e := range envs {
		if v := os.Getenv(e); v != "" {
			raw = v
			break
		}
	}
	if raw == "" {
		return internal.Credential{}, "", fmt.Errorf("no credential: set %s, or pass --credential-file", strings.Join(envs, " or "))
	}
	c, err := internal.ParseCredential(raw)
	if err != nil {
		return internal.Credential{}, "", err
	}
	return c, "", nil
}

// writeCredential replaces the credential file, keeping the server key with it.
func writeCredential(path string, c internal.Credential, serverKey string) error {
	var extra []string
	if serverKey != "" {
		extra = []string{"server-key " + serverKey}
	}
	return internal.WriteCredentialFile(path, c, extra)
}

// enrol generates a key pair and registers its public half under a one-time
// enrollment code, keeping the server's public key from the reply beside it.
func enrol(client *http.Client, endpoint, code, credFile string) (internal.Credential, error) {
	key, _, err := internal.Enrol(client, endpoint, code, credFile, "opensesame-gatekeeper/"+internal.Version, func(reply map[string]any) []string {
		if k, _ := reply["server_key"].(string); k != "" {
			return []string{"server-key " + k}
		}
		return nil
	})
	return key, err
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(2)
}
