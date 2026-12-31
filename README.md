# OpenSesame

[![Development checks](https://github.com/jitdor/opensesame-access/actions/workflows/checks.yml/badge.svg)](https://github.com/jitdor/opensesame-access/actions/workflows/checks.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Keep your ports closed to the internet — until your own device knocks.**

OpenSesame is authenticated port knocking for dynamic IP addresses. A small
client on your laptop periodically sends a signed HTTPS knock; the server
records the public address it observed; a gatekeeper on the protected host
writes that address into an nftables allowlist with a kernel timeout of at
most 120 seconds. When the client is stopped or the laptop shuts down, it
sends a signed sign-off and the door closes within moments. If it cannot sign
off (a crash, sleep, a lost connection), its address stays allowed until the
server's `--expiry` runs out, 10 minutes by default.

- **Direct connections, no tunnel.** Traffic to SSH (or anything else) goes
  straight to your host at full speed, over whichever uplink it arrived on.
  OpenSesame only decides whose packets get in.
- **Nothing to reach from outside.** The client and gatekeeper only make
  outbound connections. The one privileged component is the gatekeeper
  (`CAP_NET_ADMIN` for nftables); the server holds state and touches no
  firewall.
- **Revocation that holds.** Every allowlist entry is a lease bounded to
  120 seconds, enforced by the kernel. Revoke a device, let a temporary pass
  expire, or lose the server entirely, and new connections are refused within
  that bound. Sessions already open continue until they are closed, so end
  those on the host.

> OpenSesame reduces exposure; it does not replace authentication on the
> protected service. Keep SSH keys (or equivalent) on. Everyone behind the
> same NAT address shares an allowlist entry, so treat it as a door, not an
> identity.

## Quickstart: 5 minutes (Go server)

One protected Linux host, one chamber (`home`), one laptop, SSH as the
protected service. About five minutes once the prerequisites are in place;
the [Workers server](#which-server-should-i-run) is the alternative when you
want users, schedules and an admin portal.

**Prerequisites**

- The protected host runs Linux with nftables, and you have console or
  existing SSH access to it while you change firewall rules.
- Go 1.24+ to build, on the protected host and the laptop.
- A public hostname (here `register.example.com`) routed to the protected
  host through a Cloudflare Tunnel — see [cloudflared](#cloudflared). The
  tunnel carries only the knock traffic; SSH itself stays direct.

**1. Build and mint credentials** (on the protected host)

```sh
git clone https://github.com/jitdor/opensesame-access.git
cd opensesame-access
make build

# The master secret derives every credential. Save it in a password
# manager; it lives only on the server and is never handed out.
export OPENSESAME_MASTER_SECRET="$(openssl rand -hex 32)"

./bin/opensesame-server --derive home --state-file ./state.json
# -> agent secret (for the gatekeeper) and the server key.
#    Ignore the chamber-wide client secret; the laptop gets its own:

./bin/opensesame-server --derive home --node laptop --state-file ./state.json
# -> the laptop's own client secret, revocable on its own.
```

**2. Close SSH, and declare the nftables sets.** The gatekeeper only manages the
addresses in the sets; it is your ruleset that keeps everyone else out. The
input chain must therefore drop by default (`policy drop`), with no other rule
that accepts SSH from everywhere. Merge this into your existing ruleset rather
than flushing it, and add rules for anything else the host serves:

```nft
table inet filter {
    set opensesame4_home { type ipv4_addr; flags timeout; }
    set opensesame6_home { type ipv6_addr; flags timeout; }

    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept   # open sessions outlive their lease
        iif "lo" accept
        meta l4proto ipv6-icmp accept         # IPv6 does not work without it
        tcp dport 22 ip  saddr @opensesame4_home accept
        tcp dport 22 ip6 saddr @opensesame6_home accept
    }
}
```

Keep your current session open, and **check that the door is shut before you
knock**: from the laptop, `ssh you@your-host` must now time out. If it still
connects, another rule or table is letting it in, and OpenSesame would be
protecting nothing.

**3. Start the server** (protected host; the tunnel points
`register.example.com` at `127.0.0.1:8080`):

```sh
./bin/opensesame-server --state-file ./state.json --require-node
```

`--require-node` refuses the chamber-wide client secret, so every machine
knocks with its own revocable credential.

**4. Start the gatekeeper** (protected host, second terminal):

```sh
sudo env OPENSESAME_AGENT_SECRET_HOME='<agent secret from step 1>' \
         OPENSESAME_SERVER_KEY='<server key from step 1, including ed25519:>' \
  ./bin/opensesame-gatekeeper --server https://register.example.com --chamber home
```

**5. Knock from the laptop** (build or copy `opensesame-client` there first;
for a permanent install see the
[installer](workers/server/README.md#first-time-client-installation)):

```sh
OPENSESAME_SECRET_HOME='<node secret from step 1>' \
  ./opensesame-client --server https://register.example.com \
    --chamber home --node laptop --verbose
```

**6. Verify**

```sh
sudo nft list set inet filter opensesame4_home   # your public IP, timeout ≤ 120s
ssh you@your-host                                # now reachable
```

Stop the client with Ctrl-C: it sends a signed *leave*, and the set empties
within moments. If SSH still fails, the usual causes are clock skew (the
client says so), the tunnel not reaching the server, or an existing firewall
rule shadowing the new one — see [Security notes](#security-notes--go-server-mode)
and [Deployment](#deployment--go-server-mode) for the production version of
this setup (systemd units, multi-ISP, routine rotation).

## Which server should I run?

Both servers speak the same protocol to the same client and gatekeeper
binaries; a flag selects which one they talk to.

| | Go server | Workers policy server |
| --- | --- | --- |
| Best for | one household, a few machines | several users and devices |
| Identity | one credential per machine (node) | per-Device and per-Gatekeeper credentials, Ed25519 enrollment |
| Grants | knocking a chamber | Policies: schedules, temporary passes, per-port limits |
| Admin | command line, derived secrets | Admin Portal with live status, Telegram QR login |
| Runs on | any host behind a Cloudflare Tunnel | Cloudflare Workers (Durable Object or D1) |
| Start here | [Quickstart](#quickstart-5-minutes-go-server), then [Chambers in Go server mode](#chambers-in-go-server-mode) | [Workers mode](#workers-mode), then the [Workers server guide](workers/server/README.md) |

## Contents

- [Three components](#three-components) — how the pieces fit together
- [Two servers, one client and one gatekeeper](#two-servers-one-client-and-one-gatekeeper)
- [Workers mode](#workers-mode) — policies, Admin Portal, guided enrollment
- [Chambers in Go server mode](#chambers-in-go-server-mode) — derived credentials
- [Build](#build) and [releases](#releases)
- [Configuration — Go server mode](#configuration--go-server-mode) — flags, rotation, revocation
- [Deployment — Go server mode](#deployment--go-server-mode) — nftables, multi-ISP, systemd
- [Security notes — Go server mode](#security-notes--go-server-mode)
- [PROTOCOL.md](PROTOCOL.md) — the wire protocol both servers speak
- [License](#license)

## Three components

```
client  ──signed knock──>  server  <──long-poll signed leases──  gatekeeper ──> nftables
```

| tier | binary                  | role                                                                                       | needs                                               |
| ---- | ----------------------- | ------------------------------------------------------------------------------------------ | --------------------------------------------------- |
| 1    | `opensesame-client`     | sends authenticated knocks every `--interval`                                              | outbound HTTPS                                      |
| 2    | `opensesame-server`     | **state only**: authenticates knocks, holds each chamber's allowlist, expires it, notifies | nothing privileged; no firewall, not Linux-specific |
| 3    | `opensesame-gatekeeper` | applies one chamber's allowlist to the **local** nftables sets                             | Linux, nftables, `CAP_NET_ADMIN`                    |

The split exists because the host handling registrations is usually **not** the
host gating the traffic. The server touches no firewall at all, so it can live
anywhere reachable by both the clients and the gatekeepers; each gating host runs
its own gatekeeper and needs no inbound access, since it only polls outward.

```
opensesame/
├── client/          opensesame-client       — periodic dual-stack registration
├── server/          opensesame-server       — server: chambers, allowlists, notifications
├── gatekeeper/      opensesame-gatekeeper   — applies one chamber to local nftables
├── internal/
│   ├── auth.go        rolling-window HMAC, replay memory
│   ├── credential.go  shared secrets and Ed25519 key pairs, the server signing key
│   ├── derive.go      the Go server's per-chamber secrets, derived from the master
│   ├── enroll.go      key-pair enrollment under a one-time code (Workers mode)
│   ├── proto.go       protocol 2 messages, leases, fingerprints (see PROTOCOL.md)
│   ├── wrap.go        in-band rotation: the next secret sealed under the current one
│   ├── config.go      secret resolution, chamber validation
│   ├── url.go         server URL validation
│   └── fw/            nftables over netlink (used only by the gatekeeper)
├── PROTOCOL.md      the wire protocol both servers and both agents speak
├── workers/server/  Workers policy server, Admin Portal and live status (see its README)
├── scripts/         managed Client installer and staged installation tests
├── docs/screenshots/  the Admin Portal and guided enrollment, as shown below
├── .github/workflows/checks.yml  Go and Workers validation
├── go.mod
├── Makefile
└── README.md
```

## Two servers, one client and one gatekeeper

The server (tier 2) comes in two implementations. Clients and gatekeepers are
the same Go binaries either way; a flag selects which server they talk to.

| server | where it runs | identity | grants access by | state |
| ------ | ------------- | -------- | ---------------- | ----- |
| **Go server** (`server/`) | any host behind a Cloudflare Tunnel | one derived secret per chamber, shared by that chamber's clients | knocking the chamber | one JSON state file |
| **Workers policy server** (`workers/server/`) | Cloudflare Workers | one credential per Device and per Gatekeeper | Policies: who may enter which Chambers, when, and until when | SQLite in a Durable Object, or D1 for larger fleets |

The Go server is the simplest thing that works: a chamber exists because
somebody holds a key for it, and every client with that key is treated alike.
The Workers server adds the pieces a shared deployment needs — Users who own
Devices, a Chamber shared by several Gatekeepers, Policies with schedules and
temporary passes, an Admin Portal with a live status dashboard behind Telegram
QR login — and bounds every address it publishes with a lease the kernel
enforces, so a revocation holds even while a gatekeeper is offline. Its
installation, protocol and nftables requirements are in the
[Workers server guide](workers/server/README.md). The next section shows
Workers mode; everything from [Chambers in Go server mode](#chambers-in-go-server-mode)
on describes the Go server.

## Workers mode

Five things are managed: User, Device, Chamber, Policy and Gatekeeper. Schedules
and temporary passes are fields on a Policy. Presence (which address a Device
knocked from) and the resulting allowlists are computed, not configured.

```mermaid
flowchart TD
    User[User] -->|owns| Device[Device]
    Device -->|runs| Client[OpenSesame Client]
    User -->|subject of| Policy[Policy]
    Device -->|subject of| Policy
    Policy -->|grants access to, on a schedule or until a deadline| Chamber[Chamber]
    Gatekeeper[OpenSesame Gatekeeper] -->|enforces| Chamber
    Client -->|signed knock refreshes presence| Server[Workers policy server]
    Server -->|leases: address + deadline| Gatekeeper
    Gatekeeper -->|elements with kernel timeouts| NFT[Local nftables]
```

```mermaid
sequenceDiagram
    participant C as OpenSesame Client
    participant S as Workers policy server
    participant G as OpenSesame Gatekeeper
    participant N as nftables
    C->>S: Signed Device knock (CF-Connecting-IP is the address)
    S-->>C: Presence refreshed for 10 minutes
    loop each fetch: held up to --wait (30s) for a change, else every --poll (30s)
        G->>S: Signed fetch, with the time it last applied a list
        S->>S: Evaluate Users, Devices, Chamber and Policies now
        S-->>G: Signed leases, each bounded to 120s
        G->>N: Add or refresh elements with timeouts, remove the rest
    end
    Note over N: The kernel drops an element at its deadline<br/>even if the server or the gatekeeper is gone.
```

### Admin Portal

The Portal is a single page served by the Worker behind Telegram QR login: an
allowlisted administrator scans the code with the bot and gets an eight-hour
cookie. Its pages follow the model above, grouped into monitoring, the
directory (Users, Devices), enforcement (Chambers, Gatekeepers, Policies) and
insight (Effective access, Audit history).

**Live status** is the operational view. It polls the server every five seconds
and shows each Gatekeeper's last fetch and last applied times, each Device's
presence with its expiry countdown, the Chambers it is currently granted and
the Policies behind each grant, and every Policy's window. A Device that stops
knocking is flagged *overdue* before its presence lapses, one that knocks only
after failed attempts is *degraded*, and a Gatekeeper that has not fetched for a
minute is *stale*; **Needs attention** filters to those.

![Live status: fleet sync, client presence and policy windows](docs/screenshots/live-status.png)

**Overview** counts the records, prints the server's signing key for
Gatekeepers and lists the enforcement fleet.

![Overview: counts, the server signing key and the Gatekeeper table](docs/screenshots/overview.png)

The record pages edit one kind each. A Device row shows its owner, credential
kind, presence per address family and how it has been knocking; **Rotate
credential** issues a replacement secret and **Enrollment code** issues a
one-time code the machine redeems for a key pair of its own.

![Devices: presence, knock health and per-record actions](docs/screenshots/devices.png)

**Policies & passes** are what grant access: subjects (Users or single Devices),
target Chambers, an optional port list, an optional weekly schedule in a
timezone, and optional start and expiry timestamps. A temporary pass is a Policy
with an expiry.

![Policies: subjects, targets, ports, schedules and passes](docs/screenshots/policies.png)

<p align="center"><img src="docs/screenshots/policy-editor.png" width="560" alt="The policy editor dialog"></p>

**Effective access** is the computed result, per Chamber and address, with the
Devices and Policies that justify each entry. It can also preview another time,
an unsaved Policy, or a Device assumed to have fresh presence, without changing
anything.

![Effective access: the computed lists with a preview control](docs/screenshots/effective-access.png)

### Guided enrollment

**Guided enrollment**, on Overview, Devices and Gatekeepers, walks through one
machine at a time and writes everything it needs in a single atomic,
revision-checked request, so a refusal part-way leaves nothing half-created.

<p align="center"><img src="docs/screenshots/wizard-choose.png" width="560" alt="Guided enrollment: choose a Device or a Gatekeeper"></p>

For a Device: pick or create its owner, name the Device (the ID is derived from
the name and can be edited), optionally grant it access to all or selected
Chambers, and review. The grant is a Policy naming this Device alone, so it never
widens what the owner's other Devices can reach.

| Owner | Access |
| ----- | ------ |
| ![Owner step](docs/screenshots/wizard-device-owner.png) | ![Access step](docs/screenshots/wizard-device-access.png) |

<p align="center"><img src="docs/screenshots/wizard-device-review.png" width="560" alt="Review step: what will be created"></p>

The last page shows the credential once, the install command for that machine,
and a **Check connection** button that reports the first knock.

<p align="center"><img src="docs/screenshots/wizard-device-done.png" width="560" alt="Enrollment complete: the credential, the installer command and a connection check"></p>

For a Gatekeeper: pick or create its Chamber, name the Gatekeeper, and review.
The final page prints the command to start it with the credential and the
server's signing key.

| Chamber | Done |
| ------- | ---- |
| ![Chamber step](docs/screenshots/wizard-gatekeeper-chamber.png) | ![Gatekeeper enrolled](docs/screenshots/wizard-gatekeeper-done.png) |

To avoid copying a secret at all, use **Enrollment code** on a Device or
Gatekeeper record instead: the Portal shows a one-time code, valid for fifteen
minutes, with the command that redeems it. The machine generates an Ed25519 key
pair and posts only its public half; the previous credential keeps working until
the code is redeemed.

<p align="center"><img src="docs/screenshots/enrollment-code.png" width="560" alt="An enrollment code with the command that redeems it"></p>

### Install a Client for Workers mode

Create a User and Device in the Admin Portal, by guided enrollment or by hand.
Device creation generates a unique 256-bit secret, shown once; copy the Device
ID and secret securely to the Client machine. Every Client needs this secret
for its first authenticated knock. Portal login does not provision a Client
automatically or replace its credential.

```sh
make client
sudo bash scripts/install-client.sh \
  --server https://server.example.com --device device-a \
  --binary ./bin/opensesame-client --family 4
# Paste the generated Device secret at the hidden prompt.
```

Linux uses systemd. On macOS, run the command without `sudo`; it installs a
per-user LaunchAgent. The installer stores a private configuration, enables
startup, and starts immediate/periodic knocks. It also supports secret files
for automation and configuration-only/staged installation. Without `--binary`
it installs the **latest GitHub release**: it resolves the tag, prints it,
downloads that release's `make dist` tarball and verifies it against the
release's `SHA256SUMS`. `--binary` installs a Client you built yourself, which
is also how to run an older version. Releases are published by the
[release workflow](#releases) when a version tag is pushed. See the
[first-time installation guide](workers/server/README.md#first-time-client-installation)
for platform paths, diagnostics, rotation and prerequisites.

### How saved changes take effect in Workers mode

Policies are evaluated on the server; clients and gatekeepers never download
policy definitions. Each gatekeeper fetches its chamber's **leases**: every
authorised address with the moment it must stop being allowed, bounded to 120
seconds ahead, which it installs as nftables elements with kernel timeouts. In
Durable Object mode the server holds a fetch for up to the gatekeeper's
`--wait` (30 seconds) and wakes it the moment a knock, a leave or a saved
change lands, so a change reaches every gatekeeper within moments; in D1 mode
a fetch is answered at once and the gatekeeper polls every `--poll` (30
seconds), so a change is live within one poll. Either way a revocation holds on
an unreachable host within 120 seconds, and schedule boundaries and pass expiry
are deadlines already in the kernel. The Portal's five-second polling only
controls how quickly the browser shows these results.

Clients knock at startup and every two minutes by default; presence lasts ten
minutes, so a policy change takes effect for a present device without another
knock.

Initial agent configuration and replacement credentials are installed on the
agents by hand. The Portal does not deploy binaries or push local settings;
changing a gatekeeper's Chamber also means updating its local `--chamber`. See
[how saved changes reach the agents](workers/server/README.md#how-saved-changes-reach-the-agents)
for the change matrix.

## Chambers in Go server mode

A **chamber** is a named door (`[A-Za-z0-9_-]`, e.g. `chamber-a`). It scopes the HTTP
path a client knocks (`<server>/<chamber>`), the nftables sets a gatekeeper manages
(`opensesame4_<chamber>`, `opensesame6_<chamber>`), and the credentials.

**The server is not configured with a chamber list.** It holds one master secret and
derives each chamber's credentials from its name:

```
client secret = HMAC(master, "client:<chamber>:<epoch>")
agent secret  = HMAC(master, "agent:<chamber>:<epoch>")
node secret   = HMAC(master, "node:<chamber>:<node>:<epoch>:<generation>")
```

So a namespace exists exactly when somebody holds a key for it. Adding a chamber
is "derive two secrets and hand them out" — no server config, no restart. Because a
derived secret reveals nothing about the master, a client issued `client:chamber-a:1`
cannot compute the credential for another chamber, another purpose, or another
epoch; chambers stay isolated without the server enumerating them. A mistyped
`--chamber chamber-typo` simply fails authentication rather than silently creating an
orphan namespace.

The chamber-wide client secret is one key for every machine in the chamber. A
**node secret** is one machine's own: derived for its `--node` name, it knocks as
that node and as nothing else, and it can be revoked alone by moving the node's
generation on, with no rotation and nothing for anyone else to install. See
[Per-node credentials](#per-node-credentials-and-revocation).

## Topology — Go server mode

The reference deployment fronts the server with a **Cloudflare Tunnel** and runs a
gatekeeper on each gating host:

```
client ──HTTPS──> Cloudflare edge ──tunnel──> server (register.example.com)
                                                ▲
                     gatekeeper on host A ──────┤  long-poll /chamber-a/allowlist
                     gatekeeper on host B ──────┘  long-poll /chamber-b/allowlist
```

cloudflared sets `CF-Connecting-IP` to the real client address; because the server
is reachable only through the tunnel, that header is trustworthy. The protected
service on each gating host is reached **directly**, so nftables there sees the
client's real source address and the allowlist applies.

## How it works — Go server mode

The wire format is specified in [PROTOCOL.md](PROTOCOL.md); this is the shape
of it. Every agent request announces `X-OpenSesame-Protocol: 2`, and a server
that speaks another generation says so with `426` instead of a signature that
quietly fails.

**Registration.** A client sends `POST <server>/<chamber>` over IPv4 and IPv6 in
parallel (forcing each family so the server observes both). The body carries a
fresh 16-byte hex nonce, the node's identity and display name, the epoch its
credential belongs to, an optional shorter lifetime and an optional prefix
length, and a health report; the `X-OpenSesame-Auth` header is an HMAC-SHA256
over the exchange, the chamber, the address family and a hash of the exact
body bytes, for the current 60-second window. **Every field is signed.** The
timestamp is never transmitted — both sides derive the window from their own
clock, and the server accepts the current window plus its two neighbours to
absorb boundary and skew. The client's own IP is not sent; the server learns it
from the trusted header.

The server then: reads the client IP, checks it is global unicast, verifies the
signature, refuses it if that signature has been accepted before, and records
it. The signature has no address in it, so the nonce and that memory are what
stop a captured knock being posted again from somebody else's address. The
memory is written to the state file with everything else, so a restart does
not reopen the window. A knock that names a `node` replaces that node's previous
address of the same family, so a laptop that changed networks does not leave
its old address allowed until it expires; a `POST <server>/<chamber>/leave`,
signed the same way, withdraws an address at once, and the client sends one
when it is told to stop.

The reply says what was granted — the observed address, the prefix, when the
presence lapses — and the knock cadence the server recommends
(`--client-interval`), which the client adopts unless `--interval` was given
explicitly.

**Distribution.** Each chamber's synchronizer expires entries at their
deadline and publishes the resulting set of **leases** under a version number:
each address (or network) with the moment it must stop being allowed, never
more than 120 seconds ahead. Gatekeepers **long-poll**
`GET /<chamber>/allowlist?version=N&wait=30`: the server holds the request until
the set changes, so a newly admitted client reaches every gatekeeper within
milliseconds instead of on the next poll, and a version the server still
remembers is answered with only what changed since it. Every fetch carries a
fresh nonce and is signed over everything it says — the nonce, the version,
the wait, and when and what the gatekeeper last applied — and is accepted
once. The server signs the reply over that nonce and the exact bytes twice:
with the chamber's agent credential (`X-OpenSesame-Sig`) and with its own
Ed25519 signing key (`X-OpenSesame-Server-Sig`), derived from the master and
printed by `--derive`. A gatekeeper given that public key (`--server-key`)
trusts the server's signature, so a list's authenticity does not rest on a
secret every gatekeeper of the chamber also holds.

**Enforcement.** The gatekeeper reconciles its local sets against the fetched
leases, sending only additions and removals — never a flush and re-add — and
installs each deadline as a kernel timeout. It re-reconciles every cycle, so
drift from anything else editing the ruleset is corrected within one poll. Two
safety rules:

- it never writes the sets until it has a valid list from the server, so a server
  outage or a gatekeeper restart cannot evict live clients;
- a failed fetch keeps the current sets untouched and retries. Nothing else is
  needed: every lease is a kernel timeout, so an address stops being allowed
  within 120 seconds of the server going quiet, whether or not the gatekeeper
  itself is still running.

## Build

Requires Go 1.24+.

```sh
make build          # bin/opensesame-{client,server,gatekeeper}
make test           # unit tests
make dist           # agent tarballs + SHA256SUMS for every DIST_PLATFORMS entry
make install        # install all three to /usr/local/bin
```

The version is derived from the nearest git tag (`v2.0.0` → `2.0.0`, and
`2.0.0-3` three commits past it, `-dirty` on an unclean tree), so cutting a
release is just tagging — there is no version number to edit. The exact commit
is reported alongside it: `opensesame-server 2.0.0-3 (abc1234)`. Override the
version for a one-off with `make VERSION=… build`.

### Releases

Pushing a version tag (`git tag v5.0.0 && git push origin v5.0.0`) runs the
release workflow: it builds the **agents** with `make dist` — the client for
Linux amd64, Linux arm64 and macOS arm64, plus the gatekeeper for the two
Linux platforms — attaches the tarballs and `SHA256SUMS` to a release for that
tag, and then **removes every release created before it**, so there is exactly
one at any time and it is the one `scripts/install-client.sh` resolves as the
latest. Runs are queued one at a time, and the version in the tarball names is
the tag's own. The tags stay: an older version is built from its tag and installed with
`--binary`. The server is not released; it is built from source where it runs.

Only the **gatekeeper** needs Linux and nftables. On other platforms it builds
with a logging stub that enforces nothing, so you can exercise either flow
locally without touching a firewall. The server and client are portable.

## Configuration — Go server mode

The server needs exactly one secret; everything else is derived from it.

```sh
openssl rand -hex 32
export OPENSESAME_MASTER_SECRET="…"       # server only — never distribute this
```

Then mint a chamber's credentials (read-only, safe to run against a live server):

```sh
opensesame-server --derive chamber-a --state-file /var/lib/opensesame/state.json
# chamber:       chamber-a
# epoch:         1
# client secret: 9f3c…      -> that chamber's clients   (OPENSESAME_SECRET_CHAMBER_A)
# agent secret:  1a7d…      -> that chamber's gatekeeper (OPENSESAME_AGENT_SECRET_CHAMBER_A)
# server key:    ed25519:…  -> every gatekeeper          (OPENSESAME_SERVER_KEY)
```

With `--node`, the credential for one machine instead of the whole chamber:

```sh
opensesame-server --derive chamber-a --node laptop --state-file /var/lib/opensesame/state.json
# chamber:       chamber-a
# epoch:         1
# node:          laptop
# generation:    0
# client secret: 4b1e…      -> that machine, run with --node laptop (OPENSESAME_SECRET_CHAMBER_A)
# server key:    ed25519:…
```

The two key spaces are separate on purpose: a client credential cannot read an
allowlist, and an agent credential cannot register. Clients and gatekeepers never
see the master.

Both lookups upper-case the chamber name and replace non-alphanumerics with `_`
(`my-isp` → `MY_ISP`), preferring the per-chamber variable over the shared one —
which is what lets a single client serve several chambers at once.

That folding is not injective: `chamber-a` and `CHAMBER_A`, or `my-isp` and `my_isp`, are
distinct chambers with distinct secrets that would read one variable between
them. A client asked to serve two such chambers at once refuses to start and
says so — run them as separate clients, or rename one.

### Rotating one chamber

Bump that chamber's epoch; the server keeps accepting the **previous** epoch until
the next rotation, so peers can be updated one at a time rather than in a flag
day:

```sh
# On a host that has the master: a body with a fresh nonce, and its signature.
opensesame-server --sign-rotate chamber-a
# chamber:   chamber-a
# revoke:    false
# body:      {"nonce":"…","revoke":false}
# signature: …

# Send the two as printed, within about a minute.
curl -s -X POST https://register.example.com/chamber-a/rotate \
  -H "X-OpenSesame-Protocol: 2" -H "X-OpenSesame-Auth: <signature>" -d '<body>'
# -> {"chamber":"chamber-a","epoch":2,"previous_epoch_valid":true,
#     "client_secret":"…","agent_secret":"…","server_key":"ed25519:…"}
```

Without the binary to hand, the same body and signature with `openssl`, for
`-d "$BODY"` and `-H "X-OpenSesame-Auth: $SIG"`:

```sh
BODY='{"nonce":"'"$(openssl rand -hex 16)"'","revoke":false}'
HASH=$(printf '%s' "$BODY" | openssl dgst -sha256 -r | awk '{print $1}')
SIG=$(printf '%s' "$(( $(date +%s) / 60 )):rotate:chamber:chamber-a:$HASH" \
      | openssl dgst -sha256 -hmac "$OPENSESAME_MASTER_SECRET" -r | awk '{print $1}')
```

Rotation is authenticated with the **master itself**, not a derived key, so the
credential that authorises re-keying does not move when a chamber is re-keyed.
Returning the new secrets leaks nothing: whoever can call this already holds the
master. Rotating twice retires the original epoch for good.

The request is signed like a knock: over the exact body bytes, which carry a
fresh nonce and the `revoke` flag, and the server accepts each signature once
and remembers it in the state file. A rotation captured in transit therefore
cannot be posted again inside its window, and cannot be turned into a
revocation. The body and the signature go together: send them as printed,
within about a minute.

**Peers pick the new secret up in band.** While the previous epoch is still
accepted, every knock or fetch made under it is answered with the current
epoch's secret, sealed under the one the peer holds. A client or gatekeeper
switches at once and, when it was started with `--credential-file`, rewrites
that file; otherwise it logs that the environment must be updated before its
next restart. So a planned rotation needs no visit to the machines. The reply
also carries `server_key`, the server's public signing key for gatekeepers.

**If a credential has leaked, rotate with `"revoke": true`.** A plain rotation leaves
the previous epoch working — and hands the next secret to whoever holds the old
one, a leaked copy included — so a leaked secret would stay valid until the next
one. A rotation whose signed body says `"revoke": true` (`--sign-rotate chamber-a
--revoke`) advances the epoch by two: the grace epoch is then one nobody was ever
given, nothing is handed out in band, and every previously issued credential
stops working at once. Re-key that chamber's clients and gatekeepers straight
away; the response carries `"previous_epoch_valid": false` so a script can tell
the two apart.

**Make plain rotation routine with `--rotate-every`.** A chamber's secret is
shared by every client in it and copied to every one of their machines, so the
question is not whether a copy will leak quietly but how long it stays valid
when it does. With `--rotate-every 720h` the server re-keys each chamber in band
once its epoch is thirty days old: the previous epoch keeps working, every peer
is handed the next secret on its next knock or fetch, and nobody visits a
machine. A secret that leaked without anyone noticing is then good for at most
two rotations, not forever.

```sh
opensesame-server --state-file /var/lib/opensesame/state.json --rotate-every 720h ...
```

Three things to know before turning it on:

- **Run every peer with `--credential-file`.** A client or gatekeeper adopts a
  rotation in memory either way, but only a credential file carries it across a
  restart. A peer started from the environment alone is one restart and one
  further rotation away from being locked out, and it says so in its log at
  every rotation.
- **The server will not rotate from under a peer.** It remembers when a request
  last verified under the previous epoch. While that is within the last hour, a
  peer has not adopted the current secret, so a second rotation would lock it
  out: the chamber is left alone and the log says which epoch the straggler is
  on, every hour, until it is given `--credential-file` or re-keyed with
  `--derive`. A peer that is simply offline cannot be seen, which is what the
  next point is about.
- **Pick a cadence longer than any machine is away.** One epoch of grace means a
  peer that misses two rotations cannot come back on its own; it needs the
  current secret from `--derive`. Thirty days suits laptops; a chamber of
  seasonal machines wants longer. The minimum is two hours, and a chamber's
  clock starts when the server first sees it or when it was last rotated,
  by hand or routinely, so a manual rotation also pushes the next routine one
  out by a full cadence. The clock is kept in `--state-file`, which routine
  rotation requires for the same reason manual rotation does.

The new epoch is written to `--state-file` (and fsynced) _before_ the response is
sent, so credentials you were handed cannot be invalidated by a crash a moment
later. If that write fails the server answers `500`, leaves the old epoch in place,
and nothing has been re-keyed. A server started **without** `--state-file` refuses
to rotate at all (`409`): the new epoch could not outlive a restart, so the
credentials in the response would quietly stop working.

Rotations are serialised end to end — allocate the epoch, persist it, answer — so
concurrent calls queue rather than interleave, and every `200` carries an epoch
that was on disk when it was sent. Note that this is about each response being
consistent, not about protecting an epoch from a _later_ rotation: two
deliberate rotations still retire the first epoch, which is the point of them.

### Per-node credentials and revocation

A chamber-wide client secret is copied to every machine in the chamber, so one
lost laptop means re-keying all of them, and until then the finder is a member.
A node secret is one machine's credential. Derive it for the machine's `--node`
name (the hostname by default) and install it like any client secret:

```sh
opensesame-server --derive chamber-a --node laptop --state-file /var/lib/opensesame/state.json
# on the machine, by hand:
OPENSESAME_SECRET_CHAMBER_A=… opensesame-client --server https://register.example.com --chamber chamber-a --node laptop
# or as a service, pasting the secret at the hidden prompt:
sudo bash scripts/install-client.sh --server https://register.example.com --chamber chamber-a --node laptop --binary ./bin/opensesame-client
```

A knock that names a node is verified under that node's secret, so a node
secret knocks as its own node and as nothing else: it cannot claim another
node's name or evict another node's address. (The display `--name` stays a
free-form label under any credential.) The chamber-wide secret keeps working
beside node secrets, and still claims any node, until `--require-node` is set.

**Revoking one node.** `POST /<chamber>/revoke` moves that node's generation on.
The secret it held stops verifying, its addresses are withdrawn from every
gatekeeper at once, and nothing else changes: no epoch moves, no other machine
notices. It is signed under the master like a rotation, over a body with a fresh
nonce and the node, accepted once:

```sh
opensesame-server --sign-revoke chamber-a --node laptop
# chamber:   chamber-a
# node:      laptop
# path:      /chamber-a/revoke
# body:      {"nonce":"…","node":"laptop"}
# signature: …
curl -s -X POST https://register.example.com/chamber-a/revoke \
  -H "X-OpenSesame-Protocol: 2" -H "X-OpenSesame-Auth: <signature>" -d '<body>'
# -> {"chamber":"chamber-a","node":"laptop","generation":1,"epoch":1,
#     "client_secret":"…","evicted":2}
```

The reply carries the node's secret at its new generation. Install it if the
same machine is to come back under the same name; discard it otherwise, since
nothing else derives to it. `--derive --node` reports the current generation
from then on, and the generation is kept in `--state-file`, which revocation
requires for the same reason rotation does.

Node secrets rotate with the chamber's epoch like every other credential, by
hand or [routinely](#rotating-one-chamber), and pick the next epoch up in band
the same way. A revocation and a rotation compose: the retired generation is
dead at every epoch.

**Moving a chamber to node secrets.** Derive one per machine and install them
at your pace; the chamber-wide secret keeps working meanwhile. Once every
machine has its own, start the server with `--require-node`: the chamber-wide
client secret is then refused everywhere, so a copy that leaked before the move
is worth nothing, and every client can be revoked alone. Gatekeepers are
unaffected; the agent secret stays chamber-wide.

### Server flags

| flag                 | default            | meaning                                                                                      |
| -------------------- | ------------------ | -------------------------------------------------------------------------------------------- |
| `--listen`           | `127.0.0.1:8080`   | listen address (keep behind the tunnel)                                                      |
| `--expiry`           | `10m`              | how long an IP stays allowed without a refresh                                               |
| `--sync-interval`    | `15s`              | expiry sweep interval                                                                        |
| `--client-ip-header` | `CF-Connecting-IP` | trusted header carrying the real client IP; empty = use the connection's source address      |
| `--trusted-proxy`    | loopback + private | CIDRs the connection must come from for that header to be believed; empty disables the check |
| `--state-file`       | `""`               | persist allowlists, epochs and the replay memory across restarts (**strongly recommended**; required to rotate) |
| `--rotate-every`     | `0`                | re-key each chamber in band once its epoch is this old, e.g. `720h`; peers pick the next secret up on their next knock or fetch (`0` disables; needs `--state-file`; at least `2h`) |
| `--client-interval`  | `2m`               | knock cadence recommended to clients in every reply; must be shorter than `--expiry`         |
| `--min-prefix4`      | `32`               | widest IPv4 network a knock may lease (`32`: one address only)                               |
| `--min-prefix6`      | `128`              | widest IPv6 network a knock may lease (`64` lets a host whose temporary addresses rotate lease its whole /64) |
| `--telegram-chat-id` | `$OPENSESAME_TELEGRAM_CHAT_ID` | Telegram group for activation/expiry notifications (token via `OPENSESAME_TELEGRAM_TOKEN`); empty disables |
| `--derive <chamber>` |                    | print that chamber's credentials and the server's public key, and exit; with `--node <node>`, that node's client secret and generation |
| `--sign-revoke <chamber>` |               | with `--node <node>`: print a signed revocation of that node's credential (body and signature, valid about a minute) and exit |
| `--require-node`     | `false`            | refuse the chamber-wide client secret everywhere: every client knocks under its own node secret and can be revoked alone |
| `--sign-rotate <chamber>` |               | print a signed rotation request for that chamber (body and signature, valid about a minute) and exit; `--revoke` retires the previous epoch at once |
| `--version`          |                    | print version and exit                                                                       |

There is no `--chamber` on the server: chambers are authenticated by derivation, not
declared. `OPENSESAME_MASTER_SECRET` is required.

Choose `--expiry` comfortably larger than the client `--interval` (e.g. 10m
expiry for a 2m interval) so a single missed knock does not evict a client. If
you deploy **without** a proxy (clients connect straight to the server), set
`--client-ip-header ""` so the server uses the transport peer address.

`--trusted-proxy` makes the header trustworthy even if the listener is reached by
something other than the tunnel: a connection from outside the listed ranges is
refused rather than believed. The default covers a tunnel daemon on the same host
or private network; if yours connects from elsewhere, list its range.

**Set `--state-file`.** The server holds allowlists _and epochs_ in memory; without
it a restart serves empty lists (every gatekeeper clears its sets until clients
re-register) and rotation is refused outright. Written atomically on change, re-read at
startup, with entries that expired during downtime dropped. Every refresh is
persisted, not only a change of address — the timestamp is what decides whether a
restart keeps an entry, so a client that has been up for days is restored like
any other. Bursts are coalesced into one write. Keep it `chmod 600` — it contains
client IPs and node names.

### Gatekeeper flags

| flag                | default      | meaning                                                                         |
| ------------------- | ------------ | ------------------------------------------------------------------------------- |
| `--server`          | — (required) | base URL of the server                                                          |
| `--chamber`         | — (required) | the chamber this host enforces; names the nftables sets                         |
| `--gatekeeper`      | `""`         | Workers mode: enrolled Gatekeeper ID; uses `OPENSESAME_GATEKEEPER_SECRET`       |
| `--table`           | `filter`     | nftables inet table holding the allow sets                                      |
| `--wait`            | `30s`        | how long the server may hold a fetch waiting for a change (0–60s)               |
| `--poll`            | `30s`        | how often to refresh when the server answers at once (the lease is 120s)        |
| `--retry`           | `5s`         | delay before retrying after a failed fetch                                      |
| `--server-key`      | `$OPENSESAME_SERVER_KEY` | the server's public signing key; when set, every list must carry the server's signature |
| `--credential-file` | `""`         | read the credential from this file (mode 600) instead of the environment; rewritten on an in-band rotation |
| `--enroll`          | `""`         | Workers mode: redeem this one-time code, generating a key pair into `--credential-file`, then exit |
| `--version`         |              | print version and exit                                                          |

Both servers publish leases, so there is no `--max-stale`: an address stops
being allowed at its kernel timeout, at most 120 seconds after the server was
last heard from. A fetch that reports a change is followed at once by the next,
so the server can hold it; an unchanged answer that came back quickly (a server
that cannot hold, such as the Workers server in D1 mode) is followed after
`--poll`.

```sh
OPENSESAME_AGENT_SECRET_CHAMBER_A=… OPENSESAME_SERVER_KEY=ed25519:… opensesame-gatekeeper \
  --server https://register.example.com --chamber chamber-a
```

`--server` must be HTTPS unless it points at loopback or a private address —
fronting the server with the same tunnel gives you HTTPS for free. Plain HTTP to a
LAN server works but logs a warning, since the agent credential and the allowlist
would cross the network in the clear.

The allowlist is authenticated end to end regardless of transport: the gatekeeper
sends a fresh nonce with every fetch, the server signs a hash of the exact response
bytes together with that nonce — under the agent credential (`X-OpenSesame-Sig`)
and under its own key (`X-OpenSesame-Server-Sig`), both in the same rolling time
window as a knock — and a gatekeeper that cannot verify the reply treats the
fetch as failed and keeps its current sets. Binding the nonce is what makes the
reply answer _this_ request: without it, an attacker who recorded a reply while
an address was listed could serve it back after that address was removed and
reinstate it. Confidentiality still needs HTTPS, but nothing that merely sits on
the path can talk a root-privileged gatekeeper into allowlisting an address. With
`--server-key` the gatekeeper also refuses a list that is not signed by the
server itself, so a leaked agent secret on one host cannot forge lists for the
others. A gatekeeper polling a server of another protocol generation is told so
and applies nothing: upgrade both together.

### One server, many chambers

The server serves every chamber anyone holds a key for, from one process and one
port, with no list to maintain:

```sh
OPENSESAME_MASTER_SECRET=… opensesame-server --state-file /var/lib/opensesame/state.json
```

That also means **cloudflared needs no path-based routing**: a single ingress
rule forwards every path, and the server routes `/{chamber}` itself.

### Status endpoint

`GET /status` returns a read-only JSON view of every chamber's allowlist, with
each client's name and seconds remaining before expiry. It is **disabled unless
`OPENSESAME_STATUS_TOKEN` is set**, and then requires that token as a bearer
credential — the listener is reachable through your public tunnel hostname, and
this response discloses client IP addresses.

```sh
export OPENSESAME_STATUS_TOKEN="$(openssl rand -hex 32)"
curl -s https://register.example.com/status -H "Authorization: Bearer $OPENSESAME_STATUS_TOKEN"
```

### Client flags

| flag          | default      | meaning                                                                                          |
| ------------- | ------------ | ------------------------------------------------------------------------------------------------ |
| `--server`    | — (required) | base URL of the server, e.g. `https://gate.example.com`                                          |
| `--chamber`   | — (required) | Go-server mode: required chamber(s), comma-separated; omit with `--device`                       |
| `--name`      | `""`         | display name for this node in server notifications (at most 96 characters)                        |
| `--node`      | hostname     | identity of this machine across address changes: a knock from a new address replaces the old one; also the name a node secret is derived for (`[A-Za-z0-9._-]`) |
| `--interval`  | `2m`         | refresh period (1s to 24h); the server's recommendation is adopted unless this was given explicitly |
| `--follow-server-interval` | `true` | adopt the knock cadence the server recommends                                            |
| `--ttl`       | `0`          | ask for presence no longer than this, at most `24h` (`0`: the server's default)                  |
| `--prefix4`   | `0`          | ask to lease this IPv4 prefix length rather than one address (`0`: one address; the server may narrow it) |
| `--prefix6`   | `0`          | ask to lease this IPv6 prefix length, e.g. `64` where temporary addresses rotate                 |
| `--leave-on-exit` | `true`   | withdraw presence when told to stop (SIGTERM/SIGINT, which also cuts short a knock or backoff in progress), instead of leaving the address allowed until it expires |
| `--credential-file` | `""`   | read the credential from this file (mode 600); rewritten on an in-band rotation; written by `--enroll` |
| `--enroll`    | `""`         | Workers mode: redeem this one-time code into a key pair in `--credential-file`, then exit         |
| `--device`    | `""`         | Workers mode: enrolled Device ID; uses `OPENSESAME_DEVICE_SECRET`; incompatible with `--chamber` |
| `--family`    | `both`       | families to register: `both`, `4`, or `6`                                                        |
| `--source-ip` | `""`         | bind outgoing connections to these local source IP(s), comma-separated; ≤1 per family            |
| `--retries`   | `3`          | extra attempts, with backoff, after a failure that may pass (network, 5xx, 429); `0` tries once  |
| `--network-watch` | `true`   | knock at once on wake from sleep or a change of network addresses                                |
| `--verbose`   | `false`      | log successful registrations                                                                     |
| `--version`   |              | print version and exit                                                                           |

`--server` must be HTTPS, except a loopback host (`localhost`/`127.0.0.1`/`::1`)
may use plain HTTP for local testing. The client is silent on success and logs
to stderr only on failure, and when the address the server observed changes. A host without IPv6 says so once, then keeps asking
once an interval without further noise (set `--family 4` to stop asking), and
says when the family returns.

**Delivery.** A knock that fails for a reason that may pass is retried within
the same cycle rather than left for the next interval: a network error, a
timeout, a `5xx`, or `429` (which waits for `Retry-After`). Delays are 1, 2, 4,
8 and up to 15 seconds, each jittered to between half and all of itself, and no
wait runs past the moment the next interval is due. Every retry is a new
knock with its own nonce, because the server accepts each signature once. A `403`
is not retried. When the server says it saw no public address for the knock
(error `address`), the client says so; otherwise it says whether the clock or
the credential is the likelier cause by comparing the server's clock
(`X-OpenSesame-Time` on every reply) with its own, since the server answers
every credential failure alike.
A `426` names the protocol generation the server speaks and is not retried. The client also notices when the
machine wakes from sleep or its network addresses change (checked every five
seconds, no platform hooks needed) and knocks within a few seconds, over fresh connections, because
that is when the address on record is most likely wrong. Repeated failures are
logged on the first and then each doubling, and a recovery is logged once.

The client also tells the server how it is doing (see **Live status** in the
[Workers guide](workers/server/README.md#live-status)); the report is signed
with the rest of the knock, and the Go server shows it on `/status`.

**One client, several chambers.** A node that must be allowed on more than one
network lists them together — one process, one systemd unit, one secret per
chamber:

```sh
OPENSESAME_SECRET_CHAMBER_A=… OPENSESAME_SECRET_CHAMBER_B=… \
  opensesame-client --server https://register.example.com --chamber chamber-a,chamber-b --name example-device
```

Every chamber is knocked over every selected family in parallel, so one
unreachable chamber never delays another. You still need **separate instances per
NIC** (each pins a different `--source-ip`) — chambers multiply within an
instance, NICs across them.

### Multi-homed client (pinning to a NIC)

On a host with two NICs on two ISPs, run **one client process per NIC** so each
registers that NIC's public egress IP. `--source-ip` binds the process's
outgoing connections to a NIC's **local** address — often a private LAN address
behind NAT. The address that actually gets allowlisted is the public IP the
upstream router NATs it to.

```sh
opensesame-client --server https://register.example.com --chamber chamber-a \
  --name example-device --source-ip 192.168.1.21     # NIC toward ISP1 → registers its public IP
opensesame-client --server https://register.example.com --chamber chamber-b \
  --name example-device --source-ip 192.168.1.29     # NIC toward ISP2 → registers its public IP
```

Comma-separate a v4 and a v6 local address to pin both families through one NIC;
a single v4 address limits that process to IPv4.

**Does binding the source actually steer to the right uplink?** Two cases:

- **A shared router does source-based routing** (common dual-WAN CPE): binding
  the source address is enough — the router selects the ISP by source IP, and no
  host routing config is needed. Verify with curl (`--interface` accepts a source
  IP):

  ```sh
  curl --interface 192.168.1.21 -s https://cloudflare.com/cdn-cgi/trace | grep ^ip=
  curl --interface 192.168.1.29 -s https://cloudflare.com/cdn-cgi/trace | grep ^ip=
  ```

  Two different public IPs → you're in this case; `--source-ip` is all you need.

- **The NICs are separate egress paths and the host must choose the NIC:** add
  host **policy routing** so each source leaves via its NIC (otherwise the kernel
  can emit NIC1's source out NIC2, which the ISP drops via uRPF):

  ```sh
  ip rule add from 192.168.1.21 lookup isp1
  ip route add default via <isp1-gw> dev nic1 table isp1
  ip rule add from 192.168.1.29 lookup isp2
  ip route add default via <isp2-gw> dev nic2 table isp2
  ```

Each process picks its `--chamber` per the server uplink that path reaches — an
axis independent of which client NIC you bind. A per-instance systemd template
(`opensesame-client@isp1` / `@isp2`) with one env file per NIC keeps the two
launches tidy.

## Deployment — Go server mode

OpenSesame Gatekeeper manages sets `opensesame4_<chamber>` (`ipv4_addr`) and
`opensesame6_<chamber>` (`ipv6_addr`) in table `inet <--table>` (default
`filter`), declared with `flags timeout`: every lease is a kernel timeout. Add
`interval` to let a set hold networks (needed when the server leases prefixes;
an address inside a leased network is left to the network's element, since the
kernel refuses overlapping intervals, and gets its own back if the network's
lease ends first), and declare `opensesame4p_<chamber>` / `opensesame6p_<chamber>`
(`ipv4_addr . inet_proto . inet_service` and `ipv6_addr . inet_proto . inet_service`,
`flags timeout`) to enforce the
port-scoped leases the Workers server's Policies can grant; without them such a
lease opens every port the rule covers and the gatekeeper says so once. **The
sets must live in the same table as the chain that references them** —
nftables named sets are table-scoped.

### Multi-ISP (multi-homed) host

The intended deployment: one host with several WAN uplinks, one **chamber per
uplink** (`chamber-a` = ISP A, `chamber-b` = ISP B). Each chamber has its own sets and
its own Gatekeeper instance, and each uplink's inbound chain is gated by that
chamber's sets — **per interface**, so a client allowed for one uplink cannot
enter via another. Declare the (empty) sets in your static ruleset so the
referencing rules load, and let the Gatekeepers populate them:

```nft
table inet filter {
    set opensesame4_chamber-a { type ipv4_addr; flags timeout; }
    set opensesame6_chamber-a { type ipv6_addr; flags interval, timeout; }
    set opensesame4_chamber-b { type ipv4_addr; flags timeout; }
    set opensesame6_chamber-b { type ipv6_addr; flags interval, timeout; }

    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        iif "lo" accept
        # ISP A uplink (interface wan0) → chamber chamber-a; use your own WAN ifnames
        iifname "wan0" tcp dport 22 ip  saddr @opensesame4_chamber-a accept
        iifname "wan0" tcp dport 22 ip6 saddr @opensesame6_chamber-a accept
        # ISP B uplink (interface wan1) → chamber chamber-b
        iifname "wan1" tcp dport 22 ip  saddr @opensesame4_chamber-b accept
        iifname "wan1" tcp dport 22 ip6 saddr @opensesame6_chamber-b accept
    }
}
```

These sets are managed by the **gatekeeper** running on that host, not by the
server. Nothing creates them for you: declare them in your ruleset as above (the
referencing rule needs them at load time regardless). The gatekeeper verifies at
startup that both of its `opensesame{4,6}_<chamber>` sets exist with
`flags timeout`, notices whether they take intervals and whether the port sets
are there, and exits with a clear error if a required set is missing, so a
wrong declaration is caught immediately.

**Restarts do not evict clients.** The server restores its allowlists from
`--state-file`, and a gatekeeper never writes the sets until it has a valid list
from the server — so restarting either component leaves live clients connected. If
a `flush ruleset` reload empties the sets, the gatekeeper refills them on its
next cycle.

Run **one gatekeeper per chamber per host**. Never run two for the same chamber
and the same sets: each reconciles a delta against its own view, so they would
continuously evict each other's clients. (Multi-WAN return routing — replies
leaving via the uplink they arrived on — is a host routing concern, out of scope
here.)

### cloudflared

The tunnel only carries **registration** traffic to the server. Gatekeepers reach
the server themselves, and the protected services are reached directly, so a single
ingress rule is enough — the server's mux dispatches `/chamber-a` and `/chamber-b`:

```yaml
ingress:
  - hostname: register.example.com
    service: http://127.0.0.1:8080
  - service: http_status:404
```

Clients use `--server https://register.example.com --chamber chamber-a` (or `chamber-b`).
Gatekeepers can use the same URL, which gives them HTTPS for free.

Note this form also exposes `/status` and `/<chamber>/allowlist` through the
tunnel — which is exactly why both require their own credentials.

### systemd — OpenSesame Server

```ini
# /etc/systemd/system/opensesame-server.service
[Unit]
Description=OpenSesame server
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/opensesame/server.env
ExecStart=/usr/local/bin/opensesame-server \
  --listen 127.0.0.1:8080 --expiry 15m --state-file /var/lib/opensesame/state.json \
  --rotate-every 720h
Restart=on-failure
RestartSec=5s
StateDirectory=opensesame
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

The server needs no privileges at all — no `CAP_NET_ADMIN`, no root — so
`DynamicUser=yes` and `ProtectSystem=strict` are safe. `StateDirectory=opensesame`
gives it a writable `/var/lib/opensesame` for the state file.

### systemd — gatekeeper

A gatekeeper enforces exactly one chamber, and a gating host normally _is_ one
chamber's enforcement point — so this is a plain unit, not a template:

```ini
# /etc/systemd/system/opensesame-gatekeeper.service
[Unit]
Description=OpenSesame gatekeeper
After=network-online.target nftables.service
Wants=network-online.target

[Service]
EnvironmentFile=/etc/opensesame/gatekeeper.env
ExecStart=/usr/local/bin/opensesame-gatekeeper --server ${HUB} --chamber ${CHAMBER}
Restart=always
RestartSec=5s
AmbientCapabilities=CAP_NET_ADMIN
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

```sh
# /etc/opensesame/gatekeeper.env   (chmod 600)
HUB=https://register.example.com
CHAMBER=chamber-a
OPENSESAME_AGENT_SECRET=…          # this chamber's agent secret
OPENSESAME_SERVER_KEY=ed25519:…    # from `opensesame-server --derive`
```

```sh
sudo systemctl enable --now opensesame-gatekeeper
```

Because the host serves a single chamber, the plain `OPENSESAME_AGENT_SECRET` is
enough — the per-chamber variant only earns its keep where one process sees
several chambers, i.e. on the server.

`CAP_NET_ADMIN` is what lets it change nftables sets over netlink; unlike the
server, this is the one component that needs it.

**If a host really does gate two chambers** (e.g. a single dual-homed box with an
uplink per chamber), run one gatekeeper per chamber — never one process for both,
and never two for the same chamber. That is when a templated
`opensesame-gatekeeper@.service` with `--chamber %i` and a
`gatekeeper-%i.env` per chamber is worth it.

### systemd — client

```ini
# /etc/systemd/system/opensesame-client.service
[Unit]
Description=OpenSesame client
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/opensesame/client.env
ExecStart=/usr/local/bin/opensesame-client --server https://register.example.com --chamber chamber-a --name example-device
Restart=on-failure
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

```sh
# /etc/opensesame/client.env   (chmod 600)
OPENSESAME_SECRET=…                # this chamber's client secret, or this machine's node secret
```

Keep the secret in a root-only environment file rather than an `Environment=`
line: unit files are world-readable and `systemctl show` prints them. The
knock cadence follows the server's `--client-interval` unless `--interval` is
given. `scripts/install-client.sh` passes `--interval` only when it is given
one, and writes an equivalent unit and environment
file for you, for a Workers-mode Device (`--device`) or a Go-server chamber
(`--chamber`, with `--node` naming the machine the secret was derived for):

```sh
# Linux/systemd: paste the secret from `opensesame-server --derive chamber-a --node laptop`
# at the hidden prompt. macOS/launchd: the same command without sudo.
sudo bash scripts/install-client.sh \
  --server https://register.example.com --chamber chamber-a --node laptop \
  --binary ./bin/opensesame-client
```

`--node` defaults to the hostname and is written into the service, so the
name the secret was derived for is the name the client knocks as. The
installer only takes a plain hex secret in this mode: enrollment codes and
key pairs are Workers features.

## Telegram notifications — Go server mode (optional)

The server can post to a Telegram group when a node's access **activates** (its
first address is admitted) or **expires** (its last address is swept after a
sustained loss of heartbeat):

- activated → `[<name>]的芝麻密令已激活`
- expired → `[<name>]的芝麻密令已失效`

`<name>` is the node's `--name` (falling back to its IP if unset). Notifications
are **node-level**: a dual-stack node produces one message, not one per family,
because activation/expiry track the node label, not individual addresses.

Enable it by providing both a bot token and a group chat_id; if either is
missing the feature is silently disabled.

```sh
export OPENSESAME_TELEGRAM_TOKEN="123456:ABC-your-bot-token"
opensesame-server --telegram-chat-id -1001234567890 ...
# chat_id may also come from OPENSESAME_TELEGRAM_CHAT_ID
```

Clients set their display name:

```sh
opensesame-client --server https://register.example.com --chamber chamber-a --name example-device
```

Notes:

- The name is a **display label** — it is signed with the rest of the knock, so
  it cannot be altered in transit, but any client holding the chamber secret can
  present any name.
- The server needs outbound HTTPS to `api.telegram.org`. Where that is blocked,
  set `HTTPS_PROXY` — the notifier's HTTP client honours it.
- On restart, currently-active nodes re-announce as they refresh; sends that
  exceed the internal queue are dropped with a log line rather than blocking.

## Security notes — Go server mode

- **The master secret is the whole system.** It lives only on the server; anyone
  holding it can mint credentials for every chamber. Clients and gatekeepers get
  derived per-chamber secrets and never see it.
- **Keep the server reachable only through the tunnel.** `CF-Connecting-IP` is
  trustworthy only because nothing else can reach the listener. `--trusted-proxy`
  backs that up by refusing the header from any other connection, but it is a
  second line, not a substitute: a listener exposed to the internet while
  `--client-ip-header` is set should be treated as a misconfiguration.
- **A knock, a leave and a fetch are single-use.** Each carries a nonce inside
  its signature and the server accepts a signature once, remembering it in the
  state file, so a captured body cannot be posted again from another address
  and a captured fetch does not disclose the chamber's addresses. Every field of
  a knock is covered by its signature. Clients, gatekeepers and server must be
  upgraded together: a request from another protocol generation is refused with
  `426` and the generations the server speaks.
- **Rotate with `"revoke": true` after a leak**, and treat a restored backup of the
  state file with care: it also restores the older epochs, which re-enables
  credentials that had been retired.
- **Rotate routinely with `--rotate-every`.** A chamber secret is on every
  machine in the chamber, and a copy that leaks quietly is otherwise valid until
  someone notices. In-band pickup makes a plain rotation free for peers that run
  with `--credential-file`, so a thirty-day cadence bounds the life of an
  unnoticed leak at little cost.
- **Give each machine its own credential and run with `--require-node`.** A
  node secret knocks as one node only, so a leaked one is revoked alone, at
  once, with `/<chamber>/revoke`, and nobody else is re-keyed. With the
  chamber-wide secret refused, a client cannot claim another node's name or
  evict its address either.
- **Client and agent key spaces are separate.** A client credential cannot read
  an allowlist; an agent credential cannot register. Neither derives from the
  other.
- **The allowlist is authenticated in both directions.** The gatekeeper signs its
  request with the chamber's agent credential, and the server signs its reply
  with that credential and with its own key; the reply is bound to a fresh nonce
  from the request. An unsigned, altered or replayed list is discarded and the
  current sets stay as they are, so an on-path attacker cannot hand the one
  privileged component an address of their choosing, nor bring a removed one
  back — including on the LAN, where the server may be plain HTTP. Give each
  gatekeeper `--server-key` so one leaked agent secret cannot forge lists for the
  others.
- **Every lease is a kernel timeout.** Nothing the server publishes outlives
  120 seconds without being refreshed, so an unreachable server, a stopped
  gatekeeper or a restored backup cannot keep an address allowed.
- **Guard the read endpoints.** `/status` and `/<chamber>/allowlist` both
  disclose client IPs and are reachable through the tunnel; each needs its own
  credential, and `/status` is disabled without `OPENSESAME_STATUS_TOKEN`.
- **Protect the state file.** It holds every client IP, node name, epoch and
  the memory of accepted signatures — `chmod 600`; `StateDirectory=` already
  restricts it.
- **Only the gatekeeper is privileged.** It needs `CAP_NET_ADMIN` to drive
  nftables over netlink; the server and client need neither, and no `nft`
  binary is involved.
- **Egress consistency.** The allowlisted address is the client's egress toward
  the server over HTTPS. When the client later connects directly to the protected
  service, that egress must be the same IP — usually true behind a single NAT,
  but CGNAT or multi-homed egress can differ.

## License

MIT © 2026 Kenny. See [LICENSE](LICENSE).
