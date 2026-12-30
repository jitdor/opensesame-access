# OpenSesame wire protocol, generation 2

This is the contract between the Go client, the Go gatekeeper and either
server (the Go server in `server/`, the Workers policy server in
`workers/server/`). Every agent request announces the generation it speaks in
`X-OpenSesame-Protocol: 2`; a server answers any other generation with `426`
and the generations it supports, before it looks at a credential.

Every reply carries `X-OpenSesame-Protocol` and `X-OpenSesame-Time` (the
server's clock, Unix seconds), and every refusal is JSON:

```json
{"error": "invalid_credentials", "message": "…", "server_time": 1791470110}
```

Codes: `protocol_version` (with `supported`), `invalid_credentials`,
`bad_request`, `address`, `not_found`, and `rate_limited` (HTTP 429, with
`Retry-After`; Workers server only). Every credential failure uses the same
code and message, so a replay cannot be told from a forgery, an unknown
identifier from a wrong secret, or a retired epoch from a mistyped one.

## Credentials

A credential is either a **shared secret** (hex) used with HMAC-SHA256 on both
sides, or an **Ed25519 key pair** written `ed25519:<64 hex>`: the peer holds
the seed, the server holds only the public key. The same string form is read
everywhere a credential is given (environment, `--credential-file`, Portal),
so moving from one kind to the other needs no new flag.

A signature is made over the current minute and a message:
`"<unix seconds / 60>:<message>"`. HMAC signatures are 64 hex characters;
key signatures 128. A verifier accepts the current minute and the one on
either side. Nothing transmits the timestamp.

The Go server derives its credentials from one master:

```
client secret = HMAC(master, "client:<chamber>:<epoch>")
agent secret  = HMAC(master, "agent:<chamber>:<epoch>")
node secret   = HMAC(master, "node:<chamber>:<node>:<epoch>:<generation>")
signing seed  = HMAC(master, "signing-key")        -> the server's Ed25519 key
```

A node secret is one machine's client credential, derived for its `node`
name (`[A-Za-z0-9._-]{1,64}`). Its generation starts at 0 and moves on when
the node is revoked, so the secret it held derives for nothing the server
still tries.

The Workers server enrols each Device and Gatekeeper with its own credential
and generates its signing key on first use. Either server's public key is
shown by `--derive` / the rotate reply (Go) or in the Portal and
`GET /admin/api/server-key` (Workers).

## Scopes and labels

Messages name whose credential they are under (the **scope**) and which
exchange they belong to (the **label**), so a signature made for one can never
be presented as another:

| scope                 | who                                   |
| --------------------- | ------------------------------------- |
| `chamber:<name>`      | Go server: a chamber's client/agent   |
| `device:<id>`         | Workers: a Device                     |
| `gatekeeper:<id>`     | Workers: a Gatekeeper                 |

## Knock

`POST <server>/<chamber>` (Go) or `POST <server>/v1/devices/<id>/knock`
(Workers). Body:

```json
{
  "nonce": "<16 random bytes, hex>",
  "node": "laptop",            // identity across address changes (optional)
  "name": "Laptop",            // display label (optional)
  "epoch": 2,                  // Go: which credential generation signed this (optional)
  "ttl": 300,                  // ask for presence no longer than this, seconds (optional)
  "prefix": 64,                // ask to lease a network rather than one address (optional)
  "health": {"interval": 120, "failures": 0, "attempts": 1, "reason": "timeout"}
}
```

Header `X-OpenSesame-Auth` is the signature over
`knock:<scope>:<family>:<sha256 hex of the exact body bytes>`, where `family`
is `4` or `6` for the address the server observed. **Every field in the body
is therefore signed**, and a field added later is covered without another
change. The server accepts each signature once (the Go server persists that
memory in its state file; the Workers server in its database), so a captured
knock cannot be posted again from another address.

The server learns the address from the trusted proxy header; the client never
sends it. `node` makes a knock from a new address replace the node's previous
one for that family, so a machine that moved networks does not leave its old
address allowed until it expires. On the Go server `node` also names the
credential: a knock or leave naming a node is verified under that node's
secret first, at its current generation, and then under the chamber-wide
client secret unless the server was started with `--require-node`. A node
secret therefore knocks as its own node and as nothing else; the chamber-wide
secret claims any node. `ttl` is capped at the server's presence
lifetime; `prefix` is narrowed to the server's floor (`--min-prefix4/6` or
`MIN_PREFIX4/6`, both "one address" by default). `health` is diagnostics for
the Portal and decides nothing.

Reply:

```json
{
  "ok": true, "protocol": 2,
  "address": "203.0.113.5", "family": "4", "prefix": 32,
  "presence_expires_at": 1791470729,
  "interval": 120,                     // the cadence the server recommends
  "chambers": ["chamber-a"],           // Workers: what this presence opens
  "rotation": {"epoch": 2, "secret": "<wrapped>"}   // Go: see Rotation
}
```

The client logs when `address` changes, adopts `interval` unless `--interval`
was given explicitly, and adopts a `rotation`.

## Leave

`POST <server>/<chamber>/leave` or `POST <server>/v1/devices/<id>/leave`,
body `{"nonce": "…", "node": "…"}`, signed over
`leave:<scope>:<family>:<body hash>`. It withdraws the observed address at
once. The client sends one per target and family when it is told to stop.

## Fetch (gatekeeper)

`GET <server>/<chamber>/allowlist?version=N&wait=W` or
`GET <server>/v1/gatekeepers/<id>/allowlist?version=N&wait=W`, with headers:

| header                      | meaning                                                   |
| --------------------------- | --------------------------------------------------------- |
| `X-OpenSesame-Nonce`        | 16 random bytes, hex, fresh per fetch                     |
| `X-OpenSesame-Applied`      | Unix seconds of the last successful application, `0` at first |
| `X-OpenSesame-Applied-Hash` | the `fingerprint` of the list last applied, or empty      |
| `X-OpenSesame-Auth`         | signature over `fetch:<scope>:<nonce>:<N>:<W>:<applied>:<hash>` |

Everything the request says is signed, and the signature is accepted once: a
captured fetch is not a bearer token that discloses a chamber's addresses for
the rest of its window, and what a gatekeeper reports about itself cannot be
altered in transit.

`version` is the Go server's list version the gatekeeper holds (`0` for none;
the Workers server has no version). `wait` (at most 60) lets the server hold
the request until the list changes: the Go server holds while `version` is
current; the Workers server, in Durable Object mode, holds while the chamber's
fingerprint equals `X-OpenSesame-Applied-Hash`. In D1 mode nothing can wake a
held fetch, so it is answered at once.

Reply body:

```json
{
  "protocol": 2, "chamber": "chamber-a",
  "version": 7,                        // Go only
  "issued_at": 1791470729,
  "lease_until": 1791470849,           // now + 120: the bound on every deadline
  "fingerprint": "<sha256 hex>",
  "entries": [
    {"ip": "203.0.113.5", "prefix": 32, "expires_at": 1791470849},
    {"ip": "2001:db8:1:2::", "prefix": 64, "expires_at": 1791470800},
    {"ip": "198.51.100.7", "prefix": 32, "ports": ["tcp/22", "udp/51820"], "expires_at": 1791470849}
  ],
  "delta": {"since": 5, "removed": ["203.0.113.9"]},    // Go, optional
  "rotation": {"epoch": 2, "secret": "<wrapped>"}       // Go, optional
}
```

Headers: `X-OpenSesame-Sig` is the HMAC under the gatekeeper's shared secret
(absent when the gatekeeper holds a key pair) and `X-OpenSesame-Server-Sig`
the Ed25519 signature under the server's key, both over
`<scope>:allowlist:<nonce>:<sha256 hex of the exact body bytes>` in the
current minute. A gatekeeper given the server's public key (`--server-key` or
`OPENSESAME_SERVER_KEY`) requires the server signature; one with a key pair
has no other way to check a reply. Binding the nonce is what makes a reply
answer this request: a reply captured while an address was listed does not
verify once it is gone.

**Leases.** Every entry is an address (or a network, when `prefix` is shorter
than the address length) with the moment it must stop being allowed, never
more than 120 seconds ahead, so a gatekeeper that stops hearing from its
server stops allowing every address within that bound: the kernel timeout does
it. `ports`, when present, limits the entry to those services; when absent
the entry covers every port the referencing rule covers. The Workers server
emits one entry per address and port set, so grants that open different
services expire on their own: a `tcp/22` pass ending in a minute and a
`tcp/443` pass ending in ten are two entries, and an all-ports grant is a
third, each with its own deadline.

**Fingerprint.** `sha256` over the sorted lease keys joined by newlines, where
a key is `<ip>/<prefix>` plus `|<ports sorted, comma-joined>` when
port-scoped. It ignores deadlines, so refreshing a lease does not change it.

**Delta.** When `version` names a version the Go server still remembers
(the last 32), `entries` holds the leases added since, plus every retained
lease whose own deadline is sooner than `lease_until` (a short `ttl`, say),
`removed` names the addresses gone, and every other lease the gatekeeper holds
is extended to `lease_until`. A lease left out of a delta is therefore always
one whose deadline is the bound, so extending it never outlives its presence.
A gatekeeper whose result does not match `fingerprint` asks for the whole list
next time.

## Enrollment (Workers)

An administrator issues a one-time code (`POST /admin/api/<devices|gatekeepers>/<id>/enrollment`,
valid 15 minutes). On the machine, `opensesame-client --enroll <code>
--credential-file <path>` (or the gatekeeper's `--enroll`) generates an
Ed25519 key pair and posts `POST /v1/<devices|gatekeepers>/<id>/enroll` with
`{"code": "…", "public_key": "ed25519:…"}`. The server binds the public key,
spends the code, retires the previous credential, and answers
`{"ok": true, "server_key": "ed25519:…"}`, which the gatekeeper keeps beside
its key. No secret ever travels to the machine. A wrong or expired code is
refused like a bad credential.

## Rotation (Go)

`POST /<chamber>/rotate` is authenticated with the master itself and bumps
the chamber's epoch. Body:

```json
{"nonce": "<16 random bytes, hex>", "revoke": false}
```

`X-OpenSesame-Auth` is the master's HMAC over
`rotate:chamber:<name>:<sha256 hex of the exact body bytes>` in the current
minute, and the request announces its protocol generation like any other. The
server accepts each signature once and persists that memory with the rest of
the replay memory, so a captured rotation cannot be posted again inside its
window; and because `revoke` is in the signed body, a captured plain rotation
cannot be turned into a revoking one. The reply carries the new epoch, the
client and agent secrets derived for it, `previous_epoch_valid` and
`server_key`.

After a plain rotation the previous epoch keeps working, and every knock or
fetch a peer makes under it is answered with `rotation`: the current epoch's
secret sealed with AES-256-GCM under a key derived from the secret the peer
holds (`HMAC(current, "wrap:<purpose>:<chamber>:<epoch>")`). The peer switches
in memory and rewrites its `--credential-file` when it has one. This is for
planned rotations only: a leaked secret unwraps the next one just as well,
which is why `"revoke": true` advances two epochs and sends nothing.

The Go server may also rotate on its own schedule (`--rotate-every`). On the
wire that is an ordinary plain rotation: a peer sees `rotation` in its next
reply and nothing else changes. The server holds a routine rotation back while
any request still verifies under the previous epoch, since the peer making it
has not adopted the current secret and one more rotation would lock it out.

## Revoke (Go)

`POST /<chamber>/revoke` retires one node's credential. Body:

```json
{"nonce": "<16 random bytes, hex>", "node": "laptop"}
```

`X-OpenSesame-Auth` is the master's HMAC over
`revoke:chamber:<name>:<sha256 hex of the exact body bytes>` in the current
minute, accepted once like a rotation. The server moves the node's
generation on, withdraws every address the node had registered, and answers
with the node's secret at the new generation:

```json
{"chamber": "chamber-a", "node": "laptop", "generation": 1, "epoch": 1,
 "client_secret": "…", "evicted": 2}
```

No epoch moves and no other peer is affected. A node still holding the
chamber-wide client secret is only kept out where the server refuses that
secret (`--require-node`).

## nftables

The gatekeeper manages, in table `inet <--table>`:

```
opensesame4_<chamber>   ipv4_addr                               flags timeout[, interval]
opensesame6_<chamber>   ipv6_addr                               flags timeout[, interval]
opensesame4p_<chamber>  ipv4_addr . inet_proto . inet_service   flags timeout   (optional)
opensesame6p_<chamber>  ipv6_addr . inet_proto . inet_service   flags timeout   (optional)
```

`flags timeout` is required: every lease is a kernel timeout. `flags
interval` lets the set hold networks (needed for `prefix` leases; without it
such a lease is not installed and a warning says so). The port sets are
optional: with them a port-scoped lease becomes one element per port; without
them it is installed as a plain address and a warning says the ports are not
enforced. Match them like `tcp dport 22 ip saddr . ip protocol . tcp dport
@opensesame4p_chamber-a accept`, or more simply with a concatenation of the
packet's own fields: `ip saddr . meta l4proto . th dport @opensesame4p_chamber-a accept`.
