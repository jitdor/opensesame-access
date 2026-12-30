# OpenSesame Server on Cloudflare Workers

The policy implementation of OpenSesame Server: individually enrolled Devices
and Gatekeepers, Users, Chambers, Policies with schedules and temporary passes,
and an Admin Portal behind Telegram QR login through an auth hub. The Go hub in the repository root
remains available; both servers use the Go client and gatekeeper binaries from
this repository, selected by a flag.

## How it works

Five things are managed: **User**, **Device**, **Chamber**, **Policy** and
**Gatekeeper**. A Device belongs to a User and knocks with its own credential; a
Gatekeeper belongs to a Chamber and fetches with its own credential; a Policy
names Users or Devices and the Chambers they may enter, optionally on a weekly
schedule in a timezone and optionally between two timestamps (a 24-hour pass is
a Policy that expires tomorrow).

Nothing is published ahead of time. When a Gatekeeper fetches, the server
evaluates its Chamber right then and answers with **leases**: each authorised
address (or network) with the moment it must stop being allowed, bounded to 120
seconds ahead, and the services it is limited to when every granting Policy
names some. The Gatekeeper installs them as nftables elements with kernel
timeouts. In Durable Object mode the server holds a fetch for up to the
Gatekeeper's `--wait` while nothing has changed and wakes it the moment a knock,
a leave or an administrative change lands, so:

- a revocation or a new Device reaches every Gatekeeper within moments, and
  even an offline Gatekeeper's host stops allowing the address within 120
  seconds;
- a schedule boundary or pass expiry is a deadline already sitting in the
  kernel, needing no alarm, no wake-up and no further request;
- there is no version counter or acknowledgement to keep in step: a fetch names
  the fingerprint of the list it holds, and is held while that is still the
  list.

In D1 mode many isolates serve requests and nothing can wake a held fetch, so
every fetch is answered at once and Gatekeepers poll on their own `--poll`.

Each Gatekeeper fetch also carries the time it last applied a list and which
list that was, so the Portal can show enforcement lagging behind fetches on a
particular host, or a host holding a list that is not the chamber's current one.
The wire protocol is specified in [PROTOCOL.md](../../PROTOCOL.md).

## Storage

State lives in SQLite either way; `STORAGE` in `wrangler.jsonc` picks where:

| `STORAGE`                  | state lives in                                                      | use when                                                                             |
| -------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `durable-object` (default) | the `Environment` Durable Object's own SQLite; nothing to provision | a household or a team: one object serialises every write and reads stay local        |
| `d1`                       | a D1 database bound as `DB`; the Worker talks to it directly        | many Gatekeepers or Devices, or when you want to query and back up the data yourself |

Both modes run the same code against the same schema (`src/schema.sql`). The
Durable Object applies it on first start. For D1:

```sh
wrangler d1 create opensesame
wrangler d1 execute opensesame --remote --file=src/schema.sql
# then in wrangler.jsonc: set STORAGE to "d1" and uncomment d1_databases with the id
```

Administrative edits are optimistic: every write carries the revision the
administrator last saw and fails with `409` if someone else changed anything in
between, atomically in both modes. Referential integrity is the database's:
a Device needs an existing User, a Gatekeeper an existing Chamber, a Policy
existing subjects and Chambers, and a record still referenced cannot be deleted.
Audit history keeps the last 100 administrative changes.

## Development

Requires Node 22.16+ and Go 1.24+ for the agents.

```sh
cd workers/server
npm ci
npm run typecheck
npm test                 # policy engine + full server suite, in both storage modes
npm run dev              # local server with the admin bypass, portal at the reported URL
```

The `local` environment enables an admin bypass **only on loopback hostnames**;
it never applies on a deployed hostname. Local Device knocks still need a public
observed address, which the dev server does not supply (it reports the loopback
peer), so exercise knocks through the test suite. Never expose the dev server to
untrusted traffic.

## Deploy from this GitHub repository

In Cloudflare Workers Builds, connect this repository and set:

| Setting           | Value               |
| ----------------- | ------------------- |
| Root directory    | `workers/server`    |
| Production branch | `main`              |
| Build command     | `npm run typecheck` |
| Deploy command    | `npm run deploy`    |
| Build watch paths | `workers/server/**` |

The build settings have two configurations, **Production** and **Previews
Base**; pull request branches build with the second, whose deploy step is
`npx wrangler preview`. A Preview inherits nothing from the top-level
configuration, so `wrangler.jsonc` carries a `previews` block that restates
the variables, the Durable Object bindings and a rate limiter of its own;
secrets are not in the file, so a Preview has no sign-in unless `HUB_KEY` and
the other settings are added with `wrangler preview secret` (and the Preview's
address is registered with the hub). Set the root directory to
`workers/server` in both, and the watch path in its own field: a root
directory of `workers/server/**` fails every preview build at once with "root
directory not found". Preview builds appear under the preview environment,
selected with the environment switcher at the top of the Worker's page, not in
the production build history.

Commit `package-lock.json`. The `telegram-qr-signin` dependency follows that
library's `main`: `build.command` in `wrangler.jsonc` updates it before every
deploy, so sign-in fixes arrive with the next build and no commit here. CI tests
the commit in the lockfile, which is not necessarily the one a deploy picks up;
run `npm update telegram-qr-signin && npm test` now and then and commit the
lockfile to keep them close. The GitHub
Actions workflow runs the Go and Workers checks; it does not deploy. Changes to
the Go agents are deployed to their hosts separately.

### Your own deployment from this repository

`wrangler.jsonc` is deliberately generic: no account ID, no routes, no
database IDs, and the test suite runs against it as it is. A production
Worker deployed from the connected repository keeps everything specific to it
outside the file:

- **Secrets** (`wrangler secret put`, or the dashboard) are never in the
  configuration and survive every deploy.
- **Variables** such as `HUB_URL`, `TELEGRAM_BOT_USERNAME`, `TELEGRAM_ADMIN_IDS`,
  `STORAGE`, `KNOCK_INTERVAL` and `MIN_PREFIX6` can be set in the dashboard.
  The configuration sets `keep_vars`, so a deploy adds the variables it lists
  and leaves the dashboard's others in place; a variable the file also lists
  takes the file's value, so set the ones you change only in the dashboard or
  through the overrides below.
- **Custom domains and routes** added in the dashboard are kept by a deploy
  that lists none.
- **Bindings that need an account-specific ID**, such as a D1 database, and
  anything else you want different from the repository (the Worker's name,
  routes, a variable the file sets) go in a `WRANGLER_OVERRIDES` build
  variable: a JSON object whose top-level keys replace the file's (`vars` is
  merged key by key; `null` removes a key). In the Workers Builds settings set
  the deploy command to `npm run deploy:custom`, which writes the merged
  configuration to the ignored `wrangler.deploy.jsonc` and deploys that.

```json
{
  "vars": { "STORAGE": "d1" },
  "d1_databases": [
    { "binding": "DB", "database_name": "opensesame", "database_id": "<id>" }
  ],
  "routes": [{ "pattern": "gate.example.com", "custom_domain": true }]
}
```

The Worker's name in the merged configuration must be the name of the
service the Workers Builds project is attached to (`opensesame-server` unless
you override it), or the build deploys a different Worker. Nothing here
affects CI: it runs `npm run typecheck` and `npm test` against the committed
file alone.

## Administrator sign-in: the auth hub

The Portal and its API sign administrators in through an auth hub built on
[`jitdor/telegram-qr-signin`](https://github.com/jitdor/telegram-qr-signin) (its
`telegram-qr-signin/site` client, [integration guide](https://github.com/jitdor/telegram-qr-signin/blob/main/docs/integrating-a-site.md)).
This Worker holds no bot token and no login store: the hub starts and confirms
every sign-in, and answers "may this person come in" on every Portal request, so
revoking someone in the hub's console takes effect on their next request. If the
hub cannot be reached, nobody is signed out; they are asked to try again.

Register the Portal as a site in the hub console (`https://<hub>/admin`, **Add a
site**) with the address it is served from, and copy the key it shows once.
Then configure:

| Setting                   | Kind     | Purpose                                                                                    |
| ------------------------- | -------- | ------------------------------------------------------------------------------------------ |
| `HUB_URL`                 | Variable | The hub's API address, `https://auth.example.com/hub-api`                                  |
| `HUB_KEY`                 | Secret   | This site's key from the hub console, `tqk_<site>_<64 hex>`                                |
| `TELEGRAM_BOT_USERNAME`   | Variable | The **hub's** bot, without `@`: the QR opens a chat with it                                |
| `TELEGRAM_SESSION_SECRET` | Secret   | Dedicated random cookie-signing secret; the hub never sees it, and no other site shares it |
| `TELEGRAM_ADMIN_IDS`      | Variable | Optional. Comma-separated numeric Telegram IDs; when set, also required, on top of the hub |

Set secrets with `wrangler secret put NAME`; never commit them. Who may sign in is
the hub's decision (**People with access** for an invite-only site).
`TELEGRAM_ADMIN_IDS` is a second, local limit: if it is set, a person must be
admitted by the hub **and** be listed, so opening the site to more people in the
hub cannot by itself make them administrators of a firewall. Leave it unset to
leave the decision to the hub alone. Every address the Portal is served from
(the custom domain, and `workers.dev` if it is reachable) must be listed under
the site's **Site URLs** in the hub, or the hub refuses it. The bot's webhook
belongs to the hub; this Worker has none.

Sharing the Portal's address shows a preview card: link-preview crawlers
(Telegram, Slack, Discord and similar) are answered at `/` with a small public
page of Open Graph tags and `/og.png`, which says what OpenSesame is and nothing
about the deployment, and it costs the hub no sign-in. Everyone else gets the
sign-in page. Re-shoot the image from `scripts/og-card.html` (the command is in
its header); after changing it, ask Telegram's `@WebpageBot` to refresh its
cached preview.

"Add to Home screen" / "Install app" works while signed out: the sign-in page is
what a signed-out visitor's browser captures, so it carries OpenSesame's own
icons and a web app manifest (`src/icons.ts`; the library draws its own tab icon
only when the app supplies none). The manifest and the icons it names
(`/manifest.webmanifest`, `/icon-*.png`, `/apple-touch-icon.png`,
`/favicon.svg`) are public so the install does not meet the sign-in page. A
browser keeps the icon it installed with, so remove an old shortcut and add it
again after this changes.

Opening `/` shows a QR code; `/app.js`, `/monitor.js` and `/style.css` are
refused until signed in. An administrator the hub admits scans it and the
browser receives a Secure, HttpOnly, SameSite=Strict eight-hour cookie. `/admin`
redirects to `/`; `/auth/*` is the login lifecycle. Administrators are Telegram
identities and are unrelated to the managed Users who receive network access.
Management writes also require a same-origin `Origin` header. Put a rate limit on
`/auth/*` at the edge: each sign-in page costs the hub a few calls. The Device and Gatekeeper
endpoints are limited by the Worker itself, below.

Device and Gatekeeper endpoints authenticate with their own credentials — a
shared secret issued by the Portal, or an Ed25519 key pair the machine
generated itself and enrolled with a one-time code — and are never behind the
Portal login. Every request to them costs a database read before
its signature can be checked, and all of them pass through one object that
handles requests one at a time, so `wrangler.jsonc` binds a per-address limiter
(`AUTH_LIMIT`, 120 requests a minute; an IPv6 caller is limited by its /64) that answers `429` before a request reaches
that object. Size `limit` for the Devices behind one NAT address: at steady
state each Device sends one knock per address family per interval (a default
Device is about one request a minute), and after an outage every one of them
retries together, up to `families × (retries + 1)` requests each (eight with the
defaults) in the first half minute. Stay above that burst, or accept that the
excess is answered `429` with `Retry-After: 60` and those clients, which honour
it, finish recovering a minute later. Without the binding nothing is limited. Every credential failure — no
such Device or Gatekeeper, disabled, wrong signature, a knock already used —
returns the same `403 Invalid credentials`, so identifiers cannot be probed.

- `POST /v1/devices/<device-id>/knock`, `POST /v1/devices/<device-id>/leave`
- `GET /v1/gatekeepers/<gatekeeper-id>/allowlist`
- `POST /v1/devices/<id>/enroll`, `POST /v1/gatekeepers/<id>/enroll`
- `GET /healthz`

Three optional variables tune the protocol: `KNOCK_INTERVAL` (seconds, the
cadence recommended to every client in its knock reply; default 120),
`MIN_PREFIX4` and `MIN_PREFIX6` (the widest network a knock may lease; default
32 and 128, one address; `MIN_PREFIX6=64` lets a host whose IPv6 temporary
addresses rotate lease its whole /64, which needs `flags interval` on the
Gatekeepers' IPv6 sets).

## Enroll and grant access

**Guided enrollment** is the quickest route. On Overview, Devices or
Gatekeepers, choose **Guided enrollment** and the Portal walks through one
machine at a time:

- **Device:** pick or create its owner, name the Device, and optionally grant it
  access to all or selected Chambers. The grant is a Policy that names this
  Device alone, so it never widens what the owner's other Devices can reach. Its
  ID is `access-<device-id>-<random suffix>`, so it cannot collide with a Policy
  you made yourself or with another Device's; find it under Policies by its name
  “Access for <Device>”.
- **Gatekeeper:** pick or create its Chamber, then name the Gatekeeper.

<p align="center"><img src="../../docs/screenshots/wizard-device-review.png" width="560" alt="The review step of guided enrollment"></p>

A review step lists what will be created, and nothing is saved before you
confirm. The wizard sends one request (`POST /admin/api/enroll`) that writes the
user or Chamber, the Device or Gatekeeper and any Policy in a single atomic,
revision-checked commit, so a refusal part-way leaves nothing half-enrolled; the
audit history records one `POST enroll/device` or `POST enroll/gatekeeper`
entry. The last page shows the one-time credential, the install command for that
machine, and a **Check connection** button that reports the first knock or fetch.

<p align="center"><img src="../../docs/screenshots/wizard-device-done.png" width="560" alt="Enrollment complete: the credential, the installer command and a connection check"></p>

The repository README shows [every step of the wizard](../../README.md#guided-enrollment)
and [the Portal's pages](../../README.md#admin-portal).

**Enrollment codes** avoid copying a secret at all. **Enrollment code** on a
Device or Gatekeeper record issues a one-time code, valid for fifteen minutes;
on the machine, `opensesame-client --enroll <code> --credential-file <path>`
(or the installer's `--enroll-code`, or the gatekeeper's `--enroll`) generates
an Ed25519 key pair and posts only its public half. The previous credential
keeps working until the code is redeemed, then stops; the server stores the
public key alone, so a database that leaks hands out nothing a machine could be
impersonated with. Rotating the credential later issues a fresh shared secret.

The manual steps below do the same thing one record at a time.

In the Admin Portal:

1. Create an enabled User and an enabled Chamber.
2. Create a Device owned by that User. Save its one-time credential securely.
3. Create each Gatekeeper assigned to that Chamber. Each gets its own credential;
   several Gatekeepers can enforce the same Chamber.
4. Create an enabled Policy with User or Device subjects and target Chambers.
5. Start the client and gatekeepers, then watch Effective access and each
   Gatekeeper's last fetch and last applied times. Rotating a credential
   invalidates the old one at once; rotating a Device also clears its presence.

```sh
# the displayed Device credential, injected as OPENSESAME_DEVICE_SECRET
opensesame-client --server https://server.example.com \
  --device device-a --family 4 --interval 2m

# the displayed Gatekeeper credential, injected as OPENSESAME_GATEKEEPER_SECRET,
# and the server's public signing key from the Gatekeepers page
OPENSESAME_SERVER_KEY=ed25519:… opensesame-gatekeeper --server https://server.example.com \
  --gatekeeper gatekeeper-a --chamber chamber-a --table filter

# or, with an enrollment code from the record: the host makes its own key pair
opensesame-gatekeeper --server https://server.example.com --gatekeeper gatekeeper-a \
  --chamber chamber-a --enroll <code> --credential-file /etc/opensesame/gatekeeper.key
opensesame-gatekeeper --server https://server.example.com --gatekeeper gatekeeper-a \
  --chamber chamber-a --credential-file /etc/opensesame/gatekeeper.key
```

A Gatekeeper with a key pair verifies every list under the server's signing
key, which `--enroll` stores beside the key; one with a shared secret verifies
the HMAC, and also the server's signature when given `--server-key`.

`--device` replaces `--chamber` on the client: a Device knocks once per address
family and the server works out which Chambers that opens. `--chamber` on the
gatekeeper still names the local nftables sets; the server tells it which Chamber
its credential belongs to and the gatekeeper refuses a mismatch. Omitting
`--device` and `--gatekeeper` keeps the Go-hub behaviour.

### First-time Client installation

A Device credential is either a shared HMAC secret from the Portal or a key
pair the machine generated under an enrollment code; the client proves
possession by signing its knocks and never sends the secret. If a one-time
secret is lost, use **Rotate credential** on that Device and install the
replacement, or issue an **Enrollment code**; the old credential stops
authenticating at once.

[`scripts/install-client.sh`](../../scripts/install-client.sh) enrols one
Device on Linux (systemd) or macOS (launchd). (The same script installs a
Go-server chamber client with `--chamber`; see the main README.) Without
`--binary` it installs the latest GitHub release, downloaded over HTTPS and
verified against the release's `SHA256SUMS`, and prints the version it
resolved. `--binary` installs a Client you built with `make client` instead,
which is also how to install an older version.

```sh
# Linux/systemd: paste the Device secret at the hidden prompt.
sudo bash scripts/install-client.sh \
  --server https://server.example.com --device device-a \
  --binary ./bin/opensesame-client --family 4

# macOS/launchd: run as your login user, without sudo.
bash scripts/install-client.sh \
  --server https://server.example.com --device device-a \
  --binary ./bin/opensesame-client --family 4
```

`--family both` is the default. Without `--interval` the Client knocks at the
cadence the server recommends (`KNOCK_INTERVAL`); `--interval` fixes it
instead, in whole seconds or minutes below the ten-minute presence lifetime.
For automation,
`--secret-file PATH` reads the secret from a `chmod 600` file instead of the
prompt, and `--enroll-code CODE` redeems an enrollment code instead of taking a
secret at all; the installer never takes a secret as an argument or prints one.
`--no-start` configures without starting, and `--root /absolute/path` with
`--no-start` stages the files for packaging or tests without touching the
machine's services.

| Platform | Binary and configuration                                                                  | Autostart and diagnostics                                                                                                                                                 |
| -------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux    | `/usr/local/bin/opensesame-client`, `/etc/opensesame/client.env` (root-owned, mode `600`) | `opensesame-client.service`; `systemctl status opensesame-client` and `journalctl -u opensesame-client`                                                                   |
| macOS    | `~/Library/Application Support/OpenSesame/` (binary, private `client.env` and wrapper)    | `~/Library/LaunchAgents/com.opensesame.client.plist`; `launchctl print gui/$(id -u)/com.opensesame.client` and `~/Library/Application Support/OpenSesame/logs/client.log` |

The client knocks immediately, then on its interval; the Device then shows as
online in **Live status**. Presence alone grants nothing: the owning User, the
Device and the target Chamber must be enabled and a Policy must match. After
rotating a credential, rerun the installer with the same Device ID and the new
secret; it rewrites the configuration and restarts the service. The Linux
service runs as a dynamic unprivileged user; neither platform needs firewall
privileges for the client.

### How saved changes reach the agents

Policies stay on the server. Clients report presence; gatekeepers receive
computed leases, never policy rules. A gatekeeper fetches its Chamber's leases,
installs them as kernel timeouts and reports the time of its last successful
application on the next fetch. In Durable Object mode a fetch is held for up to
`--wait` (30 seconds) and woken by any change, so a saved change is live on
every gatekeeper within moments; in D1 mode the gatekeeper polls every
`--poll` (30 seconds), so it is live within one poll. Either way a revocation
holds on an unreachable host within the 120-second lease. New grants cannot reach a
disconnected gatekeeper; existing connections follow the host's
established-connection rules.

| Portal change                                                  | Automatically handled                                                    | Required local action                                                 |
| -------------------------------------------------------------- | ------------------------------------------------------------------------ | --------------------------------------------------------------------- |
| Policy subjects, targets, schedules or pass dates              | Next fetch evaluates the new rules against current presence              | None                                                                  |
| User/Device ownership or enabled state; Chamber enabled state  | Next fetch reflects it; a disabled Chamber leases nothing                | None                                                                  |
| Display names                                                  | Portal metadata                                                          | None                                                                  |
| Device or Gatekeeper credential rotation                       | Old credential refused at once; Device rotation clears presence          | Install the new secret and restart the agent                          |
| Enrollment code issued                                         | Nothing until the machine redeems it; then the old credential is refused | Run the agent with `--enroll` (or the installer with `--enroll-code`) |
| Policy ports                                                   | Next fetch carries port-scoped leases                                    | Declare the `opensesame4p_`/`6p_` sets and rules to enforce them      |
| Gatekeeper Chamber assignment                                  | The reply names the new Chamber; the gatekeeper refuses a mismatch       | Update local `--chamber` and prepare the corresponding sets and rules |
| Gatekeeper disabled                                            | Fetches refused; the host's leases run out within 120 seconds            | None to revoke; re-enable in the Portal to resume                     |
| Server URL, client interval/family/source IP, gatekeeper table | Local agent settings, not Portal fields                                  | Configure the agent locally and restart it                            |

The Portal does not deploy agents, install credentials remotely or push local
configuration. Enrolment is a one-time setup step on each machine.

### nftables for lease mode

Keep server, clients and gatekeepers on NTP: rolling signatures and absolute
deadlines both depend on the clock. The gatekeeper drives nftables over netlink
and needs `CAP_NET_ADMIN`; no `nft` binary is involved. Declare the sets with
`flags timeout` in the same table as the rules that reference them:

```nft
table inet filter {
    set opensesame4_chamber-a { type ipv4_addr; flags timeout; }
    set opensesame6_chamber-a { type ipv6_addr; flags interval, timeout; }
    # optional: port-scoped leases from Policies with ports
    set opensesame4p_chamber-a { type ipv4_addr . inet_proto . inet_service; flags timeout; }
    set opensesame6p_chamber-a { type ipv6_addr . inet_proto . inet_service; flags timeout; }

    # in your input chain, before its drop rule:
    # tcp dport { 22, 443 } ip  saddr @opensesame4_chamber-a accept
    # tcp dport { 22, 443 } ip6 saddr @opensesame6_chamber-a accept
    # ip  saddr . meta l4proto . th dport @opensesame4p_chamber-a accept
    # ip6 saddr . meta l4proto . th dport @opensesame6p_chamber-a accept
}
```

The gatekeeper checks for `flags timeout` at startup and refuses to run against
plain sets. `flags interval` lets a set hold the networks a `MIN_PREFIX`
deployment leases; the port sets are optional, and without them a port-scoped
lease opens every port the address rule covers (the gatekeeper says so once).
Each refresh is one netlink transaction that removes what is no longer leased
and re-adds what is, carrying each element's new timeout; nothing is ever
flushed, and the kernel removes expired elements on its own. Run one
gatekeeper per chamber's sets. Removing an element does not end connections
already accepted by an `established` rule.

## Policy semantics

- Disabled Users, Devices or Chambers grant no access. A disabled Gatekeeper
  cannot fetch; its host's existing leases run out within 120 seconds.
- Any enabled matching Policy grants access; there are no deny rules.
- Subjects are Users (all their enabled Devices) or single Devices. Targets are
  Chamber IDs or `"*"` for every current **and future** Chamber.
- A Policy may name `ports` (`tcp/22`, `udp/51820`). An address is limited to
  the union of the ports of its granting Policies; as soon as one of them names
  none, the address is open on every port the Gatekeeper's rules cover.
- `starts_at` / `expires_at` are absolute ISO timestamps. Schedules have weekdays
  (0 = Sunday), start and end times and an IANA timezone; windows are
  start-inclusive and end-exclusive, an overnight window belongs to the day it
  starts, and DST follows the timezone.
- Presence lasts ten minutes from the last knock (less when the knock asks for
  a shorter `ttl`), one address per family per Device, withdrawn at once by a
  leave. A knock may ask for a network rather than one address, narrowed to the
  deployment's `MIN_PREFIX`. An address is leased until the latest applicable
  deadline, bounded by presence expiry and by the 120-second lease; addresses
  shared by several Devices stay leased while any of them qualifies.
- IP access cannot tell apart users behind one NAT address. SSH and other
  service authentication remain in force.

`POST /admin/api/preview` with `{at, device_id?, policy?}` evaluates an unsaved
Policy, a future time, or a Device assumed to have fresh presence, without
changing anything.

## Live status

The Portal's **Live status** page polls `GET /admin/api/monitor` five seconds
after each response; there is no WebSocket. It shows every Gatekeeper with its
last fetch and last applied times, every Device with its presence, current
grants and the Policies behind them, and each Policy's daily window in its own
timezone. Search, a Chamber filter, a **Needs attention** toggle, expiry
countdowns and pause/resume are there for operational review; hidden tabs stop
polling and a failed request keeps the last snapshot with a warning. Polling
never touches the configuration editor or its revision.

![Live status: fleet sync, client presence and policy windows](../../docs/screenshots/live-status.png)

Each Device card also shows how it is knocking. The client reports, inside the
signed knock body, how often it means to knock, how many whole cycles failed
since its last success, how many attempts this one took and why the last
failure happened (`timeout`, `network`, `no-route`, `rate-limited`,
`server-error`, `refused`, `clock-skew`). Nothing about access reads it; it is
there for diagnosis. A Device is **overdue** when its newest
knock is older than three of its own intervals (never less than three minutes),
which is before its ten-minute presence lapses, so the warning arrives while
the Device still has access. It is **degraded** while it knocks but only after
failed cycles. A Device that has never knocked, or is disabled, is not
flagged. The Clients card counts silent Devices, and **Needs attention** lists
them. Rotating a credential forgets the Device's reports.

**Online** means a fresh authenticated knock within the last ten minutes, not a
reachable service. A Gatekeeper is **in sync** when it was answered within the
last 90 seconds (longer than a held fetch can wait) and applied what it fetched within one 120-second lease; otherwise it is
never connected, stale, pending application or disabled. A Gatekeeper that
reports holding a list other than the chamber's current one is marked
**drift**: expected for up to a poll after a change, a sign of trouble beyond
that. These are the gatekeeper's own reports, not a probe of nftables. **Needs attention** lists
enabled Gatekeepers out of sync, Devices offline, disabled, without a grant or
overdue or degraded in their knocking,
and Policies expired or disabled; a Policy merely outside its window is not an
error.

## Protocol

The full contract is in [PROTOCOL.md](../../PROTOCOL.md). In short: every
agent request carries `X-OpenSesame-Protocol: 2` (another generation is
answered `426`), every reply carries the server's clock in
`X-OpenSesame-Time`, and every refusal is JSON with an `error` code.

Knocks: `POST /v1/devices/<id>/knock` with a body of `{"nonce": "<16 random
bytes, hex>", "node"?, "name"?, "ttl"?, "prefix"?, "health"?}` and
`X-OpenSesame-Auth` = the credential's signature over
`<minute>:knock:device:<id>:<family>:<sha256 of the exact body>`. The server
accepts the current and adjacent minutes, and accepts each signature once (it
remembers it for four minutes in the `knock_seen` table, in the same atomic
write as the presence it records), so a captured knock cannot be posted again
from another address to move the Device's presence. The address is Cloudflare's
`CF-Connecting-IP` and nothing else. The reply names the address, the granted
prefix and lifetime, the recommended `interval` and the Chambers the presence
opens. `POST /v1/devices/<id>/leave` withdraws presence the same way.

Leases: `GET /v1/gatekeepers/<id>/allowlist?version=0&wait=<s>` with a fresh
16-byte hex `X-OpenSesame-Nonce`, `X-OpenSesame-Applied` (Unix seconds of the
last successful application, `0` before the first), `X-OpenSesame-Applied-Hash`
(the fingerprint of the list applied) and `X-OpenSesame-Auth` = the signature
over `<minute>:fetch:gatekeeper:<id>:<nonce>:0:<wait>:<applied>:<hash>`,
accepted once. The reply is `{"protocol": 2, "chamber", "issued_at",
"lease_until", "fingerprint", "entries": [{"ip", "prefix", "ports"?,
"expires_at"}]}`, signed in `X-OpenSesame-Sig` (HMAC under a shared-secret
credential) and `X-OpenSesame-Server-Sig` (the server's Ed25519 key) over
`<minute>:gatekeeper:<id>:allowlist:<nonce>:<sha256 of the exact body>` — the
format the Go hub uses, so a gatekeeper verifies both servers with one routine.
A reply without `entries`, a lease more than 180 seconds ahead, a non-public
address or a duplicate is refused and the current sets are kept.

Enrollment: `POST /v1/<devices|gatekeepers>/<id>/enroll` with `{"code",
"public_key"}` binds a key pair under a code from the Portal and answers with
the server's public key.

Upgrading to protocol 2: the schema gains the `policy_ports`,
`presence_prefix`, `enrollments`, `gatekeeper_applied` and `server_keys`
tables. A Durable Object deployment creates them on start; for D1, re-apply
`src/schema.sql` (it is idempotent) before deploying. Clients and gatekeepers
must be upgraded with the server: an agent of the previous generation is
answered `426`.

Management, same-origin, under `/admin/api/`:

- `GET state`: entities without credentials, presence, computed access per
  Chamber, Gatekeeper sync times and audit history.
- `POST <collection>`, `PUT <collection>/<id>`, `DELETE <collection>/<id>` for
  `users`, `devices`, `chambers`, `gatekeepers`, `policies`, with `If-Match`
  set to the current `revision`.
- `POST devices/<id>/credential`, `POST gatekeepers/<id>/credential`: rotation.
  Credentials are returned only here and on creation.
- `POST devices/<id>/enrollment`, `POST gatekeepers/<id>/enrollment`: a
  one-time enrollment code, `{code, expires_at}`.
- `GET server-key`: the server's public signing key; also in `state`.
- `POST preview`.
- `GET monitor`: the live status projection the Portal polls; no credentials.

## What the tests cover

`npm test` runs the policy engine (schedules, DST, passes, shared addresses,
ports, prefixes) and the whole server through the Workers runtime in both
storage modes: enrolment, referential integrity, optimistic edits, knocks
signed over their whole body, leaves, signed and server-signed leases shared
across a Chamber's Gatekeepers, held fetches, sync and fingerprint reporting,
the live status projection, revocation, rotation, key-pair enrollment under a
one-time code, single-use knocks and fetches, uniform credential failures, the
protocol generation check, the per-address limiter, pass expiry without a
knock, Portal routing and the sign-in through the hub (a real hub in memory,
with a recorded Bot API). The installer tests stage Linux and macOS
installations under a scratch root, check secret handling and permissions,
release checksums, rejection of older clients, and a real first knock and
refresh from the installed binary. The Go tests cover the gatekeeper's protocol handling and, where the runner has
`CAP_NET_ADMIN`, real kernel sets: lease installation, refresh, kernel expiry and
revocation. Production deployment and live Telegram delivery still need checking
in your own environment.
