import { z } from "zod";
import {
  credential,
  enrollmentCode,
  sign,
  signWithKey,
  verify,
  isKey,
  bodyMessage,
  requestMessage,
  fetchMessage,
  deviceScope,
  gatekeeperScope,
  fingerprint,
  leaseKey,
  sha256,
  sameString,
  NONCE,
  ABSENT_SECRET,
  PROTOCOL,
  type Lease,
} from "./crypto";
import {
  id,
  userSchema,
  deviceSchema,
  chamberSchema,
  gatekeeperSchema,
  policySchema,
  chamberTargets,
  knockRequestSchema,
  leaveRequestSchema,
  enrollRequestSchema,
  observedIP,
  grantPrefix,
  defaultConfig,
  PRESENCE_SECONDS,
  LEASE_SECONDS,
  ENROLLMENT_SECONDS,
  type Config,
  type Family,
  type Policy,
  type Snapshot,
} from "./model";
import { evaluate } from "./policy";
import { monitorSnapshot, knockStatus } from "./monitor";
import {
  Store,
  stmt,
  ConflictError,
  DuplicateError,
  ReplayError,
  type Statement,
} from "./store";

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
    public code = "bad_request",
  ) {
    super(message);
  }
}
const now = () => Math.floor(Date.now() / 1000);

/** Headers every reply carries: the protocol generation and the server's clock. */
const stamp = (headers: Headers) => {
  headers.set("Cache-Control", "no-store");
  headers.set("X-OpenSesame-Protocol", String(PROTOCOL));
  headers.set("X-OpenSesame-Time", String(now()));
  return headers;
};
export const json = (value: unknown, status = 200) =>
  Response.json(value, { status, headers: stamp(new Headers()) });
export const failure = (
  status: number,
  code: string,
  message: string,
  extra: Record<string, unknown> = {},
) => json({ error: code, message, server_time: now(), ...extra }, status);

/**
 * Something that wakes waiting fetches when the chamber lists may have
 * changed. The Durable Object provides one; D1 mode, whose requests are served
 * by many isolates, has none and answers every fetch at once.
 */
export interface Waiter {
  wait(ms: number): Promise<void>;
  notify(): void;
}
export function newWaiter(): Waiter {
  let resolve = () => {};
  let changed = new Promise<void>((r) => (resolve = r));
  return {
    wait(ms) {
      return Promise.race([
        changed,
        new Promise<void>((r) => setTimeout(r, ms)),
      ]);
    },
    notify() {
      resolve();
      changed = new Promise<void>((r) => (resolve = r));
    },
  };
}
export interface Runtime {
  config: Config;
  waiter?: Waiter;
}

const MAX_BODY = 16384;

/** Reads a bounded JSON body, keeping the exact bytes a signature was made over. */
async function input(
  request: Request,
): Promise<{ value: unknown; bytes: Uint8Array }> {
  if (!request.headers.get("Content-Type")?.startsWith("application/json"))
    throw new HttpError(415, "Use application/json");
  const reader = request.body?.getReader();
  if (!reader) throw new HttpError(400, "JSON body required");
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY) {
      await reader.cancel();
      throw new HttpError(413, "Request too large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return { value: JSON.parse(new TextDecoder().decode(bytes)), bytes };
  } catch {
    throw new HttpError(400, "Invalid JSON");
  }
}

/** Routes one request. `actor` is the authenticated administrator, if any. */
export async function handle(
  request: Request,
  store: Store,
  actor: string | null,
  runtime: Runtime = { config: defaultConfig() },
): Promise<Response> {
  try {
    return await route(request, store, actor, runtime);
  } catch (error) {
    if (error instanceof z.ZodError)
      return failure(
        400,
        "bad_request",
        error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
      );
    if (error instanceof HttpError)
      return failure(error.status, error.code, error.message);
    if (error instanceof ConflictError || error instanceof DuplicateError)
      return failure(409, "conflict", error.message);
    console.error(
      "OpenSesame request failed",
      error instanceof Error ? error.message : "unknown error",
    );
    return failure(500, "internal", "Internal server error");
  } finally {
    await discard(request);
  }
}

/**
 * Reads past a body the handler never consumed. A request refused before its
 * body was read, or one whose handler has no use for it (rotating a credential
 * is a POST that carries `{}`), must not leave it unread: the Worker is still
 * piping it to this object when the response goes out, and cancelling it here
 * does not stop that pipe, which then fails with "Can't read from request
 * stream after response has been sent". Bounded like `input`, so an oversized
 * body is abandoned rather than read.
 */
async function discard(request: Request) {
  if (!request.body || request.bodyUsed) return;
  try {
    const reader = request.body.getReader();
    let size = 0;
    while (size <= MAX_BODY) {
      const { value, done } = await reader.read();
      if (done) return;
      size += value.byteLength;
    }
    await reader.cancel();
  } catch {
    // The body is being thrown away; a stream that fails is no concern.
  }
}

async function route(
  request: Request,
  store: Store,
  actor: string | null,
  runtime: Runtime,
): Promise<Response> {
  const path = new URL(request.url).pathname;
  let m: RegExpMatchArray | null;
  if (path.startsWith("/admin/api/")) {
    if (!actor)
      throw new HttpError(403, "Administrator authentication required");
    const response = await admin(
      request,
      store,
      actor,
      path.slice("/admin/api/".length).split("/"),
      runtime,
    );
    if (request.method !== "GET") runtime.waiter?.notify();
    return response;
  }
  if (path.startsWith("/v1/")) {
    // Agents announce their protocol generation, so a mismatch is a clear
    // answer before any credential is looked at.
    if (request.headers.get("X-OpenSesame-Protocol") !== String(PROTOCOL))
      return failure(
        426,
        "protocol_version",
        `this server speaks OpenSesame protocol ${PROTOCOL}; upgrade the client or gatekeeper`,
        { supported: [PROTOCOL] },
      );
    if (
      request.method === "POST" &&
      (m = path.match(/^\/v1\/devices\/([A-Za-z0-9_-]+)\/knock$/))
    )
      return await knock(request, store, m[1], runtime);
    if (
      request.method === "POST" &&
      (m = path.match(/^\/v1\/devices\/([A-Za-z0-9_-]+)\/leave$/))
    )
      return await leave(request, store, m[1], runtime);
    if (
      request.method === "POST" &&
      (m = path.match(
        /^\/v1\/(devices|gatekeepers)\/([A-Za-z0-9_-]+)\/enroll$/,
      ))
    )
      return await enrol(request, store, m[1] as EnrollKind, m[2]);
    if (
      request.method === "GET" &&
      (m = path.match(/^\/v1\/gatekeepers\/([A-Za-z0-9_-]+)\/allowlist$/))
    )
      return await allowlist(request, store, m[1], runtime);
  }
  return failure(404, "not_found", "Not found");
}

type EnrollKind = "devices" | "gatekeepers";

/**
 * One answer for every way a credential can fail — no such identifier, disabled,
 * wrong signature, a request already used — so the response does not tell a
 * caller which identifiers exist.
 */
const refused = () =>
  new HttpError(403, "Invalid credentials", "invalid_credentials");

function observed(request: Request) {
  try {
    return observedIP(request.headers.get("CF-Connecting-IP"));
  } catch {
    throw new HttpError(403, "Public observed IP required", "address");
  }
}

/** The Chambers a Device's presence currently opens. */
function opens(snapshot: Snapshot, deviceId: string, at: number): string[] {
  const device = snapshot.devices.find((d) => d.id === deviceId);
  if (!device) return [];
  const one = { ...snapshot, devices: [device] };
  return snapshot.chambers
    .filter((c) => evaluate(one, c.id, at).length > 0)
    .map((c) => c.id);
}

async function knock(
  request: Request,
  store: Store,
  deviceId: string,
  runtime: Runtime,
) {
  const { value, bytes } = await input(request);
  const body = knockRequestSchema.parse(value);
  const address = observed(request);
  const device = await store.device(deviceId);
  const at = now();
  // An unknown Device is verified against a secret nobody holds, so it costs
  // what a wrong signature costs. The signature covers the exact body bytes.
  const sig = request.headers.get("X-OpenSesame-Auth") ?? "";
  const valid = await verify(
    device?.secret ?? ABSENT_SECRET,
    requestMessage(
      "knock",
      deviceScope(deviceId),
      address.family,
      await sha256(bytes),
    ),
    sig,
    at,
  );
  if (!device?.enabled || !valid) throw refused();
  const lifetime = Math.min(body.ttl || PRESENCE_SECONDS, PRESENCE_SECONDS);
  const expiresAt = at + lifetime;
  const prefix = grantPrefix(
    address.family,
    body.prefix,
    runtime.config.minPrefix[address.family],
  );
  try {
    await store.knock(
      deviceId,
      device.secret,
      address.family,
      address.ip,
      prefix,
      sig,
      at,
      expiresAt,
      body.health,
    );
  } catch (error) {
    // A signature already accepted is a replay: a captured knock posted again,
    // possibly from another address. A credential rotated since the knock was
    // verified makes it a knock under a credential that no longer exists.
    if (error instanceof ReplayError || error instanceof ConflictError)
      throw refused();
    throw error;
  }
  runtime.waiter?.notify();
  const chambers = opens(await store.snapshot(at), deviceId, at);
  return json({
    ok: true,
    protocol: PROTOCOL,
    address: address.ip,
    family: address.family,
    prefix,
    presence_expires_at: expiresAt,
    interval: runtime.config.knockInterval,
    chambers,
  });
}

/** Withdraws a Device's presence for the observed address family at once. */
async function leave(
  request: Request,
  store: Store,
  deviceId: string,
  runtime: Runtime,
) {
  const { value, bytes } = await input(request);
  leaveRequestSchema.parse(value);
  const address = observed(request);
  const device = await store.device(deviceId);
  const at = now();
  const sig = request.headers.get("X-OpenSesame-Auth") ?? "";
  const valid = await verify(
    device?.secret ?? ABSENT_SECRET,
    requestMessage(
      "leave",
      deviceScope(deviceId),
      address.family,
      await sha256(bytes),
    ),
    sig,
    at,
  );
  if (!device?.enabled || !valid) throw refused();
  try {
    await store.leave(deviceId, address.family, sig, at);
  } catch (error) {
    if (error instanceof ReplayError) throw refused();
    throw error;
  }
  runtime.waiter?.notify();
  return json({ ok: true, protocol: PROTOCOL, address: address.ip });
}

/**
 * Binds a key pair's public half to a Device or Gatekeeper under a one-time
 * code an administrator issued. No secret ever leaves the machine that
 * generated the key, and the code is spent whether or not the key is ever
 * used again. A wrong or expired code is refused like a bad credential.
 */
async function enrol(
  request: Request,
  store: Store,
  kind: EnrollKind,
  entity: string,
) {
  const { value } = await input(request);
  const body = enrollRequestSchema.parse(value);
  const pending = await store.enrollment(kind, entity);
  const at = now();
  if (
    !pending ||
    pending.expires_at <= at ||
    !sameString(pending.code, body.code)
  )
    throw refused();
  // The read above is only a constant-time pre-check: the transaction is
  // what consumes the code, and it fails if another request got there first
  // or a newer code has replaced this one.
  try {
    await store.completeEnrollment(
      kind,
      entity,
      body.code,
      body.public_key,
      at,
    );
  } catch (error) {
    if (error instanceof ReplayError) throw refused();
    throw error;
  }
  const key = await store.serverKey();
  return json({ ok: true, protocol: PROTOCOL, server_key: key.public_key });
}

/** The chamber's current leases, each bounded by the lease the server grants ahead. */
async function leases(
  store: Store,
  chamber: string,
  at: number,
): Promise<{ entries: Lease[]; fingerprint: string }> {
  const snapshot = await store.snapshot(at, chamber);
  const lease = at + LEASE_SECONDS;
  const entries = evaluate(snapshot, chamber, at).map((e) => ({
    ip: e.ip,
    prefix: e.prefix,
    ...(e.ports ? { ports: e.ports } : {}),
    expires_at: Math.min(e.expires_at, lease),
  }));
  return { entries, fingerprint: await fingerprint(entries) };
}

/**
 * Serves a Gatekeeper its chamber's current leases. The request is signed
 * over its nonce, its long-poll parameters and what the Gatekeeper reports
 * about itself, and is accepted once; the response is signed over its exact
 * bytes and the caller's nonce, under the Gatekeeper's credential (when that
 * is a shared secret) and under the server's own key. While the chamber's
 * leases are what the Gatekeeper already holds, the request is held for up to
 * `wait` seconds for a change, so a revocation or a new Device reaches it
 * within moments rather than on its next poll.
 */
async function allowlist(
  request: Request,
  store: Store,
  id: string,
  runtime: Runtime,
) {
  const url = new URL(request.url);
  const nonce = request.headers.get("X-OpenSesame-Nonce") ?? "";
  if (!NONCE.test(nonce))
    throw new HttpError(400, "Fresh 16-byte nonce required");
  const appliedRaw = request.headers.get("X-OpenSesame-Applied") ?? "0";
  if (!/^\d{1,12}$/.test(appliedRaw))
    throw new HttpError(400, "Invalid applied timestamp");
  const appliedHash = request.headers.get("X-OpenSesame-Applied-Hash") ?? "";
  if (!/^[a-f0-9]{0,64}$/.test(appliedHash))
    throw new HttpError(400, "Invalid applied fingerprint");
  const since = /^\d{1,15}$/.test(url.searchParams.get("version") ?? "")
    ? Number(url.searchParams.get("version"))
    : 0;
  const waitRaw = url.searchParams.get("wait") ?? "0";
  const wait = /^\d{1,3}$/.test(waitRaw) ? Math.min(Number(waitRaw), 60) : 0;
  const applied = Number(appliedRaw);
  const g = await store.gatekeeper(id);
  const at = now();
  const sig = request.headers.get("X-OpenSesame-Auth") ?? "";
  const valid = await verify(
    g?.secret ?? ABSENT_SECRET,
    fetchMessage(gatekeeperScope(id), nonce, since, wait, applied, appliedHash),
    sig,
    at,
  );
  if (!g?.enabled || !valid) throw refused();
  try {
    await store.fetched(sig, at);
  } catch (error) {
    if (error instanceof ReplayError) throw refused();
    throw error;
  }
  let current = await leases(store, g.chamber_id, at);
  // The fingerprint ignores deadlines, so a lease that ends before the bound
  // (a short presence or pass) and is then extended by a knock or an edit
  // would not reach the Gatekeeper until the hold ran out, and the kernel
  // would drop it meanwhile. A changed deadline on one of those ends the hold.
  const short = new Map(
    current.entries
      .filter((e) => e.expires_at < at + LEASE_SECONDS)
      .map((e) => [leaseKey(e), e.expires_at]),
  );
  const moved = (entries: Lease[]) =>
    entries.some((e) => {
      const before = short.get(leaseKey(e));
      return before !== undefined && before !== e.expires_at;
    });
  // Hold while nothing changed, when there is something to wake us.
  const deadline = Date.now() + wait * 1000;
  while (
    runtime.waiter &&
    wait > 0 &&
    appliedHash !== "" &&
    current.fingerprint === appliedHash &&
    !moved(current.entries) &&
    Date.now() < deadline
  ) {
    await runtime.waiter.wait(Math.min(deadline - Date.now(), 5000));
    current = await leases(store, g.chamber_id, now());
  }
  const issued = now();
  const body = JSON.stringify({
    protocol: PROTOCOL,
    chamber: g.chamber_id,
    issued_at: issued,
    lease_until: issued + LEASE_SECONDS,
    fingerprint: current.fingerprint,
    entries: current.entries,
  });
  const appliedAt = Math.min(applied, at);
  // Seen when answered, not when asked: a held fetch spent up to `wait`
  // seconds in between.
  await store.synced(id, issued, appliedAt > 0 ? appliedAt : null, appliedHash);
  const message = await bodyMessage(gatekeeperScope(id), nonce, body);
  const headers = stamp(new Headers({ "Content-Type": "application/json" }));
  if (!isKey(g.secret))
    headers.set("X-OpenSesame-Sig", await sign(g.secret, message, issued));
  headers.set(
    "X-OpenSesame-Server-Sig",
    await signWithKey(await store.serverKey(), message, issued),
  );
  return new Response(body, { headers });
}

type Kind = "users" | "devices" | "chambers" | "gatekeepers" | "policies";

/** How each managed entity is validated and written. */
const kinds: Record<
  Kind,
  {
    schema: z.ZodType<{ id: string }>;
    secret?: true;
    insert(record: any, secret?: string): Statement[];
    update(record: any): Statement[];
  }
> = {
  users: {
    schema: userSchema,
    insert: (r) => [
      stmt(
        "INSERT INTO users (id, name, enabled) VALUES (?, ?, ?)",
        r.id,
        r.name,
        +r.enabled,
      ),
    ],
    update: (r) => [
      stmt(
        "UPDATE users SET name = ?, enabled = ? WHERE id = ?",
        r.name,
        +r.enabled,
        r.id,
      ),
    ],
  },
  chambers: {
    schema: chamberSchema,
    insert: (r) => [
      stmt(
        "INSERT INTO chambers (id, name, enabled) VALUES (?, ?, ?)",
        r.id,
        r.name,
        +r.enabled,
      ),
    ],
    update: (r) => [
      stmt(
        "UPDATE chambers SET name = ?, enabled = ? WHERE id = ?",
        r.name,
        +r.enabled,
        r.id,
      ),
    ],
  },
  devices: {
    schema: deviceSchema,
    secret: true,
    insert: (r, secret) => [
      stmt(
        "INSERT INTO devices (id, name, enabled, user_id, secret) VALUES (?, ?, ?, ?, ?)",
        r.id,
        r.name,
        +r.enabled,
        r.user_id,
        secret!,
      ),
    ],
    update: (r) => [
      stmt(
        "UPDATE devices SET name = ?, enabled = ?, user_id = ? WHERE id = ?",
        r.name,
        +r.enabled,
        r.user_id,
        r.id,
      ),
    ],
  },
  gatekeepers: {
    schema: gatekeeperSchema,
    secret: true,
    insert: (r, secret) => [
      stmt(
        "INSERT INTO gatekeepers (id, name, enabled, chamber_id, secret) VALUES (?, ?, ?, ?, ?)",
        r.id,
        r.name,
        +r.enabled,
        r.chamber_id,
        secret!,
      ),
    ],
    update: (r) => [
      stmt(
        "UPDATE gatekeepers SET name = ?, enabled = ?, chamber_id = ? WHERE id = ?",
        r.name,
        +r.enabled,
        r.chamber_id,
        r.id,
      ),
    ],
  },
  policies: {
    schema: policySchema,
    insert: (p: Policy) => [
      stmt(
        "INSERT INTO policies (id, name, enabled, all_chambers, starts_at, expires_at, schedule) VALUES (?, ?, ?, ?, ?, ?, ?)",
        ...policyRow(p),
      ),
      ...policyLinks(p),
    ],
    update: (p: Policy) => [
      stmt(
        "UPDATE policies SET name = ?, enabled = ?, all_chambers = ?, starts_at = ?, expires_at = ?, schedule = ? WHERE id = ?",
        ...policyRow(p).slice(1),
        p.id,
      ),
      stmt("DELETE FROM policy_subjects WHERE policy_id = ?", p.id),
      stmt("DELETE FROM policy_chambers WHERE policy_id = ?", p.id),
      stmt("DELETE FROM policy_ports WHERE policy_id = ?", p.id),
      ...policyLinks(p),
    ],
  },
};

function policyRow(p: Policy) {
  return [
    p.id,
    p.name,
    +p.enabled,
    +(p.chambers === "*"),
    p.starts_at ?? null,
    p.expires_at ?? null,
    p.schedule ? JSON.stringify(p.schedule) : null,
  ];
}

function policyLinks(p: Policy): Statement[] {
  // A port or Chamber named twice is one row: the second would collide with
  // the first on the table's key and read as "ID already exists".
  return [
    ...[...new Set(p.ports ?? [])].map((port) =>
      stmt(
        "INSERT INTO policy_ports (policy_id, port) VALUES (?, ?)",
        p.id,
        port,
      ),
    ),
    ...p.subjects.map((s) =>
      stmt(
        "INSERT INTO policy_subjects (policy_id, user_id, device_id) VALUES (?, ?, ?)",
        p.id,
        s.type === "user" ? s.id : null,
        s.type === "device" ? s.id : null,
      ),
    ),
    ...(p.chambers === "*"
      ? []
      : [...new Set(p.chambers)].map((c) =>
          stmt(
            "INSERT INTO policy_chambers (policy_id, chamber_id) VALUES (?, ?)",
            p.id,
            c,
          ),
        )),
  ];
}

/** A record the wizard either reuses by ID or creates in the same step. */
const named = z.object({ id, name: userSchema.shape.name }).strict();
const reference = z.union([z.object({ existing: id }).strict(), named]);
const enrollSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("device"),
      user: reference,
      device: named,
      // Optional: a Policy for this Device alone, so enrolling a machine does
      // not widen what its owner's other Devices can reach.
      access: z.object({ chambers: chamberTargets }).strict().optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("gatekeeper"),
      chamber: reference,
      gatekeeper: named,
    })
    .strict(),
]);

/**
 * An ID for the Policy that grants one enrolled Device access. Derived from the
 * Device ID alone it would collide with a Policy someone made by hand under that
 * name, and with every other Device whose ID shares the part that fits; the
 * wizard shows no policy ID to change, so neither could be put right. A random
 * suffix makes each grant its own (32 bits, so a repeat is not a case to plan
 * for, and retrying would draw another), and the readable part is trimmed to
 * leave it room inside the 64 characters an ID may have.
 */
function grantId(deviceId: string): string {
  const suffix = [...crypto.getRandomValues(new Uint8Array(4))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `access-${deviceId.slice(0, 40)}-${suffix}`;
}

/**
 * Guided enrollment: everything one Device or Gatekeeper needs, written in one
 * atomic commit, so a failure part-way leaves nothing half-enrolled.
 */
function enroll(body: z.infer<typeof enrollSchema>): {
  entity: string;
  secret: string;
  changes: Statement[];
} {
  const secret = credential();
  const changes: Statement[] = [];
  if (body.type === "device") {
    let userId: string;
    if ("existing" in body.user) userId = body.user.existing;
    else {
      userId = body.user.id;
      changes.push(...kinds.users.insert({ ...body.user, enabled: true }));
    }
    changes.push(
      ...kinds.devices.insert(
        { ...body.device, enabled: true, user_id: userId },
        secret,
      ),
    );
    if (body.access)
      changes.push(
        ...kinds.policies.insert(
          policySchema.parse({
            id: grantId(body.device.id),
            name: `Access for ${body.device.name}`.slice(0, 100),
            enabled: true,
            subjects: [{ type: "device", id: body.device.id }],
            chambers: body.access.chambers,
          }),
        ),
      );
    return { entity: body.device.id, secret, changes };
  }
  let chamberId: string;
  if ("existing" in body.chamber) chamberId = body.chamber.existing;
  else {
    chamberId = body.chamber.id;
    changes.push(...kinds.chambers.insert({ ...body.chamber, enabled: true }));
  }
  changes.push(
    ...kinds.gatekeepers.insert(
      { ...body.gatekeeper, enabled: true, chamber_id: chamberId },
      secret,
    ),
  );
  return { entity: body.gatekeeper.id, secret, changes };
}

async function state(store: Store, actor: string, runtime: Runtime) {
  const at = now();
  // The revision is read before the records, not alongside them: in D1 mode
  // they are separate queries, and a commit landing in between must leave a
  // revision older than the records (the next save conflicts) rather than
  // records older than the revision (the next save overwrites unseen).
  const revision = await store.revision();
  const [snapshot, gatekeepers, audit, health, key] = await Promise.all([
    store.snapshot(at),
    store.gatekeepers(),
    store.audit(),
    store.knockHealth(),
    store.serverKey(),
  ]);
  return {
    revision,
    protocol: PROTOCOL,
    server_key: key.public_key,
    knock_interval: runtime.config.knockInterval,
    ...snapshot,
    devices: snapshot.devices.map((d) => ({
      ...d,
      knock: knockStatus(
        health.filter((h) => h.device_id === d.id),
        at,
      ),
    })),
    gatekeepers,
    lists: lists(snapshot, at),
    audit,
    administrator: { identity: actor },
  };
}

const lists = (snapshot: Snapshot, at: number) =>
  Object.fromEntries(
    snapshot.chambers.map((c) => [c.id, evaluate(snapshot, c.id, at)]),
  );

function revisionHeader(request: Request): number {
  const ifMatch = request.headers.get("If-Match") ?? "";
  if (!/^\d{1,15}$/.test(ifMatch))
    throw new HttpError(428, "If-Match must carry the revision being edited");
  return Number(ifMatch);
}

async function admin(
  request: Request,
  store: Store,
  actor: string,
  path: string[],
  runtime: Runtime = { config: defaultConfig() },
): Promise<Response> {
  if (request.method === "GET" && path[0] === "state" && path.length === 1)
    return json(await state(store, actor, runtime));
  if (request.method === "GET" && path[0] === "server-key" && path.length === 1)
    return json({ public_key: (await store.serverKey()).public_key });
  if (request.method === "GET" && path[0] === "monitor" && path.length === 1) {
    const at = now();
    const [snapshot, gatekeepers, health] = await Promise.all([
      store.snapshot(at),
      store.gatekeepers(),
      store.knockHealth(),
    ]);
    return json(await monitorSnapshot(snapshot, gatekeepers, at, health));
  }
  if (request.method === "POST" && path[0] === "preview" && path.length === 1) {
    const body = z
      .object({
        at: z.string().datetime({ offset: true }),
        device_id: z.string().optional(),
        policy: policySchema.optional(),
      })
      .strict()
      .parse((await input(request)).value);
    const at = Math.floor(Date.parse(body.at) / 1000);
    const snapshot = await store.snapshot(now());
    if (body.policy)
      snapshot.policies = snapshot.policies
        .filter((p) => p.id !== body.policy!.id)
        .concat(body.policy);
    if (body.device_id) {
      const device = snapshot.devices.find((d) => d.id === body.device_id);
      if (!device) throw new HttpError(404, "Device not found");
      // Hypothetical fresh presence for preview only; never stored.
      for (const p of Object.values(device.presence))
        if (p) p.expires_at = at + PRESENCE_SECONDS;
    }
    return json({
      at,
      hypothetical: !!body.device_id,
      lists: lists(snapshot, at),
    });
  }
  if (path[0] === "enroll" && path.length === 1) {
    if (request.method !== "POST")
      throw new HttpError(405, "Method not allowed");
    const expected = revisionHeader(request);
    const { type, ...rest } = enrollSchema.parse((await input(request)).value);
    const { entity, secret, changes } = enroll({ type, ...rest } as z.infer<
      typeof enrollSchema
    >);
    const revision = await store.commit(
      expected,
      actor,
      `POST enroll/${type}`,
      entity,
      now(),
      changes,
    );
    return json({ revision, credential: secret }, 201);
  }
  // hasOwn, not `in`: "constructor" and "__proto__" are on every object's
  // prototype and must not pass for a collection.
  if (!Object.hasOwn(kinds, path[0])) throw new HttpError(404, "Not found");
  if (!["POST", "PUT", "DELETE"].includes(request.method))
    throw new HttpError(405, "Method not allowed");
  const expected = revisionHeader(request);
  const kind = path[0] as Kind,
    rules = kinds[kind];
  let entity = path[1];
  let secret: string | undefined;
  let changes: Statement[];
  if (request.method === "DELETE" && path.length === 2) {
    if (!(await store.exists(kind, entity)))
      throw new HttpError(404, "Not found");
    changes = [stmt(`DELETE FROM ${kind} WHERE id = ?`, entity)];
  } else if (
    request.method === "POST" &&
    path.length === 3 &&
    path[2] === "enrollment" &&
    rules.secret
  ) {
    // A one-time code the machine redeems for a key-pair credential. Issuing
    // one changes nothing until it is redeemed; the current credential keeps
    // working until then.
    if (!(await store.exists(kind, entity)))
      throw new HttpError(404, "Not found");
    const code = enrollmentCode();
    const expiresAt = now() + ENROLLMENT_SECONDS;
    const revision = await store.commit(
      expected,
      actor,
      `POST ${kind}/enrollment`,
      entity,
      now(),
      [
        stmt(
          "INSERT INTO enrollments (kind, id, code, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (kind, id) DO UPDATE SET code = excluded.code, expires_at = excluded.expires_at",
          kind,
          entity,
          code,
          expiresAt,
        ),
      ],
    );
    return json({ revision, code, expires_at: expiresAt }, 201);
  } else if (
    request.method === "POST" &&
    path.length === 3 &&
    path[2] === "credential" &&
    rules.secret
  ) {
    if (!(await store.exists(kind, entity)))
      throw new HttpError(404, "Not found");
    secret = credential();
    changes = [
      stmt(`UPDATE ${kind} SET secret = ? WHERE id = ?`, secret, entity),
    ];
    // A rotated device starts over: presence under the old key is not kept.
    if (kind === "devices")
      changes.push(stmt("DELETE FROM presence WHERE device_id = ?", entity));
  } else if (request.method !== "DELETE" && path.length <= 2) {
    const record = rules.schema.parse((await input(request)).value);
    if (path[1] && path[1] !== record.id)
      throw new HttpError(400, "ID cannot change");
    entity = record.id;
    if (request.method === "PUT") {
      if (!(await store.exists(kind, entity)))
        throw new HttpError(404, "Not found");
      changes = rules.update(record);
    } else {
      if (rules.secret) secret = credential();
      changes = rules.insert(record, secret);
    }
  } else throw new HttpError(404, "Not found");
  // A code issued before a rotation or a deletion must not bind a key after it.
  if (rules.secret && (request.method === "DELETE" || path[2] === "credential"))
    changes.push(
      ...(await store.withdrawEnrollment(kind as EnrollKind, entity)),
    );
  const revision = await store.commit(
    expected,
    actor,
    `${request.method} ${kind}${path[2] ? "/" + path[2] : ""}`,
    entity,
    now(),
    changes,
  );
  // Reports made under the old key say nothing about the new one.
  if (secret && kind === "devices") await store.clearHealth(entity);
  return json(
    { revision, ...(secret ? { credential: secret } : {}) },
    request.method === "POST" ? 201 : 200,
  );
}
