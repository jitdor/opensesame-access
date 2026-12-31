import { REPLAY_SECONDS, exactPrefix } from "./model";
import type {
  KnockHealth,
  KnockHealthReport,
  Snapshot,
  User,
  Device,
  Chamber,
  Policy,
  Gatekeeper,
  Family,
  CredentialKind,
} from "./model";
import { generateServerKey, isKey, type ServerKey } from "./crypto";

export type SqlValue = string | number | null;
export interface Statement {
  sql: string;
  params: SqlValue[];
}
export const stmt = (sql: string, ...params: SqlValue[]): Statement => ({
  sql,
  params,
});

/**
 * The two SQLite backends behind one interface: a Durable Object's own SQLite
 * for a small deployment, D1 for a larger one. `batch` is atomic in both.
 */
export interface Sql {
  all<T extends Record<string, SqlValue>>(
    sql: string,
    ...params: SqlValue[]
  ): Promise<T[]>;
  batch(statements: Statement[]): Promise<void>;
}

export function durableSql(storage: DurableObjectStorage): Sql {
  return {
    async all<T extends Record<string, SqlValue>>(
      sql: string,
      ...params: SqlValue[]
    ) {
      return storage.sql.exec<T>(sql, ...params).toArray();
    },
    async batch(statements) {
      storage.transactionSync(() => {
        for (const s of statements) storage.sql.exec(s.sql, ...s.params);
      });
    },
  };
}

export function d1Sql(db: D1Database): Sql {
  return {
    async all<T extends Record<string, SqlValue>>(
      sql: string,
      ...params: SqlValue[]
    ) {
      return (
        await db
          .prepare(sql)
          .bind(...params)
          .all<T>()
      ).results;
    },
    async batch(statements) {
      if (statements.length === 0) return;
      await db.batch(
        statements.map((s) => db.prepare(s.sql).bind(...s.params)),
      );
    },
  };
}

/** Splits schema.sql into single statements for runtimes that take one at a time. */
export function statements(schema: string): string[] {
  return schema
    .replace(/^\s*--.*$/gm, "")
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean);
}

/** A write that lost to a concurrent change or violated a reference. */
export class ConflictError extends Error {}
/** A record that is already present. */
export class DuplicateError extends Error {}
/** A request whose signature has already been accepted. */
export class ReplayError extends Error {}

const kindOf = (secret: SqlValue): CredentialKind =>
  isKey(String(secret ?? "")) ? "key" : "secret";

const AUDIT_LIMIT = 100;

type Row = Record<string, SqlValue>;
const bool = (v: SqlValue) => v === 1;

export class Store {
  constructor(private readonly sql: Sql) {}

  async revision(): Promise<number> {
    const rows = await this.sql.all<{ value: number }>(
      "SELECT value FROM meta WHERE key = 'revision'",
    );
    return rows[0]?.value ?? 0;
  }

  /**
   * Loads what policy evaluation needs. With `chamber` set only the policies
   * that can target it and the devices that are currently present are read.
   */
  async snapshot(at: number, chamber?: string): Promise<Snapshot> {
    const scoped = chamber !== undefined;
    const [
      users,
      chambers,
      deviceRows,
      presence,
      prefixes,
      policyRows,
      subjects,
      targets,
      ports,
    ] = await Promise.all([
      this.sql.all<Row>("SELECT id, name, enabled FROM users"),
      scoped
        ? this.sql.all<Row>(
            "SELECT id, name, enabled FROM chambers WHERE id = ?",
            chamber,
          )
        : this.sql.all<Row>("SELECT id, name, enabled FROM chambers"),
      scoped
        ? this.sql.all<Row>(
            "SELECT id, name, enabled, user_id, secret FROM devices WHERE id IN (SELECT device_id FROM presence WHERE expires_at > ?)",
            at,
          )
        : this.sql.all<Row>(
            "SELECT id, name, enabled, user_id, secret FROM devices",
          ),
      this.sql.all<Row>(
        "SELECT device_id, family, ip, last_seen, expires_at FROM presence WHERE expires_at > ?",
        at,
      ),
      this.optional<Row>(
        "SELECT device_id, family, prefix FROM presence_prefix",
      ),
      scoped
        ? this.sql.all<Row>(
            "SELECT * FROM policies WHERE all_chambers = 1 OR id IN (SELECT policy_id FROM policy_chambers WHERE chamber_id = ?)",
            chamber,
          )
        : this.sql.all<Row>("SELECT * FROM policies"),
      this.sql.all<Row>(
        "SELECT policy_id, user_id, device_id FROM policy_subjects",
      ),
      this.sql.all<Row>("SELECT policy_id, chamber_id FROM policy_chambers"),
      this.optional<Row>("SELECT policy_id, port FROM policy_ports"),
    ]);
    const devices = new Map<string, Device>();
    for (const r of deviceRows)
      devices.set(r.id as string, {
        id: r.id as string,
        name: r.name as string,
        enabled: bool(r.enabled),
        user_id: r.user_id as string,
        presence: {},
        credential: kindOf(r.secret),
      });
    const prefixOf = new Map<string, number>();
    for (const p of prefixes)
      prefixOf.set(`${p.device_id}/${p.family}`, p.prefix as number);
    for (const p of presence)
      devices.get(p.device_id as string)?.presence &&
        (devices.get(p.device_id as string)!.presence[p.family as Family] = {
          ip: p.ip as string,
          prefix:
            prefixOf.get(`${p.device_id}/${p.family}`) ??
            exactPrefix(p.family as Family),
          last_seen: p.last_seen as number,
          expires_at: p.expires_at as number,
        });
    const policies = new Map<string, Policy>();
    for (const r of policyRows)
      policies.set(r.id as string, {
        id: r.id as string,
        name: r.name as string,
        enabled: bool(r.enabled),
        subjects: [],
        chambers: r.all_chambers === 1 ? "*" : [],
        ...(r.starts_at ? { starts_at: r.starts_at as string } : {}),
        ...(r.expires_at ? { expires_at: r.expires_at as string } : {}),
        ...(r.schedule ? { schedule: JSON.parse(r.schedule as string) } : {}),
      });
    for (const s of subjects)
      policies
        .get(s.policy_id as string)
        ?.subjects.push(
          s.user_id
            ? { type: "user", id: s.user_id as string }
            : { type: "device", id: s.device_id as string },
        );
    for (const t of targets) {
      const p = policies.get(t.policy_id as string);
      if (p && p.chambers !== "*") p.chambers.push(t.chamber_id as string);
    }
    for (const r of ports) {
      const p = policies.get(r.policy_id as string);
      if (p) (p.ports ??= []).push(r.port as string);
    }
    for (const p of policies.values()) p.ports?.sort();
    const entity = (r: Row) => ({
      id: r.id as string,
      name: r.name as string,
      enabled: bool(r.enabled),
    });
    return {
      users: users.map(entity) as User[],
      chambers: chambers.map(entity) as Chamber[],
      devices: [...devices.values()],
      policies: [...policies.values()],
    };
  }

  /** Rows from a table an older database may not have yet. */
  private async optional<T extends Record<string, SqlValue>>(
    sql: string,
    ...params: SqlValue[]
  ): Promise<T[]> {
    try {
      return await this.sql.all<T>(sql, ...params);
    } catch {
      return [];
    }
  }

  async gatekeepers(): Promise<Gatekeeper[]> {
    const [rows, applied] = await Promise.all([
      this.sql.all<Row>(
        "SELECT id, name, enabled, chamber_id, last_seen, applied_at, secret FROM gatekeepers",
      ),
      this.optional<Row>("SELECT id, fingerprint FROM gatekeeper_applied"),
    ]);
    const fingerprints = new Map(
      applied.map((a) => [a.id as string, a.fingerprint as string]),
    );
    return rows.map((r) => ({
      id: r.id as string,
      name: r.name as string,
      enabled: bool(r.enabled),
      chamber_id: r.chamber_id as string,
      last_seen: r.last_seen as number | null,
      applied_at: r.applied_at as number | null,
      applied_fingerprint: fingerprints.get(r.id as string) ?? null,
      credential: kindOf(r.secret),
    }));
  }

  /** The server's reply-signing key, generated the first time it is needed. */
  async serverKey(): Promise<ServerKey> {
    const read = async () =>
      (
        await this.sql.all<{ private_key: string; public_key: string }>(
          "SELECT private_key, public_key FROM server_keys WHERE id = 'signing'",
        )
      )[0];
    const existing = await read();
    if (existing) return existing;
    const fresh = await generateServerKey();
    // Two isolates may race to be first; INSERT OR IGNORE lets one win and
    // the re-read returns the winner's key to both.
    await this.sql.batch([
      stmt(
        "INSERT OR IGNORE INTO server_keys (id, private_key, public_key) VALUES ('signing', ?, ?)",
        fresh.private_key,
        fresh.public_key,
      ),
    ]);
    return (await read()) ?? fresh;
  }

  /** A pending enrollment code for one Device or Gatekeeper. */
  async enrollment(kind: "devices" | "gatekeepers", id: string) {
    const rows = await this.optional<{ code: string; expires_at: number }>(
      "SELECT code, expires_at FROM enrollments WHERE kind = ? AND id = ?",
      kind,
      id,
    );
    return rows[0];
  }

  /**
   * Binds a public key to a Device or Gatekeeper and spends its enrollment
   * code, in one transaction that consumes that exact, unexpired code and
   * fails when it is not there: two machines redeeming at once, or a code
   * superseded by a newer one, cannot both win. The old credential stops
   * working at once, and a Device starts over with no presence or reports,
   * as on a rotation.
   */
  async completeEnrollment(
    kind: "devices" | "gatekeepers",
    id: string,
    code: string,
    publicKey: string,
    at: number,
  ) {
    const changes = [
      // Inserting any key but 'revision' violates meta's CHECK constraint, so
      // this aborts the whole batch when no such code is waiting. It is the
      // same compare-and-set the administrative commit uses. A code left
      // behind by a record since deleted is refused the same way.
      stmt(
        `INSERT INTO meta (key, value) SELECT 'conflict', 0 WHERE NOT EXISTS (SELECT 1 FROM enrollments WHERE kind = ? AND id = ? AND code = ? AND expires_at > ?) OR NOT EXISTS (SELECT 1 FROM ${kind} WHERE id = ?)`,
        kind,
        id,
        code,
        at,
        id,
      ),
      stmt(
        "DELETE FROM enrollments WHERE kind = ? AND id = ? AND code = ?",
        kind,
        id,
        code,
      ),
      stmt(`UPDATE ${kind} SET secret = ? WHERE id = ?`, publicKey, id),
    ];
    if (kind === "devices")
      changes.push(stmt("DELETE FROM presence WHERE device_id = ?", id));
    try {
      await this.sql.batch(changes);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (message.includes("CHECK constraint failed"))
        throw new ReplayError("Enrollment code already used or superseded");
      throw error;
    }
    if (kind === "devices") await this.clearHealth(id);
  }

  /**
   * The change that withdraws a pending enrollment code, for the commit that
   * rotates or deletes the record it was issued for. It belongs in that same
   * commit: run after it, a redemption landing in between would replace the
   * credential just issued. A database that predates the table has no codes to
   * withdraw, and naming the table would fail the whole commit, so there it is
   * no change at all; any other error is not taken to mean that.
   */
  async withdrawEnrollment(
    kind: "devices" | "gatekeepers",
    id: string,
  ): Promise<Statement[]> {
    try {
      await this.sql.all("SELECT 1 FROM enrollments LIMIT 1");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (message.includes("no such table")) return [];
      throw error;
    }
    return [
      stmt("DELETE FROM enrollments WHERE kind = ? AND id = ?", kind, id),
    ];
  }

  async audit() {
    return this.sql.all<{
      at: number;
      actor: string;
      action: string;
      entity: string;
    }>("SELECT at, actor, action, entity FROM audit ORDER BY id DESC");
  }

  async exists(table: string, id: string): Promise<boolean> {
    const rows = await this.sql.all<Row>(
      `SELECT 1 AS x FROM ${table} WHERE id = ?`,
      id,
    );
    return rows.length > 0;
  }

  /** A device with its owner's state, for authenticating a knock. */
  async device(id: string) {
    const rows = await this.sql.all<{
      id: string;
      enabled: number;
      secret: string;
      user_enabled: number;
    }>(
      "SELECT d.id, d.enabled, d.secret, u.enabled AS user_enabled FROM devices d JOIN users u ON u.id = d.user_id WHERE d.id = ?",
      id,
    );
    const r = rows[0];
    return r
      ? {
          id: r.id,
          secret: r.secret,
          enabled: bool(r.enabled) && bool(r.user_enabled),
        }
      : undefined;
  }

  async gatekeeper(id: string) {
    const rows = await this.sql.all<{
      id: string;
      enabled: number;
      chamber_id: string;
      secret: string;
    }>(
      "SELECT id, enabled, chamber_id, secret FROM gatekeepers WHERE id = ?",
      id,
    );
    const r = rows[0];
    return r ? { ...r, enabled: bool(r.enabled) } : undefined;
  }

  /**
   * Records a knock and drops presence that has expired meanwhile. The
   * signature is remembered in the same atomic batch, so a signature seen
   * before fails the whole write with a ReplayError and changes nothing. The
   * batch also requires the Device to still hold `secret`, the credential the
   * knock was verified against: a rotation or enrollment that lands between
   * the verification and this write clears presence, and a knock under the
   * old credential must not put it back. That fails with a ConflictError.
   */
  async knock(
    deviceId: string,
    secret: string,
    family: Family,
    ip: string,
    prefix: number,
    sig: string,
    at: number,
    expiresAt: number,
    health?: KnockHealthReport,
  ) {
    await this.once(sig, at, [
      // The same CHECK-constraint compare-and-set the commit uses.
      stmt(
        "INSERT INTO meta (key, value) SELECT 'conflict', 0 WHERE NOT EXISTS (SELECT 1 FROM devices WHERE id = ? AND secret = ?)",
        deviceId,
        secret,
      ),
      ...this.presence(deviceId, family, ip, at, expiresAt),
      stmt(
        "INSERT INTO presence_prefix (device_id, family, prefix) VALUES (?, ?, ?) ON CONFLICT (device_id, family) DO UPDATE SET prefix = excluded.prefix",
        deviceId,
        family,
        prefix,
      ),
    ]);
    await this.recordHealth(deviceId, family, at, health);
  }

  /** Withdraws one family's presence at once. */
  async leave(deviceId: string, family: Family, sig: string, at: number) {
    await this.once(sig, at, [
      stmt(
        "DELETE FROM presence WHERE device_id = ? AND family = ?",
        deviceId,
        family,
      ),
    ]);
  }

  /** Remembers a Gatekeeper fetch signature, so a captured fetch is spent. */
  async fetched(sig: string, at: number) {
    await this.once(sig, at, []);
  }

  /**
   * Applies changes together with remembering the signature that authorised
   * them, so a signature seen before fails the whole write with a ReplayError
   * and changes nothing.
   */
  private async once(sig: string, at: number, changes: Statement[]) {
    try {
      await this.sql.batch([
        stmt("DELETE FROM knock_seen WHERE expires_at <= ?", at),
        stmt(
          "INSERT INTO knock_seen (sig, expires_at) VALUES (?, ?)",
          sig,
          at + REPLAY_SECONDS,
        ),
        ...changes,
      ]);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (message.includes("UNIQUE constraint failed: knock_seen"))
        throw new ReplayError("Signature already used");
      if (message.includes("CHECK constraint failed"))
        throw new ConflictError("Credential changed meanwhile");
      throw error;
    }
  }

  /**
   * Remembers what a Device says about its knocking. It runs after the knock is
   * accepted and never fails it: a knock that got through matters more than the
   * note about how it got through.
   */
  private async recordHealth(
    deviceId: string,
    family: Family,
    at: number,
    health?: KnockHealthReport,
  ) {
    try {
      await this.sql.batch([
        stmt(
          "INSERT INTO knock_health (device_id, family, last_knock, interval_seconds, failures, attempts, reason) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (device_id, family) DO UPDATE SET last_knock = excluded.last_knock, interval_seconds = excluded.interval_seconds, failures = excluded.failures, attempts = excluded.attempts, reason = excluded.reason",
          deviceId,
          family,
          at,
          health?.interval ?? null,
          health?.failures ?? 0,
          health?.attempts ?? 1,
          health?.reason ?? null,
        ),
      ]);
    } catch (error) {
      console.warn(
        "OpenSesame could not record knock health",
        error instanceof Error ? error.message : "unknown error",
      );
    }
  }

  /** Every Device's last reports; empty when the table is not there yet. */
  async knockHealth(): Promise<KnockHealth[]> {
    try {
      const rows = await this.sql.all<Row>(
        "SELECT device_id, family, last_knock, interval_seconds, failures, attempts, reason FROM knock_health",
      );
      return rows.map((r) => ({
        device_id: r.device_id as string,
        family: r.family as Family,
        last_knock: r.last_knock as number,
        interval: r.interval_seconds as number | null,
        failures: r.failures as number,
        attempts: r.attempts as number,
        reason: r.reason as string | null,
      }));
    } catch {
      return [];
    }
  }

  /** Forgets a Device's reports, as its presence is forgotten on rotation. */
  async clearHealth(deviceId: string) {
    try {
      await this.sql.batch([
        stmt("DELETE FROM knock_health WHERE device_id = ?", deviceId),
      ]);
    } catch {
      // Nothing to clear if the table is not there.
    }
  }

  private presence(
    deviceId: string,
    family: Family,
    ip: string,
    at: number,
    expiresAt: number,
  ): Statement[] {
    return [
      stmt("DELETE FROM presence WHERE expires_at <= ?", at),
      stmt(
        "INSERT INTO presence (device_id, family, ip, last_seen, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (device_id, family) DO UPDATE SET ip = excluded.ip, last_seen = excluded.last_seen, expires_at = excluded.expires_at",
        deviceId,
        family,
        ip,
        at,
        expiresAt,
      ),
    ];
  }

  /** Records a Gatekeeper fetch, the time it last applied a list, and which. */
  async synced(
    id: string,
    at: number,
    appliedAt: number | null,
    fingerprint: string,
  ) {
    await this.sql.batch([
      stmt(
        "UPDATE gatekeepers SET last_seen = ?, applied_at = COALESCE(?, applied_at) WHERE id = ?",
        at,
        appliedAt,
        id,
      ),
    ]);
    if (!fingerprint) return;
    try {
      await this.sql.batch([
        stmt(
          "INSERT INTO gatekeeper_applied (id, fingerprint) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET fingerprint = excluded.fingerprint",
          id,
          fingerprint,
        ),
      ]);
    } catch {
      // A database that predates the table: nothing to show, nothing to lose.
    }
  }

  /**
   * Applies an administrative change atomically, guarded by the revision the
   * administrator last saw. Returns the new revision.
   */
  async commit(
    expected: number,
    actor: string,
    action: string,
    entity: string,
    at: number,
    changes: Statement[],
  ): Promise<number> {
    try {
      await this.sql.batch([
        // Inserting any key but 'revision' violates the CHECK constraint, so
        // this fails the whole batch when the revision is not the one the
        // administrator saw. It is what keeps optimistic edits atomic on D1,
        // which has no other compare-and-set primitive. It runs before the
        // bump: afterwards, a write one revision stale would look the same as
        // a write that had just bumped.
        stmt(
          "INSERT INTO meta (key, value) SELECT 'conflict', 0 WHERE (SELECT value FROM meta WHERE key = 'revision') <> ?",
          expected,
        ),
        stmt(
          "UPDATE meta SET value = value + 1 WHERE key = 'revision' AND value = ?",
          expected,
        ),
        ...changes,
        stmt(
          "INSERT INTO audit (at, actor, action, entity) VALUES (?, ?, ?, ?)",
          at,
          actor,
          action,
          entity,
        ),
        stmt(
          "DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT ?)",
          AUDIT_LIMIT,
        ),
      ]);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (message.includes("CHECK constraint failed"))
        throw new ConflictError("Configuration changed; refresh before saving");
      if (message.includes("FOREIGN KEY constraint failed"))
        throw new ConflictError(
          "A referenced record does not exist, or this record is still referenced by another",
        );
      if (message.includes("UNIQUE constraint failed"))
        throw new DuplicateError("ID already exists");
      throw error;
    }
    return expected + 1;
  }
}
