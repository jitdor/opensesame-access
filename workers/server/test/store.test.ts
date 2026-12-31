import { env, runInDurableObject } from "cloudflare:test";
import { describe, it, expect } from "vitest";
import {
  Store,
  durableSql,
  d1Sql,
  stmt,
  ConflictError,
  ReplayError,
  type Sql,
} from "../src/store";
import { handle } from "../src/app";
import { prepare, clock } from "./helpers";

/** The store of the mode under test, in an object of its own in DO mode. */
async function withStore(fn: (store: Store, sql: Sql) => Promise<void>) {
  if (env.STORAGE === "d1") {
    await prepare();
    const sql = d1Sql(env.DB!);
    return fn(new Store(sql), sql);
  }
  const stub = env.ENVIRONMENT.get(env.ENVIRONMENT.idFromName("store-test"));
  return runInDurableObject(stub, (_, state) => {
    const sql = durableSql(state.storage);
    return fn(new Store(sql), sql);
  });
}

const sig = () => crypto.randomUUID();

describe("Store writes that race an administrative change", () => {
  it("does not let a knock verified under a replaced credential restore presence", () =>
    withStore(async (store) => {
      const at = clock();
      const rev = await store.revision();
      await store.commit(rev, "test", "setup", "racer", at, [
        stmt("INSERT INTO users (id, name, enabled) VALUES ('racer', 'R', 1)"),
        stmt(
          "INSERT INTO devices (id, name, enabled, user_id, secret) VALUES ('racer', 'R', 1, 'racer', 'old')",
        ),
      ]);
      // A rotation lands after the knock was verified under "old".
      await store.commit(rev + 1, "test", "rotate", "racer", at, [
        stmt("UPDATE devices SET secret = 'new' WHERE id = 'racer'"),
        stmt("DELETE FROM presence WHERE device_id = 'racer'"),
      ]);
      await expect(
        store.knock("racer", "old", "4", "8.8.8.8", 32, sig(), at, at + 60),
      ).rejects.toBeInstanceOf(ConflictError);
      const present = async () =>
        (await store.snapshot(at)).devices.find((d) => d.id === "racer")!
          .presence;
      expect(await present()).toEqual({});
      // Under the current credential the same knock goes through.
      await store.knock("racer", "new", "4", "8.8.8.8", 32, sig(), at, at + 60);
      expect((await present())["4"]?.ip).toBe("8.8.8.8");
    }));

  it("does not spend an enrollment code on a record that no longer exists", () =>
    withStore(async (store) => {
      const at = clock();
      const rev = await store.revision();
      // A code left behind, as by a deletion that did not withdraw it.
      await store.commit(rev, "test", "setup", "gone", at, [
        stmt(
          "INSERT INTO enrollments (kind, id, code, expires_at) VALUES ('gatekeepers', 'gone', 'c0de', ?)",
          at + 600,
        ),
      ]);
      await expect(
        store.completeEnrollment(
          "gatekeepers",
          "gone",
          "c0de",
          "ed25519:" + "0".repeat(64),
          at,
        ),
      ).rejects.toBeInstanceOf(ReplayError);
      expect(await store.enrollment("gatekeepers", "gone")).toBeDefined();
      await store.commit(
        rev + 1,
        "test",
        "withdraw",
        "gone",
        at,
        await store.withdrawEnrollment("gatekeepers", "gone"),
      );
      expect(await store.enrollment("gatekeepers", "gone")).toBeUndefined();
    }));

  it.each(["devices", "gatekeepers"] as const)(
    "does not let an enrollment code redeemed as %s are rotated replace the new credential",
    (kind) =>
      withStore(async (store, sql) => {
        const at = clock();
        const id = "rotate-" + kind;
        const key = "ed25519:" + "0".repeat(64);
        const rev = await store.revision();
        await store.commit(rev, "test", "setup", id, at, [
          ...(kind === "devices"
            ? [
                stmt(
                  "INSERT INTO users (id, name, enabled) VALUES (?, 'U', 1)",
                  id,
                ),
                stmt(
                  "INSERT INTO devices (id, name, enabled, user_id, secret) VALUES (?, 'D', 1, ?, 'old')",
                  id,
                  id,
                ),
              ]
            : [
                stmt(
                  "INSERT INTO chambers (id, name, enabled) VALUES (?, 'C', 1)",
                  id,
                ),
                stmt(
                  "INSERT INTO gatekeepers (id, name, enabled, chamber_id, secret) VALUES (?, 'G', 1, ?, 'old')",
                  id,
                  id,
                ),
              ]),
          stmt(
            "INSERT INTO enrollments (kind, id, code, expires_at) VALUES (?, ?, 'c0de', ?)",
            kind,
            id,
            at + 600,
          ),
        ]);
        // The machine redeems its code the moment the rotation has committed,
        // before the rotation's request does anything else.
        let redemption: unknown = "not attempted";
        const racing: Sql = {
          all: (q, ...params) => sql.all(q, ...params),
          async batch(statements) {
            await sql.batch(statements);
            if (redemption !== "not attempted") return;
            redemption = await store
              .completeEnrollment(kind, id, "c0de", key, at)
              .then(
                () => "accepted",
                (error) => error,
              );
          },
        };
        const response = await handle(
          new Request(`http://localhost/admin/api/${kind}/${id}/credential`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: "http://localhost",
              "If-Match": String(rev + 1),
            },
            body: "{}",
          }),
          new Store(racing),
          "test",
        );
        expect(response.status).toBe(201);
        const { credential } = (await response.json()) as any;
        expect(redemption).toBeInstanceOf(ReplayError);
        const [row] = await sql.all<{ secret: string }>(
          `SELECT secret FROM ${kind} WHERE id = ?`,
          id,
        );
        expect(row.secret).toBe(credential);
        expect(await store.enrollment(kind, id)).toBeUndefined();
      }),
  );

  it("withdraws nothing where the enrollments table is missing, and hides no other error", async () => {
    const failing = (message: string) =>
      new Store({
        all: () => Promise.reject(new Error(message)),
        batch: () => Promise.resolve(),
      });
    expect(
      await failing("no such table: enrollments").withdrawEnrollment(
        "devices",
        "x",
      ),
    ).toEqual([]);
    await expect(
      failing("database is locked").withdrawEnrollment("devices", "x"),
    ).rejects.toThrow("database is locked");
  });
});
