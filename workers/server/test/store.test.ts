import { env, runInDurableObject } from "cloudflare:test";
import { describe, it, expect } from "vitest";
import {
  Store,
  durableSql,
  d1Sql,
  stmt,
  ConflictError,
  ReplayError,
} from "../src/store";
import { prepare, clock } from "./helpers";

/** The store of the mode under test, in an object of its own in DO mode. */
async function withStore(fn: (store: Store) => Promise<void>) {
  if (env.STORAGE === "d1") {
    await prepare();
    return fn(new Store(d1Sql(env.DB!)));
  }
  const stub = env.ENVIRONMENT.get(env.ENVIRONMENT.idFromName("store-test"));
  return runInDurableObject(stub, (_, state) =>
    fn(new Store(durableSql(state.storage))),
  );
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
      await store.forgetEnrollment("gatekeepers", "gone");
      expect(await store.enrollment("gatekeepers", "gone")).toBeUndefined();
    }));
});
