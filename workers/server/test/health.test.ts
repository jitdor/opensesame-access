import { SELF, env } from "cloudflare:test";
import { beforeAll, describe, it, expect } from "vitest";
import { prepare, clock, nonce, signedRequest, agent } from "./helpers";

const base = "http://localhost";
let revision = 0,
  secret = "";

async function req(
  path: string,
  method = "GET",
  body?: unknown,
  extra: Record<string, string> = {},
) {
  return SELF.fetch(base + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      Origin: base,
      "If-Match": String(revision),
      ...extra,
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}
async function save(kind: string, record: unknown) {
  const r = await req("/admin/api/" + kind, "POST", record);
  expect(r.status).toBe(201);
  const b = (await r.json()) as any;
  revision = b.revision;
  return b;
}
async function state() {
  return (await (await req("/admin/api/state")).json()) as any;
}
async function knock(health?: unknown, family = "4", ip = "8.8.8.8") {
  const signed = await signedRequest("knock", secret, "laptop", family, {
    nonce: nonce(),
    ...(health === undefined ? {} : { health }),
  });
  return SELF.fetch(base + "/v1/devices/laptop/knock", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": ip,
      ...signed.headers,
    },
    body: signed.body,
  });
}
const laptop = async () =>
  (await state()).devices.find((d: any) => d.id === "laptop");

beforeAll(async () => {
  await prepare();
  await save("users", { id: "person", name: "Person", enabled: true });
  secret = (
    await save("devices", {
      id: "laptop",
      name: "Laptop",
      user_id: "person",
      enabled: true,
    })
  ).credential;
});

describe.sequential("Knock health", () => {
  it("has nothing to say about a Device that has not knocked", async () => {
    expect((await laptop()).knock.status).toBe("never-connected");
  });

  it("takes a knock from a client that reports nothing", async () => {
    expect((await knock()).status).toBe(200);
    const k = (await laptop()).knock;
    expect(k.status).toBe("ok");
    expect(k.interval).toBeNull();
    expect(k.last_knock).toBeGreaterThan(clock() - 5);
  });

  it("records what a client reports about its own knocking", async () => {
    expect(
      (await knock({ interval: 120, failures: 0, attempts: 1 })).status,
    ).toBe(200);
    expect((await laptop()).knock).toMatchObject({
      status: "ok",
      interval: 120,
      failures: 0,
      attempts: 1,
      reason: null,
    });
    expect(
      (
        await knock({
          interval: 120,
          failures: 3,
          attempts: 2,
          reason: "timeout",
        })
      ).status,
    ).toBe(200);
    expect((await laptop()).knock).toMatchObject({
      status: "degraded",
      failures: 3,
      attempts: 2,
      reason: "timeout",
    });
    const monitor = (await (await req("/admin/api/monitor")).json()) as any;
    expect(monitor.devices[0].knock).toMatchObject({
      status: "degraded",
      alert: true,
    });
    expect(monitor.summary.silent_devices).toBe(0);
  });

  it("judges the worst of the address families that are still knocking", async () => {
    // The IPv4 report above still stands, so IPv6 doing well does not hide it.
    expect(
      (
        await knock(
          { interval: 60, failures: 0, attempts: 1 },
          "6",
          "2001:4860::1",
        )
      ).status,
    ).toBe(200);
    expect((await laptop()).knock).toMatchObject({
      status: "degraded",
      failures: 3,
      interval: 60,
    });
    expect(
      (await knock({ interval: 60, failures: 0, attempts: 1 })).status,
    ).toBe(200);
    expect((await laptop()).knock).toMatchObject({ status: "ok", failures: 0 });
  });

  it("refuses a malformed report without spending the knock", async () => {
    for (const health of [
      { interval: 0, failures: 0, attempts: 1 },
      { interval: 120, failures: -1, attempts: 1 },
      { interval: 120, failures: 0, attempts: 1, reason: "weather" },
      { interval: 120, failures: 0, attempts: 1, extra: true },
      { interval: 99999, failures: 0, attempts: 1 },
      "ok",
    ])
      expect((await knock(health)).status).toBe(400);
    // The report is signed with the rest of the body: edited in transit, the
    // knock no longer verifies.
    const signed = await signedRequest("knock", secret, "laptop", "4", {
      nonce: nonce(),
      health: { interval: 120, failures: 0, attempts: 1 },
    });
    const forged = await SELF.fetch(base + "/v1/devices/laptop/knock", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "8.8.8.8",
        ...signed.headers,
      },
      body: signed.body.replace('"failures":0', '"failures":7'),
    });
    expect(forged.status).toBe(403);
    expect((await laptop()).knock.failures).not.toBe(7);
    void agent;
  });

  it("forgets a Device's reports when its credential is rotated", async () => {
    const r = await req("/admin/api/devices/laptop/credential", "POST", {});
    expect(r.status).toBe(201);
    const body = (await r.json()) as any;
    revision = body.revision;
    secret = body.credential;
    expect((await laptop()).knock.status).toBe("never-connected");
  });

  it("still takes knocks when the health table is missing", async () => {
    // A D1 database that has not re-run schema.sql after an upgrade.
    if (env.STORAGE !== "d1" || !env.DB) return;
    await env.DB.prepare("DROP TABLE knock_health").run();
    expect(
      (await knock({ interval: 120, failures: 0, attempts: 1 })).status,
    ).toBe(200);
    expect((await laptop()).knock.status).toBe("never-connected");
    expect((await req("/admin/api/monitor")).status).toBe(200);
  });
});
