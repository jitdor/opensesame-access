import { SELF, env } from "cloudflare:test";
import { beforeAll, describe, it, expect } from "vitest";
import {
  sign,
  verify,
  verifyKey,
  bodyMessage,
  gatekeeperScope,
  fingerprint,
  generateServerKey,
  signWithKey,
} from "../src/crypto";
import {
  prepare,
  clock,
  nonce,
  agent,
  signedRequest,
  fetchHeaders,
} from "./helpers";

let revision = 0,
  deviceSecret: string,
  agentSecret: string,
  secondAgentSecret: string,
  serverKey: string;
const base = "http://localhost";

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
async function change(path: string, method: string, body?: unknown) {
  const r = await req(path, method, body);
  if (r.ok) revision = ((await r.clone().json()) as any).revision;
  return r;
}
async function state() {
  return (await (await req("/admin/api/state")).json()) as any;
}
async function list(
  secret = agentSecret,
  id = "gatekeeper-a",
  applied = 0,
  opts: { since?: number; wait?: number; hash?: string } = {},
) {
  const f = await fetchHeaders(secret, id, { applied, ...opts });
  const res = await SELF.fetch(
    `${base}/v1/gatekeepers/${id}/allowlist${f.query}`,
    { headers: f.headers },
  );
  return { res, nonce: f.nonce };
}
/** A knock: a fresh nonce in a body signed over its exact bytes. */
async function knockBody(
  secret: string,
  family = "4",
  extra: Record<string, unknown> = {},
) {
  return signedRequest("knock", secret, "laptop", family, {
    nonce: nonce(),
    ...extra,
  });
}
async function post(
  path: string,
  signed: { body: string; headers: Record<string, string> },
  ip = "8.8.8.8",
) {
  return SELF.fetch(base + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": ip,
      ...signed.headers,
    },
    body: signed.body,
  });
}
async function knock(
  secret: string,
  ip = "8.8.8.8",
  family = "4",
  extra: Record<string, unknown> = {},
) {
  return post(
    "/v1/devices/laptop/knock",
    await knockBody(secret, family, extra),
    ip,
  );
}
const sans = (b: any) => {
  const { server_time, ...rest } = b;
  return rest;
};

beforeAll(prepare);

describe.sequential("Workers server", () => {
  it("serves the portal at / and nowhere else", async () => {
    const page = await SELF.fetch(base + "/");
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("Admin Portal");
    // Every Portal page is this one shell, so one footer covers them all.
    expect(html).toContain("Copyright © JITDOR 2026");
    expect(page.headers.get("Content-Security-Policy")).toContain(
      "frame-ancestors 'none'",
    );
    expect((await SELF.fetch(base + "/app.js")).status).toBe(200);
    expect((await SELF.fetch(base + "/wizard.js")).status).toBe(200);
    const admin = await SELF.fetch(base + "/admin", { redirect: "manual" });
    expect(admin.status).toBe(302);
    expect(admin.headers.get("Location")).toBe(base + "/");
    expect((await SELF.fetch(base + "/admin/anything")).status).toBe(404);
    expect((await SELF.fetch(base + "/healthz")).status).toBe(200);
  });
  it("enrolls entities, enforces references and never exposes credentials", async () => {
    await save("users", { id: "person", name: "Person", enabled: true });
    await save("chambers", {
      id: "chamber-a",
      name: "Chamber A",
      enabled: true,
    });
    // Chamber names no longer collide with routes: "admin" is an ordinary ID.
    await save("chambers", {
      id: "admin",
      name: "Admin network",
      enabled: true,
    });
    deviceSecret = (
      await save("devices", {
        id: "laptop",
        name: "Laptop",
        user_id: "person",
        enabled: true,
      })
    ).credential;
    agentSecret = (
      await save("gatekeepers", {
        id: "gatekeeper-a",
        name: "Gatekeeper A",
        chamber_id: "chamber-a",
        enabled: true,
      })
    ).credential;
    secondAgentSecret = (
      await save("gatekeepers", {
        id: "gatekeeper-b",
        name: "Gatekeeper B",
        chamber_id: "chamber-a",
        enabled: true,
      })
    ).credential;
    await save("policies", {
      id: "access",
      name: "Access",
      enabled: true,
      subjects: [{ type: "user", id: "person" }],
      chambers: ["chamber-a"],
    });
    const s = await state();
    expect(s.devices[0].secret).toBeUndefined();
    expect(s.gatekeepers[0].secret).toBeUndefined();
    expect(JSON.stringify(s)).not.toContain(deviceSecret);
    expect(s.revision).toBe(revision);
    expect(s.policies[0].chambers).toEqual(["chamber-a"]);
    expect(s.protocol).toBe(2);
    expect(s.knock_interval).toBe(90);
    expect(s.server_key).toMatch(/^ed25519:[a-f0-9]{64}$/);
    expect(s.devices[0].credential).toBe("secret");
    serverKey = s.server_key;
    expect(
      ((await (await req("/admin/api/server-key")).json()) as any).public_key,
    ).toBe(serverKey);
    expect(
      (
        await req("/admin/api/devices", "POST", {
          id: "bad",
          name: "Bad",
          enabled: true,
          user_id: "absent",
        })
      ).status,
    ).toBe(409);
    expect(
      (
        await req("/admin/api/users", "POST", {
          id: "person",
          name: "Again",
          enabled: true,
        })
      ).status,
    ).toBe(409);
    expect(
      (
        await req("/admin/api/users/ghost", "PUT", {
          id: "ghost",
          name: "Ghost",
          enabled: true,
        })
      ).status,
    ).toBe(404);
    // DELETE names its record in the path; on a collection it creates nothing.
    expect(
      (
        await req("/admin/api/users", "DELETE", {
          id: "ghost",
          name: "Ghost",
          enabled: true,
        })
      ).status,
    ).toBe(404);
    expect((await req("/admin/api/users/person", "DELETE")).status).toBe(409);
    expect((await state()).revision).toBe(revision);
  });
  it("tells an agent from another protocol generation to upgrade", async () => {
    const signed = await knockBody(deviceSecret);
    delete (signed.headers as any)["X-OpenSesame-Protocol"];
    const r = await post("/v1/devices/laptop/knock", signed);
    expect(r.status).toBe(426);
    const b = (await r.json()) as any;
    expect(b.error).toBe("protocol_version");
    expect(b.supported).toEqual([2]);
    expect(b.server_time).toBeGreaterThan(0);
    expect(r.headers.get("X-OpenSesame-Protocol")).toBe("2");
    expect(r.headers.get("X-OpenSesame-Time")).toMatch(/^\d+$/);
  });
  it("accepts a signed knock and serves the same leases to every Gatekeeper of the chamber", async () => {
    expect((await knock("wrong")).status).toBe(403);
    expect((await knock(deviceSecret, "10.0.0.1")).status).toBe(403);
    const ok = await knock(deviceSecret, "8.8.8.8", "4", {
      node: "laptop-1",
      name: "Laptop",
    });
    expect(ok.status).toBe(200);
    const reply = (await ok.json()) as any;
    expect(reply.ok).toBe(true);
    expect(reply.presence_expires_at).toBeGreaterThan(clock());
    expect(reply.address).toBe("8.8.8.8");
    expect(reply.family).toBe("4");
    expect(reply.prefix).toBe(32);
    expect(reply.interval).toBe(90);
    expect(reply.chambers).toEqual(["chamber-a"]);
    // Presence is not configuration: knocks leave the revision alone.
    expect((await state()).revision).toBe(revision);
    const { res, nonce: n } = await list();
    expect(res.status).toBe(200);
    const body = await res.text();
    const message = await bodyMessage(gatekeeperScope("gatekeeper-a"), n, body);
    expect(
      await verify(
        agentSecret,
        message,
        res.headers.get("X-OpenSesame-Sig")!,
        clock(),
      ),
    ).toBe(true);
    expect(
      await verifyKey(
        serverKey,
        message,
        res.headers.get("X-OpenSesame-Server-Sig")!,
        clock(),
      ),
    ).toBe(true);
    const payload = JSON.parse(body);
    expect(Object.keys(payload).sort()).toEqual([
      "chamber",
      "entries",
      "fingerprint",
      "issued_at",
      "lease_until",
      "protocol",
    ]);
    expect(payload.protocol).toBe(2);
    expect(payload.chamber).toBe("chamber-a");
    expect(payload.entries).toHaveLength(1);
    expect(payload.entries[0]).toEqual({
      ip: "8.8.8.8",
      prefix: 32,
      expires_at: payload.entries[0].expires_at,
    });
    expect(payload.entries[0].expires_at).toBeLessThanOrEqual(clock() + 120);
    expect(payload.entries[0].expires_at).toBeGreaterThan(clock() + 100);
    expect(payload.lease_until).toBeLessThanOrEqual(clock() + 120);
    expect(payload.fingerprint).toBe(await fingerprint(payload.entries));
    const other = await list(secondAgentSecret, "gatekeeper-b");
    const otherPayload = (await other.res.json()) as any;
    // The same leases, each capped at the second fetch's own clock, which may
    // have ticked past the first's.
    expect(otherPayload.fingerprint).toBe(payload.fingerprint);
    expect(otherPayload.entries).toEqual(
      payload.entries.map((e: any) => ({
        ...e,
        expires_at: expect.any(Number),
      })),
    );
    expect(otherPayload.entries[0].expires_at).toBeGreaterThanOrEqual(
      payload.entries[0].expires_at,
    );
    expect(otherPayload.entries[0].expires_at).toBeLessThanOrEqual(
      clock() + 120,
    );
    const s = await state();
    expect(s.lists["chamber-a"][0].device_ids).toEqual(["laptop"]);
    expect(s.lists["chamber-a"][0].expires_at).toBeGreaterThan(clock() + 500);
    expect(s.lists["admin"]).toEqual([]);
  });
  it("accepts each knock once, from whichever address it is posted", async () => {
    const signed = await knockBody(deviceSecret);
    expect(
      (await post("/v1/devices/laptop/knock", signed, "8.8.8.8")).status,
    ).toBe(200);
    // The signature has no address in it: posted again from elsewhere it would
    // otherwise move the Device's presence to the replaying address.
    const replay = await post("/v1/devices/laptop/knock", signed, "1.1.1.1");
    expect(replay.status).toBe(403);
    expect(((await replay.json()) as any).error).toBe("invalid_credentials");
    const s = await state();
    expect(s.lists["chamber-a"].map((e: any) => e.ip)).toEqual(["8.8.8.8"]);
    // The next genuine knock carries a new nonce and is unaffected.
    expect((await knock(deviceSecret)).status).toBe(200);
  });
  it("signs the whole body, so nothing in it can be altered or moved", async () => {
    const noNonce = await signedRequest(
      "knock",
      deviceSecret,
      "laptop",
      "4",
      {},
    );
    expect((await post("/v1/devices/laptop/knock", noNonce)).status).toBe(400);
    const signed = await knockBody(deviceSecret, "4", { name: "Laptop" });
    const altered = {
      ...signed,
      body: signed.body.replace("Laptop", "Server"),
    };
    expect((await post("/v1/devices/laptop/knock", altered)).status).toBe(403);
    const swapped = {
      ...signed,
      body: signed.body.replace(JSON.parse(signed.body).nonce, nonce()),
    };
    expect((await post("/v1/devices/laptop/knock", swapped)).status).toBe(403);
    // A v4 signature does not serve a v6 knock, nor a knock a leave.
    expect(
      (await post("/v1/devices/laptop/knock", signed, "2001:4860:4860::8888"))
        .status,
    ).toBe(403);
    expect(
      [400, 403].includes(
        (await post("/v1/devices/laptop/leave", signed)).status,
      ),
    ).toBe(true);
    const leaveSigned = await signedRequest(
      "leave",
      deviceSecret,
      "laptop",
      "4",
      {
        nonce: nonce(),
      },
    );
    expect((await post("/v1/devices/laptop/knock", leaveSigned)).status).toBe(
      403,
    );
  });
  it("answers every credential failure alike, so identifiers cannot be probed", async () => {
    const unknownDevice = await post(
      "/v1/devices/nobody/knock",
      await knockBody(deviceSecret),
    );
    const wrongSignature = await knock("wrong");
    expect(unknownDevice.status).toBe(403);
    expect(wrongSignature.status).toBe(403);
    expect(sans(await unknownDevice.json())).toEqual(
      sans(await wrongSignature.json()),
    );

    const unknownGatekeeper = await list(agentSecret, "gatekeeper-missing");
    const wrongSecret = await list("wrong");
    expect(unknownGatekeeper.res.status).toBe(403);
    expect(wrongSecret.res.status).toBe(403);
    expect(sans(await unknownGatekeeper.res.json())).toEqual(
      sans(await wrongSecret.res.json()),
    );
  });
  it("does not mistake inherited object properties for collections", async () => {
    for (const name of [
      "constructor",
      "toString",
      "__proto__",
      "hasOwnProperty",
    ])
      for (const method of ["POST", "PUT", "DELETE"])
        expect((await req("/admin/api/" + name, method, {})).status).toBe(404);
  });
  it("binds a fetch to its nonce and parameters, and accepts it once", async () => {
    const f = await fetchHeaders(agentSecret, "gatekeeper-a", { wait: 0 });
    const url = `${base}/v1/gatekeepers/gatekeeper-a/allowlist${f.query}`;
    expect((await SELF.fetch(url, { headers: f.headers })).status).toBe(200);
    // The same fetch again is a replay, however it was captured.
    expect((await SELF.fetch(url, { headers: f.headers })).status).toBe(403);
    // Any parameter changed under the same signature fails to verify.
    const g = await fetchHeaders(agentSecret, "gatekeeper-a", { wait: 0 });
    expect(
      (
        await SELF.fetch(
          `${base}/v1/gatekeepers/gatekeeper-a/allowlist?version=0&wait=5`,
          {
            headers: g.headers,
          },
        )
      ).status,
    ).toBe(403);
  });
  it("records when a Gatekeeper fetched, when it last applied a list and which", async () => {
    const before = (await state()).gatekeepers.find(
      (g: any) => g.id === "gatekeeper-a",
    );
    expect(before.last_seen).toBeGreaterThan(0);
    expect(before.applied_at).toBeNull();
    expect(before.applied_fingerprint).toBeNull();
    const applied = clock() - 5;
    const current = (await (await list()).res.json()) as any;
    expect(
      (
        await list(agentSecret, "gatekeeper-a", applied, {
          hash: current.fingerprint,
        })
      ).res.status,
    ).toBe(200);
    const after = (await state()).gatekeepers.find(
      (g: any) => g.id === "gatekeeper-a",
    );
    expect(after.applied_at).toBe(applied);
    expect(after.applied_fingerprint).toBe(current.fingerprint);
    // A signature over a different applied time does not verify.
    const f = await fetchHeaders(agentSecret, "gatekeeper-a", { applied });
    const forged = await SELF.fetch(
      `${base}/v1/gatekeepers/gatekeeper-a/allowlist${f.query}`,
      {
        headers: { ...f.headers, "X-OpenSesame-Applied": String(applied + 1) },
      },
    );
    expect(forged.status).toBe(403);
    const monitor = (await (await req("/admin/api/monitor")).json()) as any;
    expect(
      monitor.gatekeepers.find((g: any) => g.id === "gatekeeper-a").drift,
    ).toBe(false);
  });
  it("holds a fetch until the chamber changes, where one object sees every change", async () => {
    const current = (await (await list()).res.json()) as any;
    const started = Date.now();
    const held = list(agentSecret, "gatekeeper-a", 0, {
      wait: 5,
      hash: current.fingerprint,
    });
    // Many isolates serve D1 mode, so nothing holds the fetch: it is answered
    // at once, and is let finish before the leave so it cannot race it.
    if (env.STORAGE === "d1") await held;
    // A leave changes the list while the fetch is held.
    else await new Promise((r) => setTimeout(r, 300));
    const leave = await signedRequest("leave", deviceSecret, "laptop", "4", {
      nonce: nonce(),
      node: "laptop-1",
    });
    expect((await post("/v1/devices/laptop/leave", leave)).status).toBe(200);
    const { res } = await held;
    const elapsed = Date.now() - started;
    const payload = (await res.json()) as any;
    if (env.STORAGE === "d1") {
      expect(payload.entries).toHaveLength(1);
    } else {
      expect(elapsed).toBeGreaterThanOrEqual(250);
      expect(elapsed).toBeLessThan(4000);
      expect(payload.entries).toEqual([]);
    }
    expect(((await (await list()).res.json()) as any).entries).toEqual([]);
    // The leave was spent with its signature, like a knock.
    expect((await post("/v1/devices/laptop/leave", leave)).status).toBe(403);
    expect((await knock(deviceSecret)).status).toBe(200);
  });
  it("leases a network when asked, within the deployment's floor", async () => {
    const r = await knock(deviceSecret, "2001:4860:4860:1234:5:6:7:8", "6", {
      prefix: 48,
      ttl: 30,
    });
    expect(r.status).toBe(200);
    const reply = (await r.json()) as any;
    expect(reply.prefix).toBe(64);
    expect(reply.presence_expires_at).toBeLessThanOrEqual(clock() + 30);
    const payload = (await (await list()).res.json()) as any;
    const v6 = payload.entries.find((e: any) => e.prefix === 64);
    expect(v6.ip).toBe("2001:4860:4860:1234::");
    expect(v6.expires_at).toBeLessThanOrEqual(clock() + 30);
    const v4 = (await (
      await knock(deviceSecret, "8.8.8.8", "4", { prefix: 24 })
    ).json()) as any;
    expect(v4.prefix).toBe(32);
  });
  it("ends a held fetch when a lease shorter than the bound is extended", async () => {
    const v6 = "2001:4860:4860:1234:5:6:7:8";
    const short = (p: any) => p.entries.find((e: any) => e.prefix === 64);
    expect(
      (await knock(deviceSecret, v6, "6", { prefix: 64, ttl: 20 })).status,
    ).toBe(200);
    const current = (await (await list()).res.json()) as any;
    const started = Date.now();
    const held = list(agentSecret, "gatekeeper-a", 0, {
      wait: 5,
      hash: current.fingerprint,
    });
    if (env.STORAGE === "d1") await held;
    else await new Promise((r) => setTimeout(r, 300));
    // The same lease for longer: the fingerprint, which ignores deadlines, is
    // unchanged, but the Gatekeeper's copy would lapse before the hold ended.
    expect(
      (await knock(deviceSecret, v6, "6", { prefix: 64, ttl: 40 })).status,
    ).toBe(200);
    const payload = (await (await held).res.json()) as any;
    expect(payload.fingerprint).toBe(current.fingerprint);
    if (env.STORAGE !== "d1") {
      expect(Date.now() - started).toBeLessThan(4000);
      expect(short(payload).expires_at).toBeGreaterThan(
        short(current).expires_at,
      );
    }
  });
  it("scopes a lease to ports when every granting policy does", async () => {
    // Named twice, a port or a Chamber is still one.
    await save("policies", {
      id: "ssh-only",
      name: "SSH only",
      enabled: true,
      subjects: [{ type: "device", id: "laptop" }],
      chambers: ["admin", "admin"],
      ports: ["tcp/22", "udp/51820", "tcp/22"],
    });
    const admin = (
      await save("gatekeepers", {
        id: "gatekeeper-admin",
        name: "Admin gatekeeper",
        chamber_id: "admin",
        enabled: true,
      })
    ).credential;
    const payload = (await (
      await list(admin, "gatekeeper-admin")
    ).res.json()) as any;
    const v4 = payload.entries.find((e: any) => e.prefix === 32);
    expect(v4.ports).toEqual(["tcp/22", "udp/51820"]);
    const sshOnly = (await state()).policies.find(
      (p: any) => p.id === "ssh-only",
    );
    expect(sshOnly.ports).toEqual(["tcp/22", "udp/51820"]);
    expect(sshOnly.chambers).toEqual(["admin"]);
    // A second policy without ports opens every port for the same address.
    await save("policies", {
      id: "everything",
      name: "Everything",
      enabled: true,
      subjects: [{ type: "user", id: "person" }],
      chambers: ["admin"],
    });
    const wide = (await (
      await list(admin, "gatekeeper-admin")
    ).res.json()) as any;
    expect(
      wide.entries.find((e: any) => e.prefix === 32).ports,
    ).toBeUndefined();
    expect(wide.fingerprint).not.toBe(payload.fingerprint);
    expect(
      (
        await req("/admin/api/policies", "POST", {
          ...{
            id: "bad-port",
            name: "Bad",
            enabled: true,
            subjects: [{ type: "device", id: "laptop" }],
            chambers: ["admin"],
            ports: ["icmp/1"],
          },
        })
      ).status,
    ).toBe(400);
    await change("/admin/api/policies/everything", "DELETE");
    await change("/admin/api/policies/ssh-only", "DELETE");
    await change("/admin/api/gatekeepers/gatekeeper-admin", "DELETE");
  });
  it("enrols a key pair under a one-time code and verifies it ever after", async () => {
    const key = await generateServerKey(); // any Ed25519 pair will do
    const issue = await change(
      "/admin/api/devices/laptop/enrollment",
      "POST",
      {},
    );
    expect(issue.status).toBe(201);
    const { code, expires_at } = (await issue.json()) as any;
    expect(code).toMatch(/^[a-f0-9]{24}$/);
    expect(expires_at).toBeGreaterThan(clock());
    // The old credential still works until the code is redeemed.
    expect((await knock(deviceSecret)).status).toBe(200);
    const enrol = (body: unknown) =>
      SELF.fetch(base + "/v1/devices/laptop/enroll", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...agent },
        body: JSON.stringify(body),
      });
    expect(
      (await enrol({ code: "0".repeat(24), public_key: key.public_key }))
        .status,
    ).toBe(403);
    const done = await enrol({ code, public_key: key.public_key });
    expect(done.status).toBe(200);
    expect(((await done.json()) as any).server_key).toBe(serverKey);
    // Spent: the code does not work twice, the old secret is dead, and the
    // Device starts over.
    expect((await enrol({ code, public_key: key.public_key })).status).toBe(
      403,
    );
    expect((await knock(deviceSecret)).status).toBe(403);
    expect((await state()).devices[0].presence).toEqual({});
    expect((await state()).devices[0].credential).toBe("key");
    const keyed = await signedRequest(
      "knock",
      key.public_key,
      "laptop",
      "4",
      { nonce: nonce() },
      (m) => signWithKey(key, m, clock()),
    );
    expect((await post("/v1/devices/laptop/knock", keyed)).status).toBe(200);
    expect((await post("/v1/devices/laptop/knock", keyed)).status).toBe(403);
    // A Gatekeeper on a key pair gets replies signed by the server key alone.
    const gk = await change(
      "/admin/api/gatekeepers/gatekeeper-b/enrollment",
      "POST",
      {},
    );
    const gkCode = ((await gk.json()) as any).code;
    const gkKey = await generateServerKey();
    expect(
      (
        await SELF.fetch(base + "/v1/gatekeepers/gatekeeper-b/enroll", {
          method: "POST",
          headers: { "Content-Type": "application/json", ...agent },
          body: JSON.stringify({ code: gkCode, public_key: gkKey.public_key }),
        })
      ).status,
    ).toBe(200);
    expect((await list(secondAgentSecret, "gatekeeper-b")).res.status).toBe(
      403,
    );
    const f = await fetchHeaders(gkKey.public_key, "gatekeeper-b", {}, (m) =>
      signWithKey(gkKey, m, clock()),
    );
    const res = await SELF.fetch(
      `${base}/v1/gatekeepers/gatekeeper-b/allowlist${f.query}`,
      {
        headers: f.headers,
      },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("X-OpenSesame-Sig")).toBeNull();
    const body = await res.text();
    expect(
      await verifyKey(
        serverKey,
        await bodyMessage(gatekeeperScope("gatekeeper-b"), f.nonce, body),
        res.headers.get("X-OpenSesame-Server-Sig")!,
        clock(),
      ),
    ).toBe(true);
    // Rotation issues a fresh shared secret again.
    const rotated = await change(
      "/admin/api/devices/laptop/credential",
      "POST",
      {},
    );
    deviceSecret = ((await rotated.json()) as any).credential;
    expect((await knock(deviceSecret)).status).toBe(200);
    expect((await state()).devices[0].credential).toBe("secret");
  });
  it("serves live status to administrators only, without credentials or revision changes", async () => {
    // A fresh report, so the status does not depend on how long ago the
    // earlier tests applied a list.
    await list(agentSecret, "gatekeeper-a", clock());
    const response = await req("/admin/api/monitor");
    expect(response.status).toBe(200);
    const snapshot = (await response.json()) as any;
    expect(snapshot.summary.online_devices).toBe(1);
    expect(snapshot.summary.authorized_devices).toBe(1);
    expect(snapshot.devices[0].access[0].policy_ids).toEqual(["access"]);
    expect(snapshot.gatekeepers[0].status).toBe("in-sync");
    expect(snapshot.gatekeepers[1].status).toBe("pending-application");
    expect(snapshot.gatekeepers[1].credential).toBe("key");
    expect(snapshot.policies[0].device_ids).toEqual(["laptop"]);
    expect(
      snapshot.chambers.find((c: any) => c.id === "chamber-a").entries,
    ).toHaveLength(1);
    expect(JSON.stringify(snapshot)).not.toContain(deviceSecret);
    expect(JSON.stringify(snapshot)).not.toContain(agentSecret);
    expect((await state()).revision).toBe(revision);
    expect(
      (await SELF.fetch("https://public.example/admin/api/monitor")).status,
    ).toBe(403);
    expect((await SELF.fetch("https://public.example/monitor.js")).status).toBe(
      403,
    );
    expect((await SELF.fetch(base + "/monitor.js")).status).toBe(200);
  });
  it("serves the bundled typefaces behind the same sign-in, and nothing else under /fonts", async () => {
    const font = "/fonts/geist-600.woff2";
    const ok = await SELF.fetch(base + font);
    expect(ok.status).toBe(200);
    expect((await ok.arrayBuffer()).byteLength).toBeGreaterThan(1000);
    expect((await SELF.fetch("https://public.example" + font)).status).toBe(
      403,
    );
    // Only the listed files: the licence texts beside them are not Portal assets.
    expect((await SELF.fetch(base + "/fonts/LICENSE-geist.txt")).status).toBe(
      404,
    );
    // The sheet stays within the page's policy: no remote font or style hosts.
    const css = await (await SELF.fetch(base + "/style.css")).text();
    expect(css).not.toMatch(/https?:\/\//);
    expect(css).not.toContain("@import");
  });
  it("serves the icon without sign-in, so the sign-in page and an install can use it", async () => {
    for (const host of [base, "https://public.example"]) {
      const ok = await SELF.fetch(host + "/favicon.svg");
      expect(ok.status).toBe(200);
      expect(await ok.text()).toContain("<svg");
    }
  });
  it("previews an unsaved rule without publishing it", async () => {
    const preview = await req("/admin/api/preview", "POST", {
      at: new Date().toISOString(),
      policy: {
        id: "access",
        name: "Access",
        enabled: false,
        subjects: [{ type: "user", id: "person" }],
        chambers: ["chamber-a"],
      },
    });
    expect(((await preview.json()) as any).lists["chamber-a"]).toEqual([]);
    expect(((await (await list()).res.json()) as any).entries).toHaveLength(1);
  });
  it("revokes on disable and records the administrative actor", async () => {
    const r = await change("/admin/api/users/person", "PUT", {
      id: "person",
      name: "Person",
      enabled: false,
    });
    expect(r.status).toBe(200);
    expect(((await (await list()).res.json()) as any).entries).toEqual([]);
    expect((await knock(deviceSecret)).status).toBe(403);
    const s = await state();
    expect(s.audit[0].actor).toBe("local-development");
    expect(s.audit[0].action).toBe("PUT users");
    await change("/admin/api/users/person", "PUT", {
      id: "person",
      name: "Person",
      enabled: true,
    });
  });
  it("rejects credential misuse, stale or missing revisions and unsafe origins", async () => {
    expect((await list(deviceSecret)).res.status).toBe(403);
    expect((await list(agentSecret, "gatekeeper-b")).res.status).toBe(403);
    expect(
      (
        await req(
          "/admin/api/users/person",
          "PUT",
          { id: "person", name: "Person", enabled: true },
          { "If-Match": "0" },
        )
      ).status,
    ).toBe(409);
    expect(
      (
        await req(
          "/admin/api/users/person",
          "PUT",
          { id: "person", name: "Person", enabled: true },
          { "If-Match": "" },
        )
      ).status,
    ).toBe(428);
    expect(
      (
        await req(
          "/admin/api/users",
          "POST",
          { id: "intruder", name: "Intruder", enabled: true },
          { Origin: "https://evil.example" },
        )
      ).status,
    ).toBe(403);
    const remote = await SELF.fetch("https://public.example/admin/api/state", {
      headers: { "X-OpenSesame-Admin": "forged" },
    });
    expect(remote.status).toBe(403);
    expect((await state()).users).toHaveLength(1);
  });
  it("rotates a credential, clears old presence and rejects the previous key", async () => {
    const r = await change("/admin/api/devices/laptop/credential", "POST", {});
    expect(r.status).toBe(201);
    const body = (await r.json()) as any;
    expect(body.credential).not.toBe(deviceSecret);
    expect((await state()).devices[0].presence).toEqual({});
    expect((await knock(deviceSecret)).status).toBe(403);
    deviceSecret = body.credential;
    expect((await knock(deviceSecret)).status).toBe(200);
  });
  it("replaces a policy's targets on update and expires a temporary pass without a knock", async () => {
    let r = await change("/admin/api/policies/access", "PUT", {
      id: "access",
      name: "Access",
      enabled: true,
      subjects: [{ type: "user", id: "person" }],
      chambers: ["admin"],
    });
    expect(r.status).toBe(200);
    expect((await state()).policies[0].chambers).toEqual(["admin"]);
    expect(((await (await list()).res.json()) as any).entries).toEqual([]);
    const pass = (end: number) => ({
      id: "short-pass",
      name: "Short pass",
      enabled: true,
      subjects: [{ type: "device", id: "laptop" }],
      chambers: ["chamber-a"],
      expires_at: new Date(end * 1000).toISOString(),
    });
    // Ample time to see the pass's deadline in the lease, then shortened to
    // run out on its own a moment later.
    const end = clock() + 30;
    await save("policies", pass(end));
    const current = (await (await list()).res.json()) as any;
    expect(current.entries[0].expires_at).toBe(end);
    const soon = clock() + 2;
    expect(
      (await change("/admin/api/policies/short-pass", "PUT", pass(soon)))
        .status,
    ).toBe(200);
    await new Promise((resolve) =>
      setTimeout(resolve, Math.max(0, soon * 1000 - Date.now()) + 300),
    );
    expect(((await (await list()).res.json()) as any).entries).toEqual([]);
    r = await change("/admin/api/policies/short-pass", "DELETE");
    expect(r.status).toBe(200);
    expect((await state()).policies).toHaveLength(1);
  });
  it("withdraws a pending enrollment code on rotation and on deletion", async () => {
    await save("devices", {
      id: "spare",
      name: "Spare",
      user_id: "person",
      enabled: true,
    });
    const key = await generateServerKey();
    const issue = async () =>
      (
        (await (
          await change("/admin/api/devices/spare/enrollment", "POST", {})
        ).json()) as any
      ).code as string;
    const enrol = (code: string) =>
      SELF.fetch(base + "/v1/devices/spare/enroll", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...agent },
        body: JSON.stringify({ code, public_key: key.public_key }),
      });
    let code = await issue();
    expect(
      (await change("/admin/api/devices/spare/credential", "POST", {})).status,
    ).toBe(201);
    expect((await enrol(code)).status).toBe(403);
    code = await issue();
    expect((await change("/admin/api/devices/spare", "DELETE")).status).toBe(
      200,
    );
    expect((await enrol(code)).status).toBe(403);
    // Nor does it bind a key to a record made later under the same ID.
    await save("devices", {
      id: "spare",
      name: "Spare",
      user_id: "person",
      enabled: true,
    });
    expect((await enrol(code)).status).toBe(403);
    expect(
      (await state()).devices.find((d: any) => d.id === "spare").credential,
    ).toBe("secret");
    expect((await change("/admin/api/devices/spare", "DELETE")).status).toBe(
      200,
    );
  });
  it("deletes records once nothing references them", async () => {
    expect((await req("/admin/api/chambers/admin", "DELETE")).status).toBe(409);
    expect((await change("/admin/api/policies/access", "DELETE")).status).toBe(
      200,
    );
    expect((await change("/admin/api/chambers/admin", "DELETE")).status).toBe(
      200,
    );
    expect((await change("/admin/api/devices/laptop", "DELETE")).status).toBe(
      200,
    );
    expect((await change("/admin/api/users/person", "DELETE")).status).toBe(
      200,
    );
    const s = await state();
    expect(s.users).toEqual([]);
    expect(s.devices).toEqual([]);
    expect(s.chambers.map((c: any) => c.id)).toEqual(["chamber-a"]);
  });
});
