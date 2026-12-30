import { describe, it, expect } from "vitest";
import {
  policySchema,
  observedIP,
  networkOf,
  grantPrefix,
  type Snapshot,
  type Policy,
} from "../src/model";
import { evaluate, active } from "../src/policy";
import {
  sign,
  verify,
  bodyMessage,
  generateServerKey,
  signWithKey,
  fingerprint,
  sha256,
} from "../src/crypto";
import { statements } from "../src/store";
import schema from "../src/schema.sql";

const at = (s: string) => Date.parse(s) / 1000;
function fixture(time: number): Snapshot {
  return {
    users: [{ id: "person", name: "Person", enabled: true }],
    chambers: [
      { id: "chamber-a", name: "Chamber A", enabled: true },
      { id: "chamber-b", name: "Chamber B", enabled: true },
    ],
    devices: [
      {
        id: "laptop",
        name: "Laptop",
        enabled: true,
        user_id: "person",
        presence: {
          "4": {
            ip: "8.8.8.8",
            prefix: 32,
            last_seen: time,
            expires_at: time + 600,
          },
        },
      },
    ],
    policies: [],
  };
}
const grant: Policy = {
  id: "workday",
  name: "Daytime access",
  enabled: true,
  subjects: [{ type: "user", id: "person" }],
  chambers: ["chamber-a"],
  schedule: {
    days: [0, 1, 2, 3, 4, 5, 6],
    start: "08:00",
    end: "20:00",
    timezone: "Asia/Singapore",
  },
};
describe("policy evaluation", () => {
  it("cuts off exactly at the schedule boundary in its timezone", () => {
    const t = at("2026-10-05T19:59:30+08:00"),
      db = fixture(t);
    db.policies = [grant];
    expect(evaluate(db, "chamber-a", t)[0].expires_at).toBe(
      at("2026-10-05T20:00:00+08:00"),
    );
    expect(evaluate(db, "chamber-a", t + 30)).toEqual([]);
    expect(evaluate(db, "chamber-b", t)).toEqual([]);
  });
  it("combines a temporary pass with daytime access, bounded by presence", () => {
    const t = at("2026-10-05T19:59:30+08:00"),
      db = fixture(t);
    db.policies = [
      grant,
      {
        ...grant,
        id: "pass",
        schedule: undefined,
        subjects: [{ type: "device", id: "laptop" }],
        expires_at: new Date((t + 86400) * 1000).toISOString(),
      },
    ];
    expect(evaluate(db, "chamber-a", t)[0].expires_at).toBe(t + 600);
    expect(evaluate(db, "chamber-a", t + 600)).toEqual([]);
  });
  it("revokes one device without removing another authorized device sharing its IP", () => {
    const t = at("2026-10-05T10:00:00+08:00"),
      db = fixture(t);
    db.policies = [grant];
    db.devices.push({ ...structuredClone(db.devices[0]), id: "tablet" });
    expect(evaluate(db, "chamber-a", t)[0].device_ids).toEqual([
      "laptop",
      "tablet",
    ]);
    db.devices[0].enabled = false;
    expect(evaluate(db, "chamber-a", t)[0].device_ids).toEqual(["tablet"]);
    db.users[0].enabled = false;
    expect(evaluate(db, "chamber-a", t)).toEqual([]);
  });
  it("all-chamber grants include future chambers and disabled chambers deny access", () => {
    const t = at("2026-10-05T10:00:00+08:00"),
      db = fixture(t);
    db.policies = [{ ...grant, chambers: "*" }];
    expect(evaluate(db, "chamber-b", t)).toHaveLength(1);
    db.chambers[1].enabled = false;
    expect(evaluate(db, "chamber-b", t)).toEqual([]);
  });
  it("honors pass start/expiry and individual device exceptions", () => {
    const t = at("2026-10-05T22:00:00+08:00"),
      db = fixture(t);
    db.policies = [
      {
        ...grant,
        schedule: undefined,
        subjects: [{ type: "device", id: "laptop" }],
        starts_at: new Date((t + 60) * 1000).toISOString(),
        expires_at: new Date((t + 120) * 1000).toISOString(),
      },
    ];
    expect(evaluate(db, "chamber-a", t)).toEqual([]);
    expect(evaluate(db, "chamber-a", t + 60)[0].expires_at).toBe(t + 120);
    expect(evaluate(db, "chamber-a", t + 120)).toEqual([]);
  });
  it("supports overnight schedules attributed to their starting weekday", () => {
    const p = {
      ...grant,
      schedule: { days: [1], start: "22:00", end: "06:00", timezone: "UTC" },
    };
    expect(active(p, at("2026-10-05T23:00:00Z"))).toBe(true);
    expect(active(p, at("2026-10-06T05:59:00Z"))).toBe(true);
    expect(active(p, at("2026-10-06T06:00:00Z"))).toBe(false);
    expect(active(p, at("2026-10-06T23:00:00Z"))).toBe(false);
  });
  it("expires at a DST jump without ambiguous local date conversion", () => {
    const t = at("2026-03-08T06:59:30Z"),
      db = fixture(t);
    db.policies = [
      {
        ...grant,
        schedule: {
          days: [0],
          start: "01:00",
          end: "03:00",
          timezone: "America/New_York",
        },
      },
    ];
    expect(evaluate(db, "chamber-a", t)[0].expires_at).toBe(
      at("2026-03-08T07:00:00Z"),
    );
  });
  it("keeps grants with different ports or deadlines as independent leases", () => {
    const time = at("2026-10-06T12:00:00Z");
    const db = fixture(time);
    const pass = (
      id: string,
      ports: string[] | undefined,
      minutes: number,
    ): Policy => ({
      id,
      name: id,
      enabled: true,
      subjects: [{ type: "device", id: "laptop" }],
      chambers: ["chamber-a"],
      ...(ports ? { ports } : {}),
      expires_at: new Date((time + minutes * 60) * 1000).toISOString(),
    });
    db.policies = [
      pass("ssh", ["tcp/22"], 1),
      pass("web", ["tcp/443"], 10),
      pass("all", undefined, 3),
    ];
    const entries = evaluate(db, "chamber-a", time);
    expect(entries.map((e) => [e.ports, e.expires_at - time])).toEqual([
      [undefined, 180],
      [["tcp/22"], 60],
      [["tcp/443"], 600],
    ]);
    // The same port set from two policies is one lease until the later one.
    db.policies = [pass("ssh", ["tcp/22"], 1), pass("ssh-long", ["tcp/22"], 5)];
    const merged = evaluate(db, "chamber-a", time);
    expect(merged).toHaveLength(1);
    expect(merged[0].expires_at - time).toBe(300);
    expect(merged[0].policy_ids).toEqual(["ssh", "ssh-long"]);
  });
  it("rejects malformed rules and nonpublic observed addresses", () => {
    expect(() =>
      policySchema.parse({
        ...grant,
        schedule: { ...grant.schedule, timezone: "not/a/timezone" },
      }),
    ).toThrow();
    expect(() =>
      policySchema.parse({
        ...grant,
        schedule: { ...grant.schedule, end: "08:00" },
      }),
    ).toThrow();
    for (const ip of [
      "127.0.0.1",
      "10.0.0.1",
      "::1",
      "::ffff:127.0.0.1",
      "garbage",
    ])
      expect(() => observedIP(ip)).toThrow();
    expect(observedIP("::ffff:8.8.8.8")).toEqual({
      ip: "8.8.8.8",
      family: "4",
    });
  });
  it("splits the schema into executable statements", () => {
    const parts = statements(schema);
    expect(parts.length).toBeGreaterThan(10);
    expect(
      parts.every((s) => s.startsWith("CREATE") || s.startsWith("INSERT")),
    ).toBe(true);
  });
});
describe("wire authentication", () => {
  it("matches the Go rolling HMAC protocol and rejects other purposes and expired signatures", async () => {
    const sig = await sign("secret", "device:laptop:4", 120);
    expect(sig).toBe(
      "7028138bac15b5074508b4c1aba1ba79034b1f28da344447a8744a74d24a0bde",
    );
    expect(await verify("secret", "device:laptop:4", sig, 120)).toBe(true);
    expect(await verify("secret", "device:laptop:6", sig, 120)).toBe(false);
    expect(await verify("secret", "device:laptop:4", sig, 300)).toBe(false);
  });
  it("binds response signatures to exact bytes and caller nonce", async () => {
    const a = await bodyMessage("gatekeeper:gatekeeper-a", "first", "{}");
    const sig = await sign("secret", a, 120);
    expect(
      await verify(
        "secret",
        await bodyMessage("gatekeeper:gatekeeper-a", "second", "{}"),
        sig,
        120,
      ),
    ).toBe(false);
    expect(
      await verify(
        "secret",
        await bodyMessage("gatekeeper:gatekeeper-a", "first", '{"x":1}'),
        sig,
        120,
      ),
    ).toBe(false);
  });
  it("verifies Ed25519 credentials and the server key the same way, bound to the window", async () => {
    const key = await generateServerKey();
    const sig = await signWithKey(key, "knock:device:laptop:4:abc", 120);
    expect(sig).toMatch(/^[a-f0-9]{128}$/);
    expect(
      await verify(key.public_key, "knock:device:laptop:4:abc", sig, 120),
    ).toBe(true);
    expect(
      await verify(key.public_key, "knock:device:laptop:4:abc", sig, 180),
    ).toBe(true);
    expect(
      await verify(key.public_key, "knock:device:laptop:4:abc", sig, 300),
    ).toBe(false);
    expect(
      await verify(key.public_key, "knock:device:laptop:6:abc", sig, 120),
    ).toBe(false);
    const other = await generateServerKey();
    expect(
      await verify(other.public_key, "knock:device:laptop:4:abc", sig, 120),
    ).toBe(false);
    // A shared secret never verifies a key signature, nor the reverse.
    expect(await verify("secret", "knock:device:laptop:4:abc", sig, 120)).toBe(
      false,
    );
  });
  it("fingerprints membership the way the Go agents do", async () => {
    const a = await fingerprint([
      { ip: "203.0.113.5", prefix: 32, expires_at: 1 },
      {
        ip: "2001:db8::",
        prefix: 64,
        ports: ["udp/53", "tcp/22"],
        expires_at: 2,
      },
    ]);
    const b = await fingerprint([
      {
        ip: "2001:db8::",
        prefix: 64,
        ports: ["tcp/22", "udp/53"],
        expires_at: 9,
      },
      { ip: "203.0.113.5", prefix: 32, expires_at: 9 },
    ]);
    expect(a).toBe(b);
    expect(a).toBe(await sha256("2001:db8::/64|tcp/22,udp/53\n203.0.113.5/32"));
  });
  it("masks an address to its granted prefix", () => {
    expect(networkOf("2001:db8:1:2:3:4:5:6", 64)).toBe("2001:db8:1:2::");
    expect(networkOf("203.0.113.77", 24)).toBe("203.0.113.0");
    expect(networkOf("203.0.113.77", 32)).toBe("203.0.113.77");
    expect(grantPrefix("6", 48, 64)).toBe(64);
    expect(grantPrefix("6", 72, 64)).toBe(72);
    expect(grantPrefix("6", undefined, 64)).toBe(128);
    expect(grantPrefix("4", 24, 32)).toBe(32);
  });
});
