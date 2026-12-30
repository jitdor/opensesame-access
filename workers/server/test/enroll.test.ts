import { SELF } from "cloudflare:test";
import { beforeAll, describe, it, expect } from "vitest";
import { prepare } from "./helpers";

const base = "http://localhost";
let revision = 0;

async function req(path: string, method = "GET", body?: unknown) {
  return SELF.fetch(base + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      Origin: base,
      "If-Match": String(revision),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}
async function enroll(body: unknown) {
  const r = await req("/admin/api/enroll", "POST", body);
  if (r.ok) revision = ((await r.clone().json()) as any).revision;
  return r;
}
async function state() {
  return (await (await req("/admin/api/state")).json()) as any;
}

beforeAll(prepare);

describe.sequential("Guided enrollment", () => {
  it("enrolls a Device with a new owner and a Device-only policy in one revision", async () => {
    const before = (await state()).revision;
    revision = before;
    await req("/admin/api/chambers", "POST", {
      id: "lab",
      name: "Lab",
      enabled: true,
    }).then(async (r) => {
      expect(r.status).toBe(201);
      revision = ((await r.json()) as any).revision;
    });
    const r = await enroll({
      type: "device",
      user: { id: "ada", name: "Ada" },
      device: { id: "ada-laptop", name: "Ada's laptop" },
      access: { chambers: ["lab"] },
    });
    expect(r.status).toBe(201);
    const body = (await r.json()) as any;
    expect(body.credential).toMatch(/\S{20,}/);
    expect(body.revision).toBe(before + 2);
    const s = await state();
    expect(JSON.stringify(s)).not.toContain(body.credential);
    expect(s.users.map((u: any) => u.id)).toContain("ada");
    expect(s.devices.find((d: any) => d.id === "ada-laptop").user_id).toBe(
      "ada",
    );
    const policy = s.policies.find(
      (p: any) => p.subjects[0]?.id === "ada-laptop",
    );
    expect(policy.id).toMatch(/^[A-Za-z0-9_-]{1,64}$/);
    expect(policy.subjects).toEqual([{ type: "device", id: "ada-laptop" }]);
    expect(policy.chambers).toEqual(["lab"]);
    expect(s.audit[0]).toMatchObject({
      action: "POST enroll/device",
      entity: "ada-laptop",
    });
  });

  it("enrolls a Device for an existing owner without a policy", async () => {
    const r = await enroll({
      type: "device",
      user: { existing: "ada" },
      device: { id: "ada-phone", name: "Phone" },
    });
    expect(r.status).toBe(201);
    const s = await state();
    expect(s.devices.map((d: any) => d.id)).toContain("ada-phone");
    expect(s.policies.some((p: any) => p.subjects[0]?.id === "ada-phone")).toBe(
      false,
    );
  });

  it("gives each access grant its own policy ID, whatever already exists", async () => {
    // A hand-made policy that happens to use the ID the wizard once derived.
    const manual = await req("/admin/api/policies", "POST", {
      id: "device-access-grace-laptop",
      name: "Made by hand",
      enabled: true,
      subjects: [{ type: "user", id: "ada" }],
      chambers: ["lab"],
    });
    expect(manual.status).toBe(201);
    revision = ((await manual.json()) as any).revision;
    const grace = await enroll({
      type: "device",
      user: { existing: "ada" },
      device: { id: "grace-laptop", name: "Grace" },
      access: { chambers: ["lab"] },
    });
    expect(grace.status).toBe(201);

    // Long IDs that agree up to the last character must not collide either.
    const long = "d".repeat(63);
    for (const tail of ["1", "2"])
      expect(
        (
          await enroll({
            type: "device",
            user: { existing: "ada" },
            device: { id: long + tail, name: "Long " + tail },
            access: { chambers: "*" },
          })
        ).status,
      ).toBe(201);

    const s = await state();
    const granted = (device: string) =>
      s.policies.filter((p: any) =>
        p.subjects.some((x: any) => x.id === device),
      );
    expect(granted("grace-laptop")).toHaveLength(1);
    expect(s.policies.map((p: any) => p.id)).toContain(
      "device-access-grace-laptop",
    );
    const ids = ["grace-laptop", long + "1", long + "2"].flatMap((d) =>
      granted(d).map((p: any) => p.id),
    );
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of s.policies.map((p: any) => p.id))
      expect(id).toMatch(/^[A-Za-z0-9_-]{1,64}$/);
  });

  it("enrolls a Gatekeeper into a new or an existing Chamber", async () => {
    expect(
      (
        await enroll({
          type: "gatekeeper",
          chamber: { id: "dmz", name: "DMZ" },
          gatekeeper: { id: "gk-dmz", name: "DMZ gatekeeper" },
        })
      ).status,
    ).toBe(201);
    expect(
      (
        await enroll({
          type: "gatekeeper",
          chamber: { existing: "dmz" },
          gatekeeper: { id: "gk-dmz-2", name: "Second" },
        })
      ).status,
    ).toBe(201);
    const s = await state();
    expect(s.chambers.map((c: any) => c.id)).toContain("dmz");
    expect(
      s.gatekeepers.filter((g: any) => g.chamber_id === "dmz"),
    ).toHaveLength(2);
  });

  it("changes nothing when any part of the enrollment is refused", async () => {
    const before = await state();
    // The Device ID is taken, so the new owner must not be left behind.
    expect(
      (
        await enroll({
          type: "device",
          user: { id: "grace", name: "Grace" },
          device: { id: "ada-phone", name: "Duplicate" },
        })
      ).status,
    ).toBe(409);
    // A missing owner.
    expect(
      (
        await enroll({
          type: "device",
          user: { existing: "nobody" },
          device: { id: "orphan", name: "Orphan" },
        })
      ).status,
    ).toBe(409);
    // A policy naming a Chamber that is absent.
    expect(
      (
        await enroll({
          type: "device",
          user: { id: "grace", name: "Grace" },
          device: { id: "grace-laptop", name: "Laptop" },
          access: { chambers: ["absent"] },
        })
      ).status,
    ).toBe(409);
    const after = await state();
    expect(after.revision).toBe(before.revision);
    expect(after.users).toEqual(before.users);
    expect(after.devices).toEqual(before.devices);
    expect(after.policies).toEqual(before.policies);
  });

  it("rejects malformed requests and stale revisions", async () => {
    for (const body of [
      { type: "device", user: { existing: "ada" } },
      { type: "device", user: { id: "x" }, device: { id: "y", name: "Y" } },
      {
        type: "device",
        user: { existing: "ada" },
        device: { id: "y", name: "Y" },
        extra: true,
      },
      { type: "chamber", chamber: { id: "z", name: "Z" } },
    ])
      expect((await enroll(body)).status).toBe(400);
    const stale = revision;
    revision = stale - 1;
    expect(
      (
        await enroll({
          type: "device",
          user: { existing: "ada" },
          device: { id: "late", name: "Late" },
        })
      ).status,
    ).toBe(409);
    revision = stale;
    expect((await req("/admin/api/enroll")).status).toBe(405);
  });
});
