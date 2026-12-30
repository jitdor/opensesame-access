import { describe, it, expect } from "vitest";
import type { Snapshot, Policy, Gatekeeper } from "../src/model";
import {
  monitorSnapshot,
  knockStatus,
  STALE_FETCH_SECONDS,
} from "../src/monitor";
import type { KnockHealth } from "../src/model";

const at = Date.parse("2026-10-06T12:00:00Z") / 1000;
const iso = (seconds: number) => new Date(seconds * 1000).toISOString();

function fixture(): Snapshot {
  return {
    users: [{ id: "person", name: "Person", enabled: true }],
    chambers: [{ id: "chamber-a", name: "Chamber A", enabled: true }],
    devices: ["laptop", "tablet"].map((id) => ({
      id,
      name: id,
      enabled: true,
      user_id: "person",
      presence: {
        "4": { ip: "8.8.8.8", prefix: 32, last_seen: at, expires_at: at + 600 },
      },
    })),
    policies: ["laptop", "tablet"].map((id, i): Policy => ({
      id: id + "-pass",
      name: id,
      enabled: true,
      subjects: [{ type: "device", id }],
      chambers: ["chamber-a"],
      expires_at: iso(at + (i + 1) * 60),
    })),
  };
}

describe("live monitoring projection", () => {
  it("keeps policy attribution and expiry separate for devices sharing an IP", async () => {
    const snapshot = await monitorSnapshot(fixture(), [], at);
    expect(snapshot.policies.map((p) => p.device_ids)).toEqual([
      ["laptop"],
      ["tablet"],
    ]);
    expect(snapshot.devices[0].access[0].policy_ids).toEqual(["laptop-pass"]);
    expect(snapshot.devices[0].access[0].expires_at).toBe(at + 60);
    expect(snapshot.devices[1].access[0].expires_at).toBe(at + 120);
    expect(snapshot.chambers[0].entries).toHaveLength(1);
  });
  it("separates fresh presence from permission and expires grants at the boundary", async () => {
    const db = fixture();
    const snapshot = await monitorSnapshot(db, [], at + 60);
    expect(snapshot.devices[0].status).toBe("online");
    expect(snapshot.devices[0].access).toEqual([]);
    expect(snapshot.policies[0].status).toBe("expired");
    expect(snapshot.summary.authorized_devices).toBe(1);
    expect((await monitorSnapshot(db, [], at + 600)).devices[0].status).toBe(
      "offline",
    );
    db.users[0].enabled = false;
    expect(
      (await monitorSnapshot(db, [], at)).devices.every(
        (d) => d.status === "disabled" && !d.access.length,
      ),
    ).toBe(true);
  });
  it("reports disabled, upcoming and outside-window rules independently of client presence", async () => {
    const db = fixture(),
      base = db.policies[0];
    db.policies = [
      { ...base, enabled: false },
      { ...base, starts_at: iso(at + 30) },
      {
        ...base,
        schedule: { days: [2], start: "08:00", end: "10:00", timezone: "UTC" },
      },
    ];
    expect(
      (await monitorSnapshot(db, [], at)).policies.map((p) => p.status),
    ).toEqual(["disabled", "upcoming", "outside-window"]);
  });
  it("calls a Gatekeeper in sync only when it fetched recently and applied within one lease", async () => {
    const base: Gatekeeper = {
      id: "gatekeeper-a",
      name: "Gatekeeper A",
      enabled: true,
      chamber_id: "chamber-a",
      last_seen: null,
      applied_fingerprint: null,
      applied_at: null,
    };
    const fleet: Gatekeeper[] = [
      base,
      { ...base, last_seen: at - STALE_FETCH_SECONDS - 1 },
      { ...base, last_seen: at },
      // Answered a minute ago and held since: a long poll, not a silence.
      { ...base, last_seen: at - 65, applied_at: at - 65 },
      { ...base, last_seen: at, applied_at: at - 120 },
      { ...base, last_seen: at, applied_at: at - 30 },
      { ...base, enabled: false, last_seen: at, applied_at: at },
    ];
    const snapshot = await monitorSnapshot(fixture(), fleet, at);
    expect(snapshot.gatekeepers.map((g) => g.status)).toEqual([
      "never-connected",
      "stale",
      "pending-application",
      "in-sync",
      "pending-application",
      "in-sync",
      "disabled",
    ]);
    expect(snapshot.summary.in_sync_gatekeepers).toBe(2);
    expect(snapshot.summary.total_gatekeepers).toBe(7);
  });
  describe("knock health", () => {
    const row = (over: Partial<KnockHealth> = {}): KnockHealth => ({
      device_id: "laptop",
      family: "4",
      last_knock: at - 10,
      interval: 120,
      failures: 0,
      attempts: 1,
      reason: null,
      ...over,
    });
    it("separates never knocked, healthy, degraded and overdue", () => {
      expect(knockStatus([], at).status).toBe("never-connected");
      expect(knockStatus([row()], at).status).toBe("ok");
      expect(knockStatus([row({ failures: 2 })], at).status).toBe("degraded");
      // A retry that worked is not a failure.
      expect(knockStatus([row({ attempts: 3 })], at).status).toBe("ok");
      // Three missed intervals: 360s at the reported 120s.
      expect(knockStatus([row({ last_knock: at - 360 })], at).status).toBe(
        "ok",
      );
      expect(knockStatus([row({ last_knock: at - 361 })], at).status).toBe(
        "overdue",
      );
      // The client's own interval decides, not a fixed one.
      expect(
        knockStatus([row({ interval: 540, last_knock: at - 361 })], at).status,
      ).toBe("ok");
      // A tiny interval is not taken literally: retries alone can outlast it.
      expect(
        knockStatus([row({ interval: 3, last_knock: at - 100 })], at).status,
      ).toBe("ok");
      expect(
        knockStatus([row({ interval: 3, last_knock: at - 181 })], at).status,
      ).toBe("overdue");
      // Without a reported interval the default of two minutes applies.
      expect(
        knockStatus([row({ interval: null, last_knock: at - 361 })], at).status,
      ).toBe("overdue");
    });
    it("judges a Device by its newest knock across address families", () => {
      const rows = [
        row({ family: "6", last_knock: at - 4000 }),
        row({ family: "4", last_knock: at - 20 }),
      ];
      expect(knockStatus(rows, at)).toMatchObject({
        status: "ok",
        last_knock: at - 20,
      });
    });
    it("warns about a silent Device while it still has access", async () => {
      const db = fixture();
      const rows = [
        row({ device_id: "laptop", last_knock: at - 400 }),
        row({ device_id: "tablet", last_knock: at - 30 }),
      ];
      const snapshot = await monitorSnapshot(db, [], at, rows);
      // Presence lasts ten minutes, so the laptop is still online.
      expect(snapshot.devices.map((d) => d.status)).toEqual([
        "online",
        "online",
      ]);
      expect(snapshot.devices.map((d) => d.knock.alert)).toEqual([true, false]);
      expect(snapshot.summary.silent_devices).toBe(1);
    });
    it("does not alarm for a disabled or a not-yet-installed Device", async () => {
      const db = fixture();
      db.devices[0].enabled = false;
      const rows = [row({ device_id: "laptop", last_knock: at - 4000 })];
      const snapshot = await monitorSnapshot(db, [], at, rows);
      expect(snapshot.devices[0].knock.alert).toBe(false);
      expect(snapshot.devices[1].knock).toMatchObject({
        status: "never-connected",
        alert: false,
      });
      expect(snapshot.summary.silent_devices).toBe(0);
    });
  });
});
