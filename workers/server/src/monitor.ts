import {
  type Snapshot,
  type Policy,
  type Gatekeeper,
  type KnockHealth,
  LEASE_SECONDS,
} from "./model";
import { active, evaluate } from "./policy";
import { fingerprint, type Lease } from "./crypto";

/**
 * A Gatekeeper that has not been answered for this long is reported stale.
 * Above the longest hold (60s), so a healthy long-polling Gatekeeper, whose
 * next answer can be that far off, is not.
 */
export const STALE_FETCH_SECONDS = 90;

/**
 * A Device that has missed this many of its own knock intervals in a row is
 * reported overdue. Presence outlasts several default intervals, so this warns
 * while the Device still has access rather than after it has lost it.
 */
export const OVERDUE_INTERVALS = 3;
/**
 * No client is judged against less than this. A cycle that retries can take
 * most of a minute to get through, so an interval of a few seconds (a test
 * setting) must not make a healthy client look silent.
 */
export const MIN_JUDGED_INTERVAL_SECONDS = 60;
/** The interval assumed for a client that does not say how often it knocks. */
export const DEFAULT_KNOCK_INTERVAL_SECONDS = 120;

/**
 * How one Device's knocking looks: never seen, healthy, still knocking but
 * only after failed attempts, or gone quiet for longer than it should be.
 */
export function knockStatus(rows: KnockHealth[], at: number) {
  const newest = Math.max(0, ...rows.map((r) => r.last_knock));
  if (!rows.length)
    return {
      status: "never-connected" as const,
      last_knock: null,
      interval: null,
      failures: 0,
      attempts: 0,
      reason: null,
    };
  // A cycle knocks every address family at once, so their reports land within
  // moments of each other. Judge the families that are still knocking and take
  // the worst of them; one that went quiet long ago (a host that lost IPv6)
  // does not speak for the Device.
  const lead = rows.find((r) => r.last_knock === newest)!;
  const window = lead.interval ?? DEFAULT_KNOCK_INTERVAL_SECONDS;
  const current = rows.filter((r) => newest - r.last_knock <= window);
  const worst = current.reduce((a, r) => (r.failures > a.failures ? r : a));
  const intervals = current.flatMap((r) => (r.interval ? [r.interval] : []));
  const interval = intervals.length ? Math.min(...intervals) : null;
  const judged = Math.max(
    interval ?? DEFAULT_KNOCK_INTERVAL_SECONDS,
    MIN_JUDGED_INTERVAL_SECONDS,
  );
  const status =
    at - newest > OVERDUE_INTERVALS * judged
      ? ("overdue" as const)
      : worst.failures > 0
        ? ("degraded" as const)
        : ("ok" as const);
  return {
    status,
    last_knock: newest,
    interval,
    failures: worst.failures,
    attempts: Math.max(...current.map((r) => r.attempts)),
    reason: worst.reason,
  };
}

function policyStatus(policy: Policy, at: number) {
  if (!policy.enabled) return "disabled";
  if (policy.expires_at && Date.parse(policy.expires_at) / 1000 <= at)
    return "expired";
  if (policy.starts_at && Date.parse(policy.starts_at) / 1000 > at)
    return "upcoming";
  return active(policy, at) ? "active" : "outside-window";
}

export function gatekeeperStatus(g: Gatekeeper, at: number) {
  if (!g.enabled) return "disabled";
  if (g.last_seen === null) return "never-connected";
  if (at - g.last_seen > STALE_FETCH_SECONDS) return "stale";
  // A lease is at most 120s, so an application older than that means the host
  // is fetching but no longer installing what it fetches.
  if (g.applied_at === null || at - g.applied_at >= LEASE_SECONDS)
    return "pending-application";
  return "in-sync";
}

/** The membership fingerprint of a chamber's current list, as a Gatekeeper reports it. */
export function chamberFingerprint(db: Snapshot, chamber: string, at: number) {
  return fingerprint(
    evaluate(db, chamber, at).map((e): Lease => ({
      ip: e.ip,
      prefix: e.prefix,
      ...(e.ports ? { ports: e.ports } : {}),
      expires_at: e.expires_at,
    })),
  );
}

// A read-only projection for the live dashboard. Each subject is evaluated on
// its own, so shared-IP aggregation cannot attribute someone else's grant or
// expiry to this Device or Policy.
export async function monitorSnapshot(
  db: Snapshot,
  gatekeepers: Gatekeeper[],
  at: number,
  health: KnockHealth[] = [],
) {
  const policies = db.policies.map((policy) => {
    const devices = new Set<string>();
    const chambers = db.chambers.filter(
      (c) =>
        c.enabled &&
        (policy.chambers === "*" || policy.chambers.includes(c.id)),
    );
    for (const chamber of chambers)
      for (const entry of evaluate(
        { ...db, policies: [policy] },
        chamber.id,
        at,
      ))
        entry.device_ids.forEach((id) => devices.add(id));
    return {
      id: policy.id,
      name: policy.name,
      status: policyStatus(policy, at),
      device_ids: [...devices].sort(),
      chamber_ids: chambers.map((c) => c.id),
      starts_at: policy.starts_at,
      expires_at: policy.expires_at,
      schedule: policy.schedule,
    };
  });
  const devices = db.devices.map((device) => {
    const owner = db.users.find((u) => u.id === device.user_id);
    const presence = Object.values(device.presence).filter(
      (p) => p && p.expires_at > at,
    );
    const access = db.chambers.flatMap((chamber) =>
      evaluate({ ...db, devices: [device] }, chamber.id, at).map((entry) => ({
        chamber_id: chamber.id,
        ...entry,
      })),
    );
    const status =
      !device.enabled || !owner?.enabled
        ? "disabled"
        : presence.length
          ? "online"
          : "offline";
    const knock = knockStatus(
      health.filter((h) => h.device_id === device.id),
      at,
    );
    return {
      id: device.id,
      name: device.name,
      user_id: device.user_id,
      status,
      knock: {
        ...knock,
        // A disabled Device is meant to be quiet, and one that has never
        // knocked is still being installed; neither is an alarm.
        alert:
          status !== "disabled" &&
          (knock.status === "overdue" || knock.status === "degraded"),
      },
      last_seen:
        Math.max(
          0,
          ...Object.values(device.presence).map((p) => p?.last_seen ?? 0),
        ) || null,
      presence,
      access,
    };
  });
  const current = new Map<string, string>();
  for (const c of db.chambers)
    current.set(c.id, await chamberFingerprint(db, c.id, at));
  const fleet = gatekeepers.map((g) => ({
    id: g.id,
    name: g.name,
    chamber_id: g.chamber_id,
    status: gatekeeperStatus(g, at),
    last_seen: g.last_seen,
    applied_at: g.applied_at,
    credential: g.credential ?? "secret",
    // The list it reports holding is not the chamber's current one. Expected
    // for a poll interval after a change; a sign of trouble beyond that.
    drift:
      g.applied_fingerprint !== null &&
      g.applied_fingerprint !== current.get(g.chamber_id),
  }));
  return {
    generated_at: at,
    refresh_seconds: 5,
    summary: {
      online_devices: devices.filter((d) => d.status === "online").length,
      authorized_devices: devices.filter((d) => d.access.length > 0).length,
      silent_devices: devices.filter(
        (d) => d.status !== "disabled" && d.knock.status === "overdue",
      ).length,
      active_policies: policies.filter((p) => p.status === "active").length,
      in_sync_gatekeepers: fleet.filter((g) => g.status === "in-sync").length,
      total_gatekeepers: fleet.length,
    },
    policies,
    devices,
    gatekeepers: fleet,
    chambers: db.chambers.map((c) => ({
      id: c.id,
      name: c.name,
      enabled: c.enabled,
      entries: evaluate(db, c.id, at),
    })),
  };
}
