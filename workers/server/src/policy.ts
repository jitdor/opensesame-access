import { networkOf, type Snapshot, type Policy, type Entry } from "./model";

const weekdays: Record<string, number> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};
const formats = new Map<string, Intl.DateTimeFormat>();

function scheduled(p: Policy, at: number): boolean {
  if (!p.schedule) return true;
  const s = p.schedule;
  let formatter = formats.get(s.timezone);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-US", {
      timeZone: s.timezone,
      weekday: "short",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    });
    formats.set(s.timezone, formatter);
  }
  const parts = Object.fromEntries(
    formatter.formatToParts(at * 1000).map((x) => [x.type, x.value]),
  );
  const day = weekdays[parts.weekday];
  const minute = Number(parts.hour) * 60 + Number(parts.minute);
  const parse = (v: string) => Number(v.slice(0, 2)) * 60 + Number(v.slice(3));
  const start = parse(s.start),
    end = parse(s.end);
  if (start < end)
    return s.days.includes(day) && minute >= start && minute < end;
  // Overnight periods belong to the day on which they start.
  return (
    (minute >= start && s.days.includes(day)) ||
    (minute < end && s.days.includes((day + 6) % 7))
  );
}

export function active(p: Policy, at: number): boolean {
  return (
    p.enabled &&
    (!p.starts_at || at >= Date.parse(p.starts_at) / 1000) &&
    (!p.expires_at || at < Date.parse(p.expires_at) / 1000) &&
    scheduled(p, at)
  );
}

function deadline(p: Policy, at: number, presenceExpiry: number): number {
  let end = Math.min(
    presenceExpiry,
    p.expires_at ? Date.parse(p.expires_at) / 1000 : Infinity,
  );
  if (p.schedule) {
    // Presence is bounded to ten minutes. Walking UTC minute boundaries handles
    // local midnight and DST transitions without ambiguous local-date arithmetic.
    for (let t = (Math.floor(at / 60) + 1) * 60; t < end; t += 60)
      if (!scheduled(p, t)) {
        end = t;
        break;
      }
  }
  return Math.floor(end);
}

/** Computes one chamber's authorised addresses at time `at` (Unix seconds). */
export function evaluate(db: Snapshot, chamberId: string, at: number): Entry[] {
  if (!db.chambers.some((c) => c.id === chamberId && c.enabled)) return [];
  const entries = new Map<string, Entry>();
  const eligible = db.policies.filter(
    (p) =>
      (p.chambers === "*" || p.chambers.includes(chamberId)) && active(p, at),
  );
  const deadlines = new Map<string, number>();
  for (const d of db.devices) {
    if (!d.enabled || !db.users.some((u) => u.id === d.user_id && u.enabled))
      continue;
    const grants = eligible.filter((p) =>
      p.subjects.some(
        (s) =>
          (s.type === "device" && s.id === d.id) ||
          (s.type === "user" && s.id === d.user_id),
      ),
    );
    for (const presence of Object.values(d.presence)) {
      if (!presence || presence.expires_at <= at) continue;
      const ip = networkOf(presence.ip, presence.prefix);
      for (const p of grants) {
        const key = `${p.id}:${presence.expires_at}`;
        const end = deadlines.get(key) ?? deadline(p, at, presence.expires_at);
        deadlines.set(key, end);
        if (end <= at) continue;
        // One lease per address and port set: grants that open different
        // services expire on their own, so the kernel never keeps a service
        // open past the deadline of the only Policy that opened it. Grants
        // with the same port set merge, and the later deadline is right for
        // them: each one alone opens those ports until then.
        const ports = p.ports ? [...p.ports].sort() : undefined;
        const id = `${ip}/${presence.prefix}|${ports ? ports.join(",") : "*"}`;
        const e = entries.get(id) ?? {
          ip,
          prefix: presence.prefix,
          ...(ports ? { ports } : {}),
          expires_at: 0,
          device_ids: [],
          policy_ids: [],
        };
        e.expires_at = Math.max(e.expires_at, end);
        if (!e.device_ids.includes(d.id)) e.device_ids.push(d.id);
        if (!e.policy_ids.includes(p.id)) e.policy_ids.push(p.id);
        entries.set(id, e);
      }
    }
  }
  const portsKey = (e: Entry) => (e.ports ? e.ports.join(",") : "");
  return [...entries.values()]
    .map((e) => ({
      ...e,
      device_ids: e.device_ids.sort(),
      policy_ids: e.policy_ids.sort(),
    }))
    .sort(
      (a, b) =>
        a.ip.localeCompare(b.ip) ||
        a.prefix - b.prefix ||
        portsKey(a).localeCompare(portsKey(b)),
    );
}
