import { z } from "zod";
import ipaddr from "ipaddr.js";

export const PRESENCE_SECONDS = 600;
/** The knock cadence recommended to clients unless configured otherwise. */
export const DEFAULT_KNOCK_INTERVAL_SECONDS = 120;
/** How long a one-time enrollment code is good for. */
export const ENROLLMENT_SECONDS = 900;

/** Deployment settings the policy server reads from its bindings. */
export interface Config {
  knockInterval: number;
  /** The widest network a knock may lease per family (32/128: one address). */
  minPrefix: Record<Family, number>;
}
export const defaultConfig = (): Config => ({
  knockInterval: DEFAULT_KNOCK_INTERVAL_SECONDS,
  minPrefix: { "4": 32, "6": 128 },
});

export const id = z.string().regex(/^[A-Za-z0-9_-]{1,64}$/);
const base = {
  id,
  name: z.string().trim().min(1).max(100),
  enabled: z.boolean(),
};
export const userSchema = z.object(base).strict();
export const deviceSchema = z.object({ ...base, user_id: id }).strict();
export const chamberSchema = z.object(base).strict();
export const gatekeeperSchema = z.object({ ...base, chamber_id: id }).strict();
const timestamp = z.string().datetime({ offset: true });
export const scheduleSchema = z
  .object({
    days: z.array(z.number().int().min(0).max(6)).min(1).max(7),
    start: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
    end: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
    timezone: z
      .string()
      .min(1)
      .max(100)
      .refine((t) => {
        try {
          new Intl.DateTimeFormat("en", { timeZone: t });
          return true;
        } catch {
          return false;
        }
      }, "Invalid IANA timezone"),
  })
  .strict()
  .refine(
    (s) => s.start !== s.end,
    "Equal schedule times are ambiguous; omit schedule for all-day access",
  );
export const chamberTargets = z.union([
  z.literal("*"),
  z.array(id).min(1).max(100),
]);
/** A service a Policy may be limited to: "tcp/22" or "udp/51820". */
export const port = z
  .string()
  .regex(/^(tcp|udp)\/([1-9]\d{0,4})$/)
  .refine((p) => Number(p.split("/")[1]) <= 65535, "Port out of range");
export const policySchema = z
  .object({
    ...base,
    subjects: z
      .array(z.object({ type: z.enum(["user", "device"]), id }).strict())
      .min(1)
      .max(100),
    chambers: chamberTargets,
    starts_at: timestamp.optional(),
    expires_at: timestamp.optional(),
    schedule: scheduleSchema.optional(),
    /** Services this Policy opens; omitted means every port the rules cover. */
    ports: z.array(port).min(1).max(32).optional(),
  })
  .strict()
  .refine(
    (p) =>
      !p.starts_at ||
      !p.expires_at ||
      Date.parse(p.starts_at) < Date.parse(p.expires_at),
    "Expiry must follow start",
  );

export type User = z.infer<typeof userSchema>;
export type Chamber = z.infer<typeof chamberSchema>;
export type Policy = z.infer<typeof policySchema>;
export type Family = "4" | "6";
export interface Presence {
  ip: string;
  /** The network leased for this presence (32 or 128: the address alone). */
  prefix: number;
  last_seen: number;
  expires_at: number;
}
/** Which kind of credential a Device or Gatekeeper authenticates with. */
export type CredentialKind = "secret" | "key";
export type Device = z.infer<typeof deviceSchema> & {
  presence: Partial<Record<Family, Presence>>;
  credential?: CredentialKind;
};
export type Gatekeeper = z.infer<typeof gatekeeperSchema> & {
  last_seen: number | null;
  applied_at: number | null;
  /** The fingerprint of the list the Gatekeeper last reported applying. */
  applied_fingerprint: string | null;
  credential?: CredentialKind;
};

/** Everything policy evaluation reads. Secrets are never part of it. */
export interface Snapshot {
  users: User[];
  devices: Device[];
  chambers: Chamber[];
  policies: Policy[];
}

/** One authorised address, with the devices and policies that justify it. */
export interface Entry {
  ip: string;
  prefix: number;
  /** Services opened; absent when any granting Policy opens every port. */
  ports?: string[];
  expires_at: number;
  device_ids: string[];
  policy_ids: string[];
}

export const LEASE_SECONDS = 120;
/**
 * How long an accepted knock signature is remembered. A signature verifies in
 * the minute it was made for and the one on either side, so up to three
 * minutes; the fourth is slack.
 */
export const REPLAY_SECONDS = 240;

/** Why a client says its knocks failed before one got through. */
export const KNOCK_REASONS = [
  "timeout",
  "network",
  "no-route",
  "rate-limited",
  "server-error",
  "refused",
  "clock-skew",
] as const;
/**
 * What a client reports about its own knocking: how often it means to knock,
 * how many cycles failed outright before this one, how many attempts this one
 * took, and why the last failure happened. It rides in the knock body, so it is
 * covered by the knock's signature like every other field, but it is
 * diagnostics to show an administrator and nothing more; no decision about
 * access reads it.
 */
export const knockHealthSchema = z
  .object({
    interval: z.number().int().min(1).max(86400),
    failures: z.number().int().min(0).max(100000),
    attempts: z.number().int().min(1).max(100),
    reason: z.enum(KNOCK_REASONS).optional(),
  })
  .strict();
export type KnockHealthReport = z.infer<typeof knockHealthSchema>;

const label = z.string().trim().max(96);
/** The body of a knock. Every field is covered by the signature over the exact bytes. */
export const knockRequestSchema = z
  .object({
    nonce: z.string().regex(/^[a-f0-9]{32}$/),
    node: label.optional(),
    name: label.optional(),
    ttl: z.number().int().min(0).max(86400).optional(),
    prefix: z.number().int().min(0).max(128).optional(),
    health: knockHealthSchema.optional(),
  })
  .strict();
export type KnockRequest = z.infer<typeof knockRequestSchema>;
export const leaveRequestSchema = z
  .object({ nonce: z.string().regex(/^[a-f0-9]{32}$/), node: label.optional() })
  .strict();
export const enrollRequestSchema = z
  .object({
    code: z.string().regex(/^[a-f0-9]{24}$/),
    public_key: z.string().regex(/^ed25519:[a-f0-9]{64}$/),
  })
  .strict();
/** One Device's stored report for one address family. */
export interface KnockHealth {
  device_id: string;
  family: Family;
  last_knock: number;
  interval: number | null;
  failures: number;
  attempts: number;
  reason: string | null;
}

export function observedIP(raw: string | null): { ip: string; family: Family } {
  if (!raw || !ipaddr.isValid(raw))
    throw new Error("Missing or invalid observed IP");
  const ip = ipaddr.process(raw);
  // Reject private, loopback, multicast, link-local, reserved and unspecified addresses.
  if (ip.range() !== "unicast")
    throw new Error("Observed IP must be public unicast");
  return { ip: ip.toString(), family: ip.kind() === "ipv4" ? "4" : "6" };
}

export const exactPrefix = (family: Family) => (family === "4" ? 32 : 128);

/**
 * The prefix a knock is granted: never wider than the deployment's floor,
 * never wider than an address of the family, exact when nothing was asked.
 */
export function grantPrefix(
  family: Family,
  requested: number | undefined,
  floor: number,
): number {
  const exact = exactPrefix(family);
  if (!requested || requested > exact) return exact;
  return Math.max(requested, Math.min(floor, exact));
}

/** The network address of `ip` under `prefix`, so a leased network is one lease. */
export function networkOf(ip: string, prefix: number): string {
  const addr = ipaddr.parse(ip);
  const bytes = addr.toByteArray();
  if (prefix >= bytes.length * 8) return addr.toString();
  for (let i = 0; i < bytes.length; i++) {
    const bits = prefix - i * 8;
    if (bits >= 8) continue;
    bytes[i] = bits <= 0 ? 0 : bytes[i] & (0xff << (8 - bits)) & 0xff;
  }
  return ipaddr.fromByteArray(bytes).toString();
}
