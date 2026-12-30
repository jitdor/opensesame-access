const encoder = new TextEncoder();

/** The wire protocol generation this server speaks. */
export const PROTOCOL = 2;

export async function hmac(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return hex(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
}
export function hex(buffer: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(buffer)]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}
export function unhex(s: string): Uint8Array {
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
}
/** A fresh shared-secret credential: 32 random bytes, hex. */
export function credential(): string {
  return hex(crypto.getRandomValues(new Uint8Array(32)));
}
/** A one-time enrollment code: 12 random bytes, hex. */
export function enrollmentCode(): string {
  return hex(crypto.getRandomValues(new Uint8Array(12)));
}
export async function sha256(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  return hex(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}
const windowed = (at: number, message: string) =>
  `${Math.floor(at / 60)}:${message}`;

/** Signs with a shared secret for the current minute. */
export async function sign(
  secret: string,
  message: string,
  at: number,
): Promise<string> {
  return hmac(secret, windowed(at, message));
}

/**
 * A credential is a shared secret (hex) or, written "ed25519:<64 hex>", the
 * public half of a key pair the peer generated itself. Either way this checks
 * `sig` over the message in the current minute or one of its neighbours.
 */
export const KEY_PREFIX = "ed25519:";
export const isKey = (credential: string) => credential.startsWith(KEY_PREFIX);

export async function verify(
  credential: string,
  message: string,
  sig: string,
  at: number,
): Promise<boolean> {
  if (isKey(credential)) return verifyKey(credential, message, sig, at);
  if (!/^[a-f0-9]{64}$/.test(sig)) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(credential),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const bytes = unhex(sig);
  for (const shift of [0, -1, 1])
    if (
      await crypto.subtle.verify(
        "HMAC",
        key,
        bytes as BufferSource,
        encoder.encode(windowed(at + shift * 60, message)),
      )
    )
      return true;
  return false;
}

export async function verifyKey(
  publicKey: string,
  message: string,
  sig: string,
  at: number,
): Promise<boolean> {
  if (!/^[a-f0-9]{128}$/.test(sig) || !validPublicKey(publicKey)) return false;
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "raw",
      unhex(publicKey.slice(KEY_PREFIX.length)) as BufferSource,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch {
    return false;
  }
  const bytes = unhex(sig);
  for (const shift of [0, -1, 1])
    if (
      await crypto.subtle.verify(
        "Ed25519",
        key,
        bytes as BufferSource,
        encoder.encode(windowed(at + shift * 60, message)),
      )
    )
      return true;
  return false;
}

export const validPublicKey = (s: string) => /^ed25519:[a-f0-9]{64}$/.test(s);

/** The server's own signing key: generated once and kept in the store. */
export interface ServerKey {
  private_key: string; // PKCS#8, hex
  public_key: string; // ed25519:<raw, hex>
}
export async function generateServerKey(): Promise<ServerKey> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const priv = (await crypto.subtle.exportKey(
    "pkcs8",
    pair.privateKey,
  )) as ArrayBuffer;
  const pub = (await crypto.subtle.exportKey(
    "raw",
    pair.publicKey,
  )) as ArrayBuffer;
  return { private_key: hex(priv), public_key: KEY_PREFIX + hex(pub) };
}
export async function signWithKey(
  key: ServerKey,
  message: string,
  at: number,
): Promise<string> {
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    unhex(key.private_key) as BufferSource,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  return hex(
    await crypto.subtle.sign(
      "Ed25519",
      privateKey,
      encoder.encode(windowed(at, message)),
    ),
  );
}

/** What a reply signature authenticates: the scope, the caller's nonce and the exact bytes. */
export async function bodyMessage(
  scope: string,
  nonce: string,
  body: string,
): Promise<string> {
  return `${scope}:allowlist:${nonce}:${await sha256(body)}`;
}
/**
 * What a knock or a leave authenticates: the exchange, the scope, the address
 * family the server observed and a hash of the exact body bytes, so every
 * field in the body is signed.
 */
export const requestMessage = (
  label: "knock" | "leave",
  scope: string,
  family: string,
  bodyHash: string,
) => `${label}:${scope}:${family}:${bodyHash}`;
/** What a fetch authenticates: everything it says about itself. */
export const fetchMessage = (
  scope: string,
  nonce: string,
  since: number,
  wait: number,
  applied: number,
  appliedHash: string,
) => `fetch:${scope}:${nonce}:${since}:${wait}:${applied}:${appliedHash}`;
export const deviceScope = (device: string) => `device:${device}`;
export const gatekeeperScope = (gatekeeper: string) =>
  `gatekeeper:${gatekeeper}`;

/** The shape of a nonce: 16 random bytes, hex. */
export const NONCE = /^[a-f0-9]{32}$/;
/**
 * A credential nobody holds, verified against when the real one does not exist,
 * so an unknown identifier costs the same work as a wrong signature.
 */
export const ABSENT_SECRET = "0".repeat(64);

/** A lease as published to Gatekeepers. */
export interface Lease {
  ip: string;
  prefix: number;
  ports?: string[];
  expires_at: number;
}
/** The membership key of a lease: everything but its deadline. */
export const leaseKey = (l: Lease) =>
  `${l.ip}/${l.prefix}` +
  (l.ports && l.ports.length ? "|" + [...l.ports].sort().join(",") : "");
/**
 * Summarises which leases a list holds, ignoring deadlines: the hash of the
 * sorted keys, computed the same way as the Go agents compute it.
 */
export const fingerprint = (leases: Lease[]) =>
  sha256(leases.map(leaseKey).sort().join("\n"));

/** Constant-time comparison of two strings. */
export function sameString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
