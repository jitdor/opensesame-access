import { env } from "cloudflare:test";
import schema from "../src/schema.sql";
import { statements } from "../src/store";

/** D1 does not create its own tables; the Durable Object does. */
export async function prepare() {
  if (env.STORAGE === "d1" && env.DB)
    for (const s of statements(schema)) await env.DB.prepare(s).run();
}

export const clock = () => Math.floor(Date.now() / 1000);
export const nonce = () => crypto.randomUUID().replaceAll("-", "");

import {
  sign,
  sha256,
  requestMessage,
  fetchMessage,
  deviceScope,
  gatekeeperScope,
} from "../src/crypto";

/** Headers every agent request carries. */
export const agent = { "X-OpenSesame-Protocol": "2" };

/** A signed knock or leave: the body bytes and the signature over them. */
export async function signedRequest(
  label: "knock" | "leave",
  credential: string,
  device: string,
  family: string,
  body: Record<string, unknown>,
  signer: (message: string) => Promise<string> = (m) =>
    sign(credential, m, clock()),
) {
  const text = JSON.stringify(body);
  const message = requestMessage(
    label,
    deviceScope(device),
    family,
    await sha256(text),
  );
  return {
    body: text,
    headers: { ...agent, "X-OpenSesame-Auth": await signer(message) },
  };
}

/** The headers of a signed Gatekeeper fetch. */
export async function fetchHeaders(
  credential: string,
  id: string,
  opts: {
    nonce?: string;
    since?: number;
    wait?: number;
    applied?: number;
    hash?: string;
  } = {},
  signer: (message: string) => Promise<string> = (m) =>
    sign(credential, m, clock()),
) {
  const n = opts.nonce ?? nonce();
  const since = opts.since ?? 0,
    wait = opts.wait ?? 0,
    applied = opts.applied ?? 0,
    hash = opts.hash ?? "";
  return {
    nonce: n,
    query: `?version=${since}&wait=${wait}`,
    headers: {
      ...agent,
      "X-OpenSesame-Nonce": n,
      "X-OpenSesame-Applied": String(applied),
      "X-OpenSesame-Applied-Hash": hash,
      "X-OpenSesame-Auth": await signer(
        fetchMessage(gatekeeperScope(id), n, since, wait, applied, hash),
      ),
    },
  };
}
