import { DurableObject } from "cloudflare:workers";
import ipaddr from "ipaddr.js";
import schema from "./schema.sql";
import { localAdmin, telegramAuth, type Env } from "./auth";
import {
  handle,
  json,
  failure,
  newWaiter,
  type Runtime,
  type Waiter,
} from "./app";
import { Store, durableSql, d1Sql, statements } from "./store";
import { defaultConfig, networkOf, type Config } from "./model";
import { isCrawler, previewPage, withPreview, PREVIEW_IMAGE } from "./preview";
import { PUBLIC_ASSETS } from "./icons";

/** Deployment settings from the bindings, with the defaults where unset. */
export function configFrom(env: Env): Config {
  const c = defaultConfig();
  const n = (v: string | undefined, min: number, max: number, d: number) => {
    const x = Number(v);
    return v && Number.isInteger(x) && x >= min && x <= max ? x : d;
  };
  c.knockInterval = n(env.KNOCK_INTERVAL, 10, 599, c.knockInterval);
  c.minPrefix["4"] = n(env.MIN_PREFIX4, 8, 32, 32);
  c.minPrefix["6"] = n(env.MIN_PREFIX6, 32, 128, 128);
  return c;
}

/**
 * The small-deployment store: policy state in this object's own SQLite.
 * Requests arrive one at a time, so the handlers need no locking of their own.
 */
export class Environment extends DurableObject<Env> {
  private readonly store: Store;
  private readonly runtime: Runtime;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.transactionSync(() => {
      for (const s of statements(schema)) ctx.storage.sql.exec(s);
    });
    this.store = new Store(durableSql(ctx.storage));
    // Every knock and change passes through this one object, so it can hold
    // a Gatekeeper's fetch until something changes and wake it at once.
    const waiter: Waiter = newWaiter();
    this.runtime = { config: configFrom(env), waiter };
  }
  fetch(request: Request): Promise<Response> {
    return handle(
      request,
      this.store,
      request.headers.get("X-OpenSesame-Admin"),
      this.runtime,
    );
  }
}

const PORTAL = [
  "/",
  "/app.js",
  "/monitor.js",
  "/wizard.js",
  "/style.css",
  // The typefaces are bundled because the Content-Security-Policy below allows
  // only this origin; they sit behind the same sign-in as the rest of the Portal.
  "/fonts/geist-400.woff2",
  "/fonts/geist-500.woff2",
  "/fonts/geist-600.woff2",
  "/fonts/geist-mono-400.woff2",
  "/fonts/geist-mono-500.woff2",
];

/** Answers a request refused before its body was read, without leaving that body dangling. */
async function refuse(request: Request, response: Response) {
  if (request.body && !request.bodyUsed)
    await request.body.cancel().catch(() => {});
  return response;
}
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/**
 * The address a caller is limited by. An IPv6 host is usually handed a whole
 * /64 and can pick any address in it, so the /64 is one caller.
 */
export function limitKey(raw: string | null): string {
  if (!raw) return "unknown";
  try {
    // An IPv4-mapped address is the IPv4 caller it maps.
    const ip = ipaddr.process(raw);
    return ip.kind() === "ipv6"
      ? `${networkOf(ip.toString(), 64)}/64`
      : ip.toString();
  } catch {
    return raw;
  }
}

/**
 * Refuses a caller that has made too many unauthenticated requests. Every one of
 * them costs a database read before its signature can be checked, and all of
 * them pass through one object that handles requests one at a time, so without
 * this a stream of garbage from one address delays real knocks and fetches.
 */
async function throttled(request: Request, env: Env): Promise<Response | null> {
  if (!env.AUTH_LIMIT) return null;
  try {
    const key = limitKey(request.headers.get("CF-Connecting-IP"));
    if ((await env.AUTH_LIMIT.limit({ key })).success) return null;
  } catch {
    // A limiter that cannot answer must not take real knocks down with it.
    return null;
  }
  const response = failure(429, "rate_limited", "Too many requests");
  response.headers.set("Retry-After", "60");
  return response;
}

function dispatch(request: Request, env: Env, actor: string | null) {
  if (env.STORAGE === "d1") {
    if (!env.DB)
      return json({ error: "STORAGE=d1 requires the DB binding" }, 500);
    // Many isolates serve D1 mode, so nothing can wake a held fetch: every
    // fetch is answered at once and Gatekeepers poll on their own cadence.
    return handle(request, new Store(d1Sql(env.DB)), actor, {
      config: configFrom(env),
    });
  }
  // The object trusts this header; it is only reachable through this Worker.
  const headers = new Headers(request.headers);
  headers.delete("X-OpenSesame-Admin");
  if (actor) headers.set("X-OpenSesame-Admin", actor);
  return env.ENVIRONMENT.get(env.ENVIRONMENT.idFromName("default")).fetch(
    new Request(request, { headers }),
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") return new Response("ok\n");
    if (url.pathname === "/admin" || url.pathname === "/admin/")
      return Response.redirect(url.origin + "/", 302);
    // The preview card and the install icons are public: crawlers and an
    // installing browser cannot sign in, and none of it says anything about this
    // deployment. Each has its own path, outside the Portal's.
    if (request.method === "GET" || request.method === "HEAD") {
      if (url.pathname === "/" && isCrawler(request))
        return previewPage(url.origin);
      const type =
        url.pathname === PREVIEW_IMAGE
          ? "image/png"
          : PUBLIC_ASSETS[url.pathname];
      if (type) {
        const response = await env.ASSETS.fetch(request);
        const headers = new Headers(response.headers);
        if (response.ok) headers.set("Content-Type", type);
        headers.set("Cache-Control", "public, max-age=86400");
        headers.set("X-Content-Type-Options", "nosniff");
        return new Response(response.body, {
          status: response.status,
          headers,
        });
      }
    }
    const portal = PORTAL.includes(url.pathname);
    const api = url.pathname.startsWith("/admin/api/");
    const telegram = telegramAuth(env);
    if (url.pathname.startsWith("/auth/")) {
      if (!telegram)
        return json(
          { error: "Telegram authentication is not configured" },
          503,
        );
      if (
        request.method !== "GET" &&
        request.headers.get("Origin") !== url.origin
      )
        return refuse(
          request,
          json({ error: "Same-origin request required" }, 403),
        );
      return (
        (await telegram.handle(request)) ?? json({ error: "Not found" }, 404)
      );
    }
    let actor: string | null = null;
    if (portal || api) {
      actor = localAdmin(request, env);
      // A signed-out request that is not for the page is refused here without
      // a word to the hub: guard() would start a sign-in there, and mint a QR
      // page, only for the answer to be thrown away. A session cookie is a
      // local check, and one that has been revoked still reaches the hub.
      if (
        !actor &&
        telegram &&
        (url.pathname === "/" || (await telegram.getSession(request)))
      ) {
        const gate = await telegram.guard(request);
        if (gate.ok) actor = `telegram:${gate.session.id}`;
        // Only the page itself gets the sign-in screen; scripts and the API
        // are refused outright.
        else if (url.pathname === "/")
          return withPreview(gate.response, url.origin);
      }
      if (!actor)
        return refuse(
          request,
          json({ error: "Administrator authentication required" }, 403),
        );
      if (
        request.method !== "GET" &&
        request.headers.get("Origin") !== url.origin
      )
        return refuse(
          request,
          json({ error: "Same-origin request required" }, 403),
        );
    }
    if (portal) {
      if (request.method !== "GET")
        return refuse(request, json({ error: "Method not allowed" }, 405));
      const response = await env.ASSETS.fetch(request);
      const headers = new Headers(response.headers);
      headers.set("Cache-Control", "no-store");
      headers.set("Content-Security-Policy", CSP);
      headers.set("X-Content-Type-Options", "nosniff");
      headers.set("Referrer-Policy", "no-referrer");
      return new Response(response.body, { status: response.status, headers });
    }
    if (url.pathname.startsWith("/v1/")) {
      const limited = await throttled(request, env);
      if (limited) return refuse(request, limited);
    }
    // CF-Connecting-IP is supplied by Cloudflare at the external Worker boundary.
    return dispatch(request, env, actor);
  },
} satisfies ExportedHandler<Env>;
