import { allowlist } from "telegram-qr-signin";
import { createSiteAuth } from "telegram-qr-signin/site";
import { ICON_LINKS } from "./icons";

export interface Env {
  ENVIRONMENT: DurableObjectNamespace;
  ASSETS: Fetcher;
  /**
   * Per-address limiter for the unauthenticated Device and Gatekeeper
   * endpoints, applied before a request reaches the object that serves every
   * knock. Optional: without the binding nothing is limited.
   */
  AUTH_LIMIT?: RateLimit;
  /** "durable-object" (default) or "d1". */
  STORAGE?: string;
  /** Knock cadence recommended to clients, seconds (default 120). */
  KNOCK_INTERVAL?: string;
  /** Widest network a knock may lease per family (default 32 and 128: one address). */
  MIN_PREFIX4?: string;
  MIN_PREFIX6?: string;
  DB?: D1Database;
  /** The auth hub's API address, e.g. "https://auth.example.com/hub-api". */
  HUB_URL?: string;
  /** This site's key, made in the hub console ("tqk_<site>_<64 hex>"). Secret. */
  HUB_KEY?: string;
  /** The hub's bot, without the @: the QR opens a chat with it. */
  TELEGRAM_BOT_USERNAME?: string;
  /**
   * Optional extra gate, ANDed with the hub's answer: only these numeric
   * Telegram ids may reach the Portal even if the hub would admit others.
   */
  TELEGRAM_ADMIN_IDS?: string;
  /** Signs the Portal's own session cookie; the hub never sees it. Secret. */
  TELEGRAM_SESSION_SECRET?: string;
  LOCAL_ADMIN?: string;
}

/** The development bypass: only with LOCAL_ADMIN=true and only on loopback. */
export function localAdmin(request: Request, env: Env): string | null {
  const host = new URL(request.url).hostname;
  return env.LOCAL_ADMIN === "true" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(host)
    ? "local-development"
    : null;
}

/**
 * Sign-in through the auth hub: this Worker holds no bot token and no login
 * store. The hub starts and confirms each sign-in and answers "may this person
 * come in" on every Portal request; this Worker only keeps its own cookie.
 * Null until the hub address, site key, bot and cookie secret are all set.
 */
export function telegramAuth(env: Env) {
  if (
    !env.HUB_URL ||
    !env.HUB_KEY ||
    !env.TELEGRAM_BOT_USERNAME ||
    !env.TELEGRAM_SESSION_SECRET
  )
    return null;
  return createSiteAuth({
    hub: { url: env.HUB_URL, key: env.HUB_KEY },
    botUsername: env.TELEGRAM_BOT_USERNAME,
    basePath: "/auth",
    redirectTo: "/",
    // The hub decides who may come in. A configured allowlist narrows that
    // further, so opening the site to more people in the hub cannot by itself
    // make them administrators of a firewall.
    ...(env.TELEGRAM_ADMIN_IDS
      ? { authorize: allowlist(env.TELEGRAM_ADMIN_IDS) }
      : {}),
    session: {
      secret: env.TELEGRAM_SESSION_SECRET,
      maxAgeSeconds: 28800,
      sameSite: "Strict",
      secure: true,
    },
    branding: {
      title: "OpenSesame Admin Portal",
      siteName: "OpenSesame",
      heading: "Administrator sign-in",
      // The app icon's near-black and its own mark, in place of the library's
      // default orange and letter tile.
      accent: "#0e1116",
      logoHtml: `<img src="/favicon.svg" alt="" width="44" height="44">`,
      // The first page a signed-out visitor sees, so what "Add to Home screen"
      // captures: the library draws its own tab icon only when none is given here.
      headHtml: ICON_LINKS,
    },
  });
}
