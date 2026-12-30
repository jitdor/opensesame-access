import { SELF, env } from "cloudflare:test";
import { beforeAll, afterAll, describe, it, expect, vi } from "vitest";
import { createHub, MemoryHubStore } from "telegram-qr-signin/hub";
import { MemoryLoginStore } from "telegram-qr-signin/stores";
import { ICON_LINKS } from "../src/icons";
import { prepare, nonce } from "./helpers";

const origin = "https://public.example";
const hubOrigin = "https://hub.example";
// The key the vitest config gives the Worker as HUB_KEY.
const siteKey = "tqk_opensesame_" + "ab".repeat(32);

const ADMIN = 123; // granted by the hub and in TELEGRAM_ADMIN_IDS
const NARROWED = 999; // granted by the hub, but not in TELEGRAM_ADMIN_IDS
const STRANGER = 555; // not granted by the hub

// A real hub, in memory, in place of auth.example.com: the Worker's calls to it
// are routed straight in, so the whole site contract is exercised, not a mock
// of it. Telegram itself is replaced by a recorder.
const telegramCalls: string[] = [];
let hubCalls = 0;
const registry = new MemoryHubStore();
const hub = createHub({
  botUsername: "example_bot",
  botToken: "1:TOKEN",
  telegram: {
    async call(method: string) {
      telegramCalls.push(method);
      return { ok: true, result: { message_id: 1 } };
    },
  } as any,
  store: new MemoryLoginStore(),
  registry,
  superAdmins: [1000],
  sessionSecret: "console-secret-console-secret-00",
  webhookSecret: "hub-webhook-secret",
  onError: () => {},
} as any);

const hex = (b: ArrayBuffer) =>
  [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

beforeAll(async () => {
  await prepare();
  await registry.createNamespace({
    namespace: "opensesame",
    name: "OpenSesame",
    origins: [origin],
  } as any);
  await registry.setSiteKey(
    "opensesame",
    hex(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(siteKey)),
    ),
  );
  for (const id of [ADMIN, NARROWED])
    await registry.addGrant({ namespace: "opensesame", id } as any);
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input as any, init);
      if (request.url.startsWith(hubOrigin + "/hub-api/")) {
        hubCalls++;
        return hub.fetch(request);
      }
      throw new Error("unexpected outbound request: " + request.url);
    },
  );
});
afterAll(() => vi.unstubAllGlobals());

/** Shows the sign-in page, scans its QR as `user`, and polls once. */
async function signIn(user: number) {
  const login = await SELF.fetch(origin + "/");
  expect(login.status).toBe(200);
  const html = await login.text();
  const token = html.match(/opensesame_([a-f0-9]{32})/)?.[1];
  expect(token).toBeTruthy();
  const scan = await hub.webhook(
    new Request(hubOrigin + "/telegram/webhook", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Telegram-Bot-Api-Secret-Token": "hub-webhook-secret",
      },
      body: JSON.stringify({
        message: {
          text: "/start opensesame_" + token,
          chat: { id: user, type: "private" },
          message_id: 1,
          from: { id: user, first_name: "Example" },
        },
      }),
    }),
  );
  expect(scan.status).toBe(200);
  // The page polls with its own token. The QR's code alone must not do, or anyone
  // who can see the screen could collect the administrator's session.
  const own = html.match(/"token":"([^"]+)"/)?.[1];
  expect(own).toBeTruthy();
  const copied = await SELF.fetch(origin + "/auth/poll?token=" + token);
  expect(((await copied.json()) as any).status).toBe("invalid");
  expect(copied.headers.get("Set-Cookie")).toBeNull();
  const poll = await SELF.fetch(origin + "/auth/poll?token=" + own);
  return { token: own!, html, poll };
}

describe("administrator sign-in through the hub", () => {
  it("ignores the local bypass on a public hostname", async () => {
    const r = await SELF.fetch(origin + "/admin/api/state");
    expect(r.status).toBe(403);
  });

  it("refuses a signed-out request for anything but the page without troubling the hub", async () => {
    const before = hubCalls;
    for (const path of ["/admin/api/state", "/app.js", "/monitor.js"])
      expect((await SELF.fetch(origin + path)).status).toBe(403);
    const forged = await SELF.fetch(origin + "/admin/api/state", {
      headers: { Cookie: "opensesame_session=forged" },
    });
    expect(forged.status).toBe(403);
    expect(hubCalls).toBe(before);
  });

  it("answers a link-preview crawler with a card, without signing anyone in at the hub", async () => {
    const before = hubCalls;
    const page = await SELF.fetch(origin + "/", {
      headers: { "User-Agent": "TelegramBot (like TwitterBot)" },
    });
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('<meta property="og:title" content="OpenSesame">');
    expect(html).toMatch(/og:description" content="Knock to open\./);
    // Absolute, on this site's own address, and a PNG: Telegram needs both.
    expect(html).toContain(
      `<meta property="og:image" content="${origin}/og.png">`,
    );
    expect(html).toContain('content="summary_large_image"');
    expect(html).not.toContain("<script");
    // A page that asks not to be indexed is one some previewers will not read.
    expect(html).not.toMatch(/noindex/i);
    expect(hubCalls).toBe(before);
    // A person's browser still gets the sign-in page.
    const person = await SELF.fetch(origin + "/", {
      headers: {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0",
      },
    });
    const sheet = await person.text();
    expect(sheet).toContain("Administrator sign-in");
    // A fetcher that names itself as a browser still reads the card, from the
    // sign-in page, and the page is otherwise whole.
    expect(sheet).toContain(
      `<meta property="og:image" content="${origin}/og.png">`,
    );
    expect(sheet.indexOf("og:image")).toBeLessThan(sheet.indexOf("</head>"));
    expect(sheet).toContain("<body");
  });

  it("serves the preview image to anyone, and only the image", async () => {
    const image = await SELF.fetch(origin + "/og.png");
    expect(image.status).toBe(200);
    expect(image.headers.get("Content-Type")).toBe("image/png");
    expect(image.headers.get("Cache-Control")).toContain("public");
    const bytes = new Uint8Array(await image.arrayBuffer());
    expect([...bytes.slice(1, 4)]).toEqual([0x50, 0x4e, 0x47]); // "PNG"
    // Nothing else of the Portal is opened by it.
    expect((await SELF.fetch(origin + "/style.css")).status).toBe(403);
    const post = await SELF.fetch(origin + "/og.png", { method: "POST" });
    expect(post.status).not.toBe(200);
  });

  it("gives the sign-in page OpenSesame's own icons and manifest, not the library's tab icon", async () => {
    // A signed-out visitor installing the site captures this page, so its icons
    // are what lands on the home screen.
    const html = await (await SELF.fetch(origin + "/")).text();
    expect(html).toContain(
      '<link rel="manifest" href="/manifest.webmanifest">',
    );
    expect(html).toContain(
      '<link rel="apple-touch-icon" href="/apple-touch-icon.png">',
    );
    expect(html).toContain(
      '<link rel="icon" href="/icon-192.png" type="image/png" sizes="192x192">',
    );
    expect(html).not.toMatch(/<link rel="icon" href="data:/);
    // The page's own CSS uses data: URIs for glyphs; no <link> may.
    expect(html).not.toMatch(/<link\b[^>]*href=["']?data:/i);
  });

  it("gives the sign-in page OpenSesame's own colour and logo, and the logo loads signed out", async () => {
    const html = await (await SELF.fetch(origin + "/")).text();
    expect(html).toContain('<meta name="theme-color" content="#0e1116">');
    expect(html).toContain('<img src="/favicon.svg" alt=""');
    expect((await SELF.fetch(origin + "/favicon.svg")).status).toBe(200);
  });

  it("serves the install manifest and every icon it names without sign-in", async () => {
    const res = await SELF.fetch(origin + "/manifest.webmanifest");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toMatch(/json/);
    expect(res.headers.get("Cache-Control")).toContain("public");
    const manifest = (await res.json()) as any;
    expect(manifest.name).toBe("OpenSesame");
    expect(manifest.start_url).toBe("/");
    const sizes = manifest.icons
      .filter((i: any) => i.type === "image/png")
      .map((i: any) => i.sizes);
    expect(sizes).toContain("192x192");
    expect(sizes).toContain("512x512");
    expect(manifest.icons.some((i: any) => i.purpose === "maskable")).toBe(
      true,
    );
    for (const icon of [
      ...manifest.icons.map((i: any) => i.src),
      "/apple-touch-icon.png",
    ]) {
      const r = await SELF.fetch(origin + icon);
      expect(r.status, icon).toBe(200);
      expect(r.headers.get("Content-Type"), icon).toMatch(
        icon.endsWith(".png") ? /^image\/png$/ : /^image\/svg\+xml$/,
      );
      if (icon.endsWith(".png"))
        expect(
          [...new Uint8Array(await r.arrayBuffer()).slice(1, 4)],
          icon,
        ).toEqual([0x50, 0x4e, 0x47]);
    }
    // Public, but only for reading, and only these files.
    expect(
      (await SELF.fetch(origin + "/manifest.webmanifest", { method: "POST" }))
        .status,
    ).not.toBe(200);
    expect((await SELF.fetch(origin + "/app.js")).status).toBe(403);
  });

  it("links the same icons and manifest from every page, so none falls back to a generated icon", async () => {
    const pages: Record<string, string> = {
      "the app shell": await (
        await env.ASSETS.fetch(
          new Request(origin + "/index.html", { redirect: "follow" }),
        )
      ).text(),
      "the sign-in page": await (await SELF.fetch(origin + "/")).text(),
      "the link-preview card": await (
        await SELF.fetch(origin + "/", {
          headers: { "User-Agent": "TelegramBot (like TwitterBot)" },
        })
      ).text(),
    };
    for (const [name, html] of Object.entries(pages))
      for (const link of ICON_LINKS.split("\n"))
        // The app shell is formatted by prettier: compare without the trailing slash.
        expect(html.replaceAll(" />", ">"), `${name}: ${link}`).toContain(link);
  });

  it("has no bot of its own: the webhook now belongs to the hub", async () => {
    const r = await SELF.fetch(origin + "/telegram/webhook", {
      method: "POST",
      body: "{}",
    });
    expect(r.status).not.toBe(200);
  });

  it("shows the hub's sign-in page, for the hub's bot", async () => {
    const html = await (await SELF.fetch(origin + "/")).text();
    expect(html).toContain("Administrator sign-in");
    expect(html).toContain("OpenSesame");
    // The QR opens the hub's bot, with this site's id in front of the token.
    expect(html).toMatch(
      /example_bot(\?|&amp;|&)start=opensesame_[a-f0-9]{32}/,
    );
  });

  it("signs in once, manages with the cookie, and leaves knocks independent", async () => {
    const { poll } = await signIn(ADMIN);
    expect(((await poll.json()) as any).status).toBe("confirmed");
    const cookie = poll.headers.get("Set-Cookie")!;
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Strict");
    const session = cookie.split(";")[0];
    const state = await SELF.fetch(origin + "/admin/api/state", {
      headers: { Cookie: session },
    });
    expect(state.status).toBe(200);
    expect(((await state.json()) as any).administrator.identity).toBe(
      "telegram:123",
    );
    const forged = await SELF.fetch(origin + "/admin/api/state", {
      headers: { Cookie: session + "tampered" },
    });
    expect(forged.status).toBe(403);
    const knock = await SELF.fetch(origin + "/v1/devices/missing/knock", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "8.8.8.8",
        "X-OpenSesame-Protocol": "2",
        "X-OpenSesame-Auth": "invalid",
      },
      body: JSON.stringify({ nonce: nonce() }),
    });
    // The same refusal as a wrong signature on a real Device: the response
    // must not say whether the identifier exists.
    expect(knock.status).toBe(403);
    expect(await knock.text()).toContain("Invalid credentials");
    const csrf = await SELF.fetch(origin + "/admin/api/users", {
      method: "POST",
      headers: {
        Cookie: session,
        "Content-Type": "application/json",
        Origin: "https://evil.example",
        "If-Match": "0",
      },
      body: '{"id":"user","name":"User","enabled":true}',
    });
    expect(csrf.status).toBe(403);
    const logout = await SELF.fetch(origin + "/auth/logout", {
      headers: { Cookie: session },
      redirect: "manual",
    });
    expect(logout.headers.get("Set-Cookie")).toContain("Max-Age=0");
    expect(telegramCalls).toContain("sendMessage");
  }, 15000);

  it("does not let a scan be replayed", async () => {
    const { token, poll } = await signIn(ADMIN);
    expect(((await poll.json()) as any).status).toBe("confirmed");
    const replay = await SELF.fetch(origin + "/auth/poll?token=" + token);
    expect(((await replay.json()) as any).status).not.toBe("confirmed");
  }, 15000);

  it("refuses someone the hub has not admitted", async () => {
    const { poll } = await signIn(STRANGER);
    expect(((await poll.json()) as any).status).not.toBe("confirmed");
    expect(poll.headers.get("Set-Cookie")).toBeNull();
  }, 15000);

  it("keeps TELEGRAM_ADMIN_IDS as a further limit on whom the hub admits", async () => {
    const { poll } = await signIn(NARROWED);
    expect(((await poll.json()) as any).status).not.toBe("confirmed");
    expect(poll.headers.get("Set-Cookie")).toBeNull();
  }, 15000);

  it("turns someone away on their next request once the hub revokes them", async () => {
    await registry.addGrant({ namespace: "opensesame", id: ADMIN } as any);
    const { poll } = await signIn(ADMIN);
    const session = poll.headers.get("Set-Cookie")!.split(";")[0];
    const headers = { Cookie: session };
    expect(
      (await SELF.fetch(origin + "/admin/api/state", { headers })).status,
    ).toBe(200);
    await registry.removeGrant("opensesame", ADMIN);
    expect(
      (await SELF.fetch(origin + "/admin/api/state", { headers })).status,
    ).toBe(403);
    await registry.addGrant({ namespace: "opensesame", id: ADMIN } as any);
  }, 15000);
});
