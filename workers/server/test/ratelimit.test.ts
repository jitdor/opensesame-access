import { env } from "cloudflare:test";
import { describe, it, expect } from "vitest";
import worker from "../src/index";

const base = "http://localhost";
const limiter = (outcome: () => Promise<{ success: boolean }>) => {
  const keys: string[] = [];
  return {
    keys,
    binding: {
      limit: async ({ key }: { key: string }) => {
        keys.push(key);
        return outcome();
      },
    } as RateLimit,
  };
};
const call = (
  path: string,
  AUTH_LIMIT: RateLimit | undefined,
  ip = "8.8.8.8",
) =>
  worker.fetch(
    new Request(base + path, {
      headers: { "CF-Connecting-IP": ip, "X-OpenSesame-Protocol": "2" },
    }),
    { ...env, AUTH_LIMIT },
  );

describe("limit on unauthenticated endpoints", () => {
  it("answers 429 before the request reaches the object, keyed by address", async () => {
    const l = limiter(async () => ({ success: false }));
    const res = await call("/v1/gatekeepers/anyone/allowlist", l.binding);
    expect(res.status).toBe(429);
    expect(res.headers.get("Retry-After")).toBe("60");
    expect(l.keys).toEqual(["8.8.8.8"]);
    // Shaped like every other refusal.
    const body = (await res.json()) as any;
    expect(body.error).toBe("rate_limited");
    expect(body.message).toBeTruthy();
    expect(body.server_time).toBeGreaterThan(0);
  });
  it("counts an IPv6 caller by its /64, which it can pick any address from", async () => {
    const l = limiter(async () => ({ success: true }));
    await call("/v1/nothing", l.binding, "2001:db8:1:2:aaaa::1");
    await call("/v1/nothing", l.binding, "2001:db8:1:2:bbbb::2");
    await call("/v1/nothing", l.binding, "2001:db8:1:3::1");
    await call("/v1/nothing", l.binding, "::ffff:8.8.4.4");
    expect(l.keys).toEqual([
      "2001:db8:1:2::/64",
      "2001:db8:1:2::/64",
      "2001:db8:1:3::/64",
      "8.8.4.4",
    ]);
  });
  it("lets a request within the limit through to the router", async () => {
    const l = limiter(async () => ({ success: true }));
    expect((await call("/v1/nothing", l.binding)).status).toBe(404);
    expect(l.keys).toEqual(["8.8.8.8"]);
  });
  it("does not spend the budget on the portal or the health check", async () => {
    const l = limiter(async () => ({ success: false }));
    expect((await call("/healthz", l.binding)).status).toBe(200);
    expect(l.keys).toEqual([]);
  });
  it("fails open when the limiter cannot answer", async () => {
    const l = limiter(async () => {
      throw new Error("limiter unavailable");
    });
    expect((await call("/v1/nothing", l.binding)).status).toBe(404);
  });
  it("is optional", async () => {
    expect((await call("/v1/nothing", undefined)).status).toBe(404);
  });
});
