import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

// The same suite runs against both storage modes. Hub sign-in and the local
// bypass are both configured: the bypass only applies on loopback hostnames,
// so tests on a public hostname exercise the hub path (test/auth.test.ts stands
// a real hub up in memory at HUB_URL).
const bindings = {
  LOCAL_ADMIN: "true",
  HUB_URL: "https://hub.example/hub-api",
  HUB_KEY: "tqk_opensesame_" + "ab".repeat(32),
  TELEGRAM_BOT_USERNAME: "example_bot",
  TELEGRAM_ADMIN_IDS: "123",
  TELEGRAM_SESSION_SECRET: "test-session-secret-with-adequate-entropy",
  // Let the suite exercise network leases and a tuned knock cadence.
  MIN_PREFIX6: "64",
  KNOCK_INTERVAL: "90",
};

const project = (name: string, extra: Record<string, unknown>) => ({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: { bindings: { ...bindings, STORAGE: name }, ...extra },
    }),
  ],
  test: { name, include: ["test/**/*.test.ts"], fileParallelism: false },
});

export default defineConfig({
  test: {
    projects: [
      project("durable-object", {}),
      project("d1", { d1Databases: { DB: "opensesame-test" } }),
    ],
  },
});
