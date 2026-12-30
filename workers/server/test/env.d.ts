import type { Env as AppEnv } from "../src/auth";

declare global {
  namespace Cloudflare {
    interface Env extends AppEnv {}
  }
}
export {};
