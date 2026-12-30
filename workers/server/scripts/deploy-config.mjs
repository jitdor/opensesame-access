// Writes wrangler.deploy.jsonc: the generic wrangler.jsonc with the overrides
// a particular deployment needs merged in, taken from the WRANGLER_OVERRIDES
// environment variable (a JSON object). The repository configuration stays
// free of account-specific IDs, names and routes; a Workers Builds project or
// a shell sets the variable and runs `npm run deploy:custom`.
//
// Merging: a top-level key in the overrides replaces the same key in the base,
// except `vars`, which is merged key by key, so a deployment can add or change
// one variable without restating the rest. A key set to null is removed.
//
//   WRANGLER_OVERRIDES='{"name":"gate","vars":{"STORAGE":"d1"},"d1_databases":[{"binding":"DB","database_name":"opensesame","database_id":"…"}]}'
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const base = join(here, "..", "wrangler.jsonc");
const out = join(here, "..", "wrangler.deploy.jsonc");

// Strips line and block comments and trailing commas from JSONC, leaving strings intact.
export function parseJsonc(text) {
  let s = "";
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      s += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 2;
    } else {
      s += c;
      i++;
    }
  }
  return JSON.parse(s.replace(/,(\s*[}\]])/g, "$1"));
}

export function merge(config, overrides) {
  const result = { ...config };
  for (const [key, value] of Object.entries(overrides)) {
    if (value === null) delete result[key];
    else if (key === "vars") result.vars = { ...(config.vars ?? {}), ...value };
    else result[key] = value;
  }
  return result;
}

const raw = process.env.WRANGLER_OVERRIDES ?? "{}";
let overrides;
try {
  overrides = JSON.parse(raw);
} catch (error) {
  console.error(`WRANGLER_OVERRIDES is not valid JSON: ${error.message}`);
  process.exit(1);
}
if (!overrides || typeof overrides !== "object" || Array.isArray(overrides)) {
  console.error("WRANGLER_OVERRIDES must be a JSON object");
  process.exit(1);
}
const config = merge(parseJsonc(readFileSync(base, "utf8")), overrides);
delete config.$schema;
writeFileSync(out, JSON.stringify(config, null, 2) + "\n");
const keys = Object.keys(overrides);
console.log(
  `wrote ${out}${keys.length ? ` with overrides for ${keys.join(", ")}` : " with no overrides"}`,
);
