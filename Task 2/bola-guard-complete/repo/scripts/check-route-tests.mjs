#!/usr/bin/env node
// CI guard: no API route ships without its own test file.
//
// Every app/api/**/route.ts must have a sibling route.test.ts (copy an existing one and write the
// user A vs user B cases). Public routes can opt out with a justification on any line of route.ts:
//     // authz-test-exempt: <reason>
// Framework routes (NextAuth, health check) are exempt by path.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, dirname } from "node:path";

const ROOT = process.cwd();
const API_DIR = join(ROOT, "app", "api");
const EXEMPT_PATHS = [/^app\/api\/auth\//, /^app\/api\/health\//];

function walk(dir) {
  let out = [];
  let entries = [];
  try {
    entries = readdirSync(dir);
  } catch {
    return out;
  }
  for (const name of entries) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out = out.concat(walk(p));
    else if (name === "route.ts" || name === "route.js") out.push(p);
  }
  return out;
}

const missing = [];
for (const file of walk(API_DIR)) {
  const rel = relative(ROOT, file).replace(/\\/g, "/");
  if (EXEMPT_PATHS.some((re) => re.test(rel))) continue;
  if (/authz-test-exempt:\s*\S+/.test(readFileSync(file, "utf8"))) continue;

  const hasTest = ["route.test.ts", "route.test.js"].some((t) => existsSync(join(dirname(file), t)));
  if (!hasTest) missing.push(rel);
}

if (missing.length) {
  console.error("Route test coverage check failed. These routes have no sibling route.test.ts:\n");
  for (const f of missing) console.error("  - " + f);
  console.error("\nAdd tests (unauthenticated -> 401, other user's id -> 403, malformed id -> 400), or mark a public route with `// authz-test-exempt: <reason>`.");
  process.exit(1);
}

console.log("Route test coverage check passed: every protected route has a test file.");
