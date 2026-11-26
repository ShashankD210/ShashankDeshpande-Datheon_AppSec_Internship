#!/usr/bin/env node
// CI guard against BOLA regressions.
//
// Flags Prisma calls on user-owned models that are not tied to an authorization scope:
//   1. findUnique / update / delete by id: they cannot be scoped, so they are banned outright.
//   2. findFirst / findMany / updateMany / deleteMany / count / aggregate whose call text
//      (next ~400 chars) does not mention a scope helper (scope<Model>()).
//
// It is a heuristic lint, not a proof: keep the two-user tests as the source of truth.
// Add models to OWNED_MODELS as you add them. To allow an audited exception, put
// `// authz-ok: <reason>` on the line above the call.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = process.cwd();
const SCAN_DIRS = ["app", "lib"];
const OWNED_MODELS = ["candidate", "candidateRecruiter"];
const BANNED = ["findUnique", "findUniqueOrThrow", "update", "delete", "upsert"];
const NEEDS_SCOPE = ["findFirst", "findFirstOrThrow", "findMany", "updateMany", "deleteMany", "count", "aggregate", "groupBy"];
const IGNORE_FILE = /(\.test\.|\.spec\.)/;
const SCOPE_RE = /\bscope[A-Z]\w*\s*\(/;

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
    const s = statSync(p);
    if (s.isDirectory()) out = out.concat(walk(p));
    else if (/\.(ts|tsx|js|mjs)$/.test(name) && !IGNORE_FILE.test(name)) out.push(p);
  }
  return out;
}

// Blank out comments (keeping newlines and length) so example code in comments isn't linted.
function stripComments(text) {
  const blank = (s) => s.replace(/[^\n]/g, " ");
  return text
    .replace(/\/\*[\s\S]*?\*\//g, blank)
    .replace(/(^|[^:])(\/\/[^\n]*)/g, (_, pre, c) => pre + blank(c));
}

const models = OWNED_MODELS.join("|");
// Matches prisma.<model>.<method>( as well as tx.<model>... / db.<model>... (transaction clients).
const callRe = new RegExp(`\\b(?:prisma|tx|db)\\.(${models})\\.(\\w+)\\s*\\(`, "g");
const findings = [];

for (const dir of SCAN_DIRS) {
  for (const file of walk(join(ROOT, dir))) {
    const raw = readFileSync(file, "utf8");
    const lines = raw.split("\n"); // original lines, so `// authz-ok:` markers stay visible
    const src = stripComments(raw); // same length/line numbers, comments blanked out
    const rel = relative(ROOT, file).replace(/\\/g, "/");

    // Architecture rule: app/ (routes, pages, server actions) must go through lib/dal, never prisma directly.
    if (rel.startsWith("app/") && /from\s+["']@\/lib\/prisma["']/.test(src)) {
      findings.push(`${rel}  imports @/lib/prisma directly; call a function from lib/dal instead`);
    }

    let m;
    while ((m = callRe.exec(src)) !== null) {
      const [, model, method] = m;
      const lineNo = src.slice(0, m.index).split("\n").length;
      const prevLine = lines[lineNo - 2] ?? "";
      if (/authz-ok:/.test(prevLine)) continue;

      if (BANNED.includes(method)) {
        findings.push(`${relative(ROOT, file)}:${lineNo}  prisma.${model}.${method}() cannot be scoped; use ${method === "update" ? "updateMany" : method === "delete" ? "deleteMany" : "findFirst"} with scope<Model>()`);
      } else if (NEEDS_SCOPE.includes(method)) {
        const window = src.slice(m.index, m.index + 400);
        if (!SCOPE_RE.test(window)) {
          findings.push(`${relative(ROOT, file)}:${lineNo}  prisma.${model}.${method}() has no scope<Model>() in its where clause`);
        }
      }
    }
  }
}

if (findings.length) {
  console.error("Authorization lint failed:\n");
  for (const f of findings) console.error("  - " + f);
  console.error("\nFix the query, or add `// authz-ok: <reason>` on the line above after review.");
  process.exit(1);
}

console.log("Authorization lint passed: no unscoped queries on owned models.");
