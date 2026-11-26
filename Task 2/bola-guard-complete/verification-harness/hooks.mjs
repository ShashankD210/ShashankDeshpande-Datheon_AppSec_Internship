import { registerHooks, createRequire } from "node:module";
import { readFileSync, existsSync, statSync } from "node:fs";
import { pathToFileURL, fileURLToPath } from "node:url";
import path from "node:path";
const ts = createRequire(import.meta.url)("/opt/npm-tools/node_modules/typescript");
const WORK = "/tmp/vh/work";
const g = globalThis;
g.__vhMockFactories = new Map(); g.__vhMockResults = new Map();

const probe = (p) => [p, p + ".ts", p + ".tsx", p + "/index.ts", p + ".mjs"].find((c) => existsSync(c) && statSync(c).isFile());

function hoistImports(js) {
  return js.replace(/^import\s+([\s\S]*?)\s+from\s+(["'][^"']+["']);?[ \t]*$/gm, (_m, clause, spec) => {
    clause = clause.trim();
    if (clause.startsWith("* as ")) return `const ${clause.slice(5).trim()} = await import(${spec});`;
    if (clause.startsWith("{")) return `const ${clause.replace(/(\w+)\s+as\s+(\w+)/g, "$1: $2")} = await import(${spec});`;
    return `const { default: ${clause} } = await import(${spec});`;
  });
}

registerHooks({
  resolve(spec, ctx, next) {
    let url;
    if (spec.startsWith("@/")) {
      const f = probe(path.join(WORK, spec.slice(2)));
      if (!f) throw new Error(`alias not found: ${spec}`);
      url = pathToFileURL(f).href;
    } else if ((spec.startsWith("./") || spec.startsWith("../")) && ctx.parentURL?.startsWith("file:")) {
      const f = probe(path.resolve(path.dirname(fileURLToPath(ctx.parentURL)), spec));
      if (!f) return next(spec, ctx);
      url = pathToFileURL(f).href;
    } else {
      const r = next(spec, ctx);
      if (!g.__vhMockFactories.has(r.url) || g.__vhNoMock) return r;
      url = r.url;
    }
    if (g.__vhMockFactories.has(url) && !g.__vhNoMock) return { url: "vhmock:" + encodeURIComponent(url), format: "module", shortCircuit: true };
    return { url, shortCircuit: true };
  },
  load(url, ctx, next) {
    if (url.startsWith("vhmock:")) {
      const key = decodeURIComponent(url.slice(7));
      if (!g.__vhMockResults.has(key)) g.__vhMockResults.set(key, g.__vhMockFactories.get(key)());
      const names = Object.keys(g.__vhMockResults.get(key)).filter((k) => /^[A-Za-z_$][\w$]*$/.test(k) && k !== "default");
      const source = `const m = globalThis.__vhMockResults.get(${JSON.stringify(key)});\n` +
        names.map((n) => `export const ${n} = m[${JSON.stringify(n)}];`).join("\n") + `\nexport default m.default ?? m;\n`;
      return { format: "module", source, shortCircuit: true };
    }
    if (url.startsWith("file:") && /\.tsx?$/.test(url) && !url.includes("/node_modules/")) {
      const file = fileURLToPath(url);
      let js = ts.transpileModule(readFileSync(file, "utf8"), {
        fileName: file,
        compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
      }).outputText;
      if (/\.test\.ts$/.test(file)) js = hoistImports(js);
      return { format: "module", source: js, shortCircuit: true };
    }
    return next(url, ctx);
  },
});
