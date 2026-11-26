// Minimal vitest-compatible shim: describe/it/each, hooks, expect (+asymmetric), vi.fn/spyOn/mock/hoisted.
const g = globalThis;
let order = 0;
const allMocks = new Set();

/* ---------- equality ---------- */
const asym = (test, label) => ({ __asym: true, test, label });
function equals(a, b) {
  if (b && b.__asym) return b.test(a);
  if (a && a.__asym) return a.test(b);
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== "object") return false;
  if (a instanceof Date && b instanceof Date) return +a === +b;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const ka = Object.keys(a).filter((k) => a[k] !== undefined), kb = Object.keys(b).filter((k) => b[k] !== undefined);
  return ka.length === kb.length && ka.every((k) => equals(a[k], b[k]));
}
function subset(actual, exp) {
  if (exp && exp.__asym) return exp.test(actual);
  if (exp === null || typeof exp !== "object" || exp instanceof Date) return equals(actual, exp);
  if (actual === null || typeof actual !== "object") return false;
  if (Array.isArray(exp)) return Array.isArray(actual) && actual.length === exp.length && exp.every((e, i) => subset(actual[i], e));
  return Object.keys(exp).every((k) => subset(actual[k], exp[k]));
}
const show = (v) => { try { return typeof v === "string" ? JSON.stringify(v) : JSON.stringify(v, (_k, x) => (typeof x === "function" ? "[fn]" : x)) ?? String(v); } catch { return String(v); } };

/* ---------- expect ---------- */
function matchers(actual) {
  const M = {
    toBe: (e) => [Object.is(actual, e), `expected ${show(actual)} to be ${show(e)}`],
    toEqual: (e) => [equals(actual, e), `expected ${show(actual)} to equal ${show(e)}`],
    toStrictEqual: (e) => [equals(actual, e), `expected ${show(actual)} to strictly equal ${show(e)}`],
    toMatchObject: (e) => [subset(actual, e), `expected ${show(actual)} to match object ${show(e)}`],
    toBeNull: () => [actual === null, `expected ${show(actual)} to be null`],
    toBeUndefined: () => [actual === undefined, `expected ${show(actual)} to be undefined`],
    toBeDefined: () => [actual !== undefined, `expected value to be defined`],
    toBeTruthy: () => [!!actual, `expected ${show(actual)} to be truthy`],
    toBeFalsy: () => [!actual, `expected ${show(actual)} to be falsy`],
    toBeGreaterThan: (n) => [actual > n, `expected ${show(actual)} > ${n}`],
    toBeLessThan: (n) => [actual < n, `expected ${show(actual)} < ${n}`],
    toHaveLength: (n) => [actual?.length === n, `expected length ${actual?.length} to be ${n}`],
    toContain: (x) => [typeof actual === "string" ? actual.includes(x) : Array.isArray(actual) && actual.some((i) => equals(i, x)), `expected ${show(actual)} to contain ${show(x)}`],
    toMatch: (re) => [typeof actual === "string" && (re instanceof RegExp ? re.test(actual) : actual.includes(re)), `expected ${show(actual)} to match ${re}`],
    toHaveProperty: (k) => [actual !== null && actual !== undefined && String(k).split(".").every((p, i, a) => { let o = actual; for (let j = 0; j <= i; j++) { if (o === null || typeof o !== "object" || !(a[j] in o)) return false; o = o[a[j]]; } return true; }), `expected ${show(actual)} to have property ${k}`],
    toHaveBeenCalled: () => [actual.mock.calls.length > 0, `expected mock to have been called`],
    toHaveBeenCalledTimes: (n) => [actual.mock.calls.length === n, `expected ${n} calls, got ${actual.mock.calls.length}`],
    toHaveBeenCalledWith: (...args) => [actual.mock.calls.some((c) => equals(c, args)), `expected a call with ${show(args)}; calls: ${show(actual.mock.calls)}`],
    toThrow: (re) => {
      let threw = false, err;
      try { actual(); } catch (e) { threw = true; err = e; }
      return [threw && (re === undefined || (re instanceof RegExp ? re.test(String(err?.message ?? err)) : String(err?.message ?? err).includes(re))), `expected function to throw ${re ?? ""}; ${threw ? "threw: " + err?.message : "did not throw"}`];
    },
  };
  return M;
}
function expect(actual) {
  const build = (neg, wrap) => new Proxy({}, {
    get(_t, name) {
      if (name === "not") return build(!neg, wrap);
      return (...args) => {
        const run = (val) => { const [pass, msg] = matchers(val)[name](...args); if (pass === neg) throw new Error(neg ? "NOT: " + msg : msg); };
        if (wrap === "rejects") return Promise.resolve(actual).then(() => { throw new Error("expected promise to reject"); }, (e) => run(name === "toThrow" ? () => { throw e; } : e));
        if (wrap === "resolves") return Promise.resolve(actual).then(run);
        return run(actual);
      };
    },
  });
  const base = build(false);
  return new Proxy(base, { get: (t, k) => (k === "rejects" ? build(false, "rejects") : k === "resolves" ? build(false, "resolves") : t[k]) });
}
expect.objectContaining = (o) => asym((a) => subset(a, o), "objectContaining");
expect.anything = () => asym((a) => a !== undefined && a !== null, "anything");
expect.stringMatching = (re) => asym((a) => typeof a === "string" && new RegExp(re).test(a), "stringMatching");

/* ---------- vi ---------- */
function fn(impl) {
  const state = { impl };
  const f = function (...args) {
    f.mock.calls.push(args); f.mock.invocationCallOrder.push(++order);
    return state.impl ? state.impl.apply(this, args) : undefined;
  };
  f.mock = { calls: [], invocationCallOrder: [] };
  f.mockImplementation = (i) => { state.impl = i; return f; };
  f.mockResolvedValue = (v) => f.mockImplementation(() => Promise.resolve(v));
  f.mockRejectedValue = (e) => f.mockImplementation(() => Promise.reject(e));
  f.mockReturnValue = (v) => f.mockImplementation(() => v);
  f.mockClear = () => { f.mock.calls.length = 0; f.mock.invocationCallOrder.length = 0; return f; };
  f.mockReset = () => { f.mockClear(); state.impl = undefined; return f; };
  allMocks.add(f);
  return f;
}
const stubs = [];
const vi = {
  fn,
  mock(spec, factory) {
    g.__vhNoMock = true;
    let url; try { url = import.meta.resolve(spec); } finally { g.__vhNoMock = false; }
    g.__vhMockFactories.set(url, factory);
  },
  hoisted: (f) => f(),
  resetAllMocks() { allMocks.forEach((m) => m.mockReset()); },
  clearAllMocks() { allMocks.forEach((m) => m.mockClear()); },
  spyOn(obj, key) { const orig = obj[key]; const m = fn(orig.bind(obj)); obj[key] = m; return m; },
  stubGlobal(name, value) { stubs.push([name, globalThis[name]]); globalThis[name] = value; },
  unstubAllGlobals() { while (stubs.length) { const [n, v] = stubs.pop(); globalThis[n] = v; } },
};

/* ---------- suites ---------- */
const mkSuite = (name, parent) => ({ name, parent, children: [], beforeAll: [], afterAll: [], beforeEach: [], afterEach: [] });
const root = mkSuite("", null);
let cur = root;
const describe = (name, f) => { const s = mkSuite(name, cur); cur.children.push(s); const prev = cur; cur = s; f(); cur = prev; };
const it = (name, f) => cur.children.push({ test: true, name, fn: f });
it.each = (cases) => (name, f) => cases.forEach((c) => it(name.replace("%s", String(Array.isArray(c) ? c[0] : c)), () => f(...(Array.isArray(c) ? c : [c]))));
const hook = (k) => (f) => cur[k].push(f);
const beforeAll = hook("beforeAll"), afterAll = hook("afterAll"), beforeEach = hook("beforeEach"), afterEach = hook("afterEach");

g.__vh = {
  async run(file) {
    let passed = 0, failed = 0;
    const chain = (s) => { const c = []; for (let x = s; x; x = x.parent) c.unshift(x); return c; };
    async function walk(s, path) {
      for (const h of s.beforeAll) await h();
      for (const c of s.children) {
        if (c.test) {
          const label = [...path, c.name].filter(Boolean).join(" > ");
          try {
            for (const x of chain(s)) for (const h of x.beforeEach) await h();
            await c.fn();
            for (const x of chain(s).reverse()) for (const h of x.afterEach) await h();
            passed++; console.log("  PASS  " + label);
          } catch (e) { failed++; console.log("  FAIL  " + label + "\n        " + String(e?.stack ?? e).split("\n").slice(0, 4).join("\n        ")); }
        } else await walk(c, [...path, c.name]);
      }
      for (const h of s.afterAll) await h();
    }
    await walk(root, []);
    console.log(`  => ${file.split("/work/")[1]}: ${passed} passed, ${failed} failed`);
    return { passed, failed };
  },
};
export { describe, it, it as test, expect, vi, beforeAll, afterAll, beforeEach, afterEach };
