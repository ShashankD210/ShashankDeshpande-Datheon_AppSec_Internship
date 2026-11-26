import { describe, it, expect } from "vitest";
import { isCrossSiteWrite } from "./csrf";

const r = (method: string, headers: Record<string, string> = {}) =>
  new Request("http://localhost/api/x", { method, headers: { host: "localhost", ...headers } });

describe("isCrossSiteWrite", () => {
  it("never blocks safe methods", () => {
    expect(isCrossSiteWrite(r("GET", { origin: "https://evil.example" }))).toBe(false);
    expect(isCrossSiteWrite(r("HEAD"))).toBe(false);
  });

  it("allows same-origin writes", () => {
    expect(isCrossSiteWrite(r("POST", { origin: "http://localhost" }))).toBe(false);
  });

  it("blocks writes whose Origin is another site", () => {
    expect(isCrossSiteWrite(r("POST", { origin: "https://evil.example" }))).toBe(true);
    expect(isCrossSiteWrite(r("DELETE", { origin: "https://localhost.evil.example" }))).toBe(true);
  });

  it("without Origin, blocks Sec-Fetch-Site: cross-site but allows same-origin and non-browser clients", () => {
    expect(isCrossSiteWrite(r("PATCH", { "sec-fetch-site": "cross-site" }))).toBe(true);
    expect(isCrossSiteWrite(r("PATCH", { "sec-fetch-site": "same-origin" }))).toBe(false);
    expect(isCrossSiteWrite(r("PATCH"))).toBe(false);
  });
});
