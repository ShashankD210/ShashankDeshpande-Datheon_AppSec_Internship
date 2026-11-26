import { describe, it, expect, beforeAll } from "vitest";
import { encryptField, decryptField } from "./crypto";

beforeAll(() => {
  process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 1).toString("base64");
});

describe("field encryption", () => {
  it("round-trips and never stores plaintext", () => {
    const stored = encryptField("confidential note");
    expect(stored).not.toContain("confidential");
    expect(decryptField(stored)).toBe("confidential note");
  });

  it("uses a fresh IV each time", () => {
    expect(encryptField("same")).not.toBe(encryptField("same"));
  });

  it("detects tampering", () => {
    const parts = encryptField("hello").split(":");
    parts[3] = Buffer.from("tampered").toString("base64");
    expect(() => decryptField(parts.join(":"))).toThrow();
  });

  it("rejects unknown formats and a missing/short key", () => {
    expect(() => decryptField("plaintext")).toThrow(/format/);
    process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(8).toString("base64");
    expect(() => encryptField("x")).toThrow(/32 bytes/);
    delete process.env.FIELD_ENCRYPTION_KEY;
    expect(() => encryptField("x")).toThrow(/not set/);
    process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 1).toString("base64");
  });
});
