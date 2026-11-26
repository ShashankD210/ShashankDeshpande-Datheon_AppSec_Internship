import { describe, expect, it } from "vitest";
import { maskEmail, maskName, maskPhone, maskPostcode, REDACTED } from "./mask";
import { toPublicCertificate, toPublicOrder } from "./public-dto";
import { certificates, ordersRepo } from "./repo";

describe("maskers", () => {
  it("masks email", () => {
    expect(maskEmail("jane@domain.com")).toBe("j***e@domain.com");
    expect(maskEmail("ab@x.io")).toBe("a***@x.io");
    expect(maskEmail("a@x.io")).toBe("a***@x.io");
  });
  it("fails closed on junk", () => {
    for (const bad of ["", "nope", "@x.com", "a@", "a@b", null, undefined])
      expect(maskEmail(bad as never)).toBe(REDACTED);
    expect(maskPhone("123")).toBe(REDACTED);
    expect(maskName("  ")).toBe(REDACTED);
    expect(maskPostcode("1")).toBe(REDACTED);
  });
  it("masks phone and name", () => {
    expect(maskPhone("+91 98765 43210")).toBe("******3210");
    expect(maskName("Jane Marie Doe")).toBe("J*** M*** D***");
  });
});

describe("zero-leakage DTOs", () => {
  it("certificate payload contains no raw PII", async () => {
    const rec = (await certificates.findByCode("CERT-2025-0001"))!;
    const json = JSON.stringify(toPublicCertificate(rec));
    for (const secret of [rec.holderEmail, rec.holderName, "98765", "X-123-456", "VIP", "nationalId"])
      expect(json).not.toContain(secret);
  });
  it("order payload contains no raw PII", async () => {
    const o = (await ordersRepo.findByTrackingId("TRK-9F3A2B7C1D"))!;
    const json = JSON.stringify(toPublicOrder(o));
    for (const secret of [o.recipientEmail, o.recipientName, "5550132", "Marine Drive", "400001"])
      expect(json).not.toContain(secret);
  });
});
