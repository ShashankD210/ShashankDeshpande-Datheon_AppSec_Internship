import { describe, it, expect, vi, beforeEach } from "vitest";
import { logEvent } from "./log";

describe("logEvent() redaction", () => {
  beforeEach(() => vi.resetAllMocks());

  it("redacts sensitive keys and email addresses inside strings and nested objects", () => {
    const spy = vi.spyOn(console, "warn").mockImplementation(() => {});
    logEvent("warn", "demo", {
      actorId: "u-1",
      email: "secret@example.com",
      phone: "9999999999",
      recruiterNotes: "private",
      note: "contact x@y.com please",
      nested: { token: "abc", fine: "ok", list: ["a@b.co"] },
    });
    const line = String(spy.mock.calls[0][0]);
    expect(line).not.toMatch(/secret@example|9999999999|private|x@y\.com|abc|a@b\.co/);
    const parsed = JSON.parse(line);
    expect(parsed).toMatchObject({ level: "warn", event: "demo", actorId: "u-1" });
    expect(parsed.nested.fine).toBe("ok");
  });
});
