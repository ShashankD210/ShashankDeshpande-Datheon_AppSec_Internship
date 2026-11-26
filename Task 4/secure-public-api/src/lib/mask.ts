/**
 * PII masking utilities for PUBLIC payloads.
 * Rules: fixed-length masks (never leak original length), fail closed
 * (anything unparseable becomes REDACTED), pure functions, no I/O.
 */
export const REDACTED = "[redacted]";

/** j***e@domain.com — first + last char of local part, domain kept. */
export function maskEmail(email: string | null | undefined): string {
  if (typeof email !== "string") return REDACTED;
  const value = email.trim();
  const at = value.lastIndexOf("@");
  if (at < 1 || at === value.length - 1) return REDACTED;
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  if (!/^[^\s@]+\.[^\s@]+$/.test(domain)) return REDACTED;
  const chars = Array.from(local);
  const masked =
    chars.length <= 2 ? `${chars[0]}***` : `${chars[0]}***${chars[chars.length - 1]}`;
  return `${masked}@${domain}`;
}

/** +91 98765 43210 -> ******3210 (last 4 digits only; last 2 if short). */
export function maskPhone(phone: string | null | undefined): string {
  if (typeof phone !== "string") return REDACTED;
  const digits = phone.replace(/\D/g, "");
  if (digits.length < 7 || digits.length > 15) return REDACTED;
  const visible = digits.length >= 10 ? 4 : 2;
  return `${"*".repeat(6)}${digits.slice(-visible)}`;
}

/** "Jane Marie Doe" -> "J*** M*** D***" */
export function maskName(name: string | null | undefined): string {
  if (typeof name !== "string" || !name.trim()) return REDACTED;
  return name
    .trim()
    .split(/\s+/)
    .slice(0, 4)
    .map((p) => `${Array.from(p)[0]}***`)
    .join(" ");
}

/** Postal code -> first 2 chars + fixed mask: "40***" */
export function maskPostcode(code: string | null | undefined): string {
  if (typeof code !== "string" || code.trim().length < 3) return REDACTED;
  return `${code.trim().slice(0, 2)}***`;
}
