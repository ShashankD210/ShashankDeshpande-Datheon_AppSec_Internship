import type { NextRequest } from "next/server";
import { certificates } from "@/lib/repo";
import { toPublicCertificate } from "@/lib/public-dto";
import { clientIp, notFound, ok, tooMany } from "@/lib/http";
import { rateLimit } from "@/lib/rate-limit";

const CODE_RE = /^CERT-\d{4}-\d{4,8}$/;

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ code: string }> },
) {
  const rl = rateLimit(`cert:${clientIp(req)}`);
  if (!rl.allowed) return tooMany(rl.retryAfter);

  const { code } = await params;
  if (!CODE_RE.test(code)) return notFound();

  const record = await certificates.findByCode(code);
  if (!record) return notFound();

  return ok(toPublicCertificate(record));
}
