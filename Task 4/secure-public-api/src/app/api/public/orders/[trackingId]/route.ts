import type { NextRequest } from "next/server";
import { ordersRepo } from "@/lib/repo";
import { toPublicOrder } from "@/lib/public-dto";
import { clientIp, notFound, ok, tooMany } from "@/lib/http";
import { rateLimit } from "@/lib/rate-limit";

// High-entropy IDs (>= 40 bits) make enumeration impractical.
const TRACKING_RE = /^TRK-[A-F0-9]{10,16}$/;

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ trackingId: string }> },
) {
  const rl = rateLimit(`order:${clientIp(req)}`);
  if (!rl.allowed) return tooMany(rl.retryAfter);

  const { trackingId } = await params;
  if (!TRACKING_RE.test(trackingId)) return notFound();

  const order = await ordersRepo.findByTrackingId(trackingId);
  if (!order) return notFound();

  return ok(toPublicOrder(order));
}
