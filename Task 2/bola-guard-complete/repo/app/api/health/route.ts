import { NextResponse } from "next/server";

// Public by design (see PUBLIC_API in middleware.ts). Returns no data about users or the database.
export function GET() {
  return NextResponse.json({ ok: true }, { headers: { "Cache-Control": "no-store" } });
}
