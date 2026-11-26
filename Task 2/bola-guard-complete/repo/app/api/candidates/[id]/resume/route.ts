// app/api/candidates/[id]/resume/route.ts  (nested resource / file access)
//
// Child resources are a frequent IDOR gap: devs guard /candidates/:id but forget
// /candidates/:id/resume, /documents/:docId, /notes/:noteId, or direct storage URLs.
// Rule: authorize the PARENT with the scoped query, then derive the child from it.

import { NextResponse } from "next/server";
import { withAuth, parseId, deny, badRequest } from "@/lib/authz";
import { getResumeKey } from "@/lib/dal/candidates";
import { getSignedDownloadUrl } from "@/lib/storage";

export const GET = withAuth(async (_req, { actor, params, requestId }) => {
  const id = parseId(params.id);
  if (!id) return badRequest(requestId);

  const resumeKey = await getResumeKey(actor, id);
  if (!resumeKey) {
    return deny(requestId, { actor, resource: "candidate.resume", resourceId: id, action: "read" });
  }

  // Short-lived, single-object signed URL (60s). Bucket stays private; no public object URLs.
  const url = await getSignedDownloadUrl(resumeKey, { expiresInSeconds: 60 });
  return NextResponse.json({ url }, { headers: { "Cache-Control": "private, no-store" } });
});
