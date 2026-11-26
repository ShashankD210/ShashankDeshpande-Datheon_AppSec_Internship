// ============================================================================
// INTENTIONALLY VULNERABLE: a counter-example for teaching and for the exploit test.
// Never import this from app/ or lib/. It exists only so you can SEE the bug the rest of
// the repository fixes.
//
// What's wrong, in one handler:
//   - no authentication: it never asks who is calling
//   - no ownership check: any id returns any record
//   - returns the whole row, including internal fields
// ============================================================================

type Db = {
  candidate: { findUnique(args: { where: { id: string } }): Promise<unknown> };
};

export async function vulnerableGet(db: Db, id: string): Promise<Response> {
  const candidate = await db.candidate.findUnique({ where: { id } });
  return Response.json(candidate);
}
