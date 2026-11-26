// Integration tests against a REAL Postgres (Testcontainers): real schema, real RLS policies,
// real least-privilege role. Requires Docker.   Run: npm run test:integration
//
// What this proves that mocked tests can't:
//   - the scoped queries return/affect the right rows,
//   - RLS independently blocks cross-user access (and fails closed with no actor set),
//   - recruiterNotes are stored encrypted,
//   - a disabled user is locked out on the next request.

import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { Client } from "pg";
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { NextRequest } from "next/server";

vi.mock("next-auth/next", () => ({ getServerSession: vi.fn() }));
vi.mock("@/lib/auth-options", () => ({ authOptions: {} }));

const A = "11111111-1111-4111-8111-111111111111"; // candidate user A
const B = "22222222-2222-4222-8222-222222222222"; // candidate user B
const R = "33333333-3333-4333-8333-333333333333"; // recruiter assigned to B's candidate only
const ADM = "44444444-4444-4444-8444-444444444444"; // admin
const CA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"; // A's candidate record
const CB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"; // B's candidate record

const root = path.resolve(__dirname, "../..");

let container: StartedPostgreSqlContainer;
let admin: Client; // superuser connection: seeding and ground-truth checks
let appUrl: string;
let getServerSession: ReturnType<typeof vi.fn>;
let idRoute: typeof import("@/app/api/candidates/[id]/route");
let listRoute: typeof import("@/app/api/candidates/route");
let disableRoute: typeof import("@/app/api/admin/users/[id]/disable/route");

const login = (email: string) => getServerSession.mockResolvedValue({ user: { email } });
const call = (method: string, url: string, body?: unknown) =>
  new NextRequest(`http://localhost${url}`, {
    method,
    headers: body ? { "content-type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
const idCtx = (id: string) => ({ params: Promise.resolve({ id }) });

beforeAll(async () => {
  container = await new PostgreSqlContainer("postgres:16-alpine").start();
  const adminUrl = container.getConnectionUri();

  // 1) schema (as the owner/superuser)
  execSync("npx prisma db push --skip-generate --accept-data-loss", {
    cwd: root,
    env: { ...process.env, DATABASE_URL: adminUrl },
    stdio: "inherit",
  });

  // 2) least-privilege role + RLS policies, exactly the files the repo ships
  admin = new Client({ connectionString: adminUrl });
  await admin.connect();
  await admin.query(readFileSync(path.join(root, "prisma/app-role.sql"), "utf8"));
  await admin.query(readFileSync(path.join(root, "prisma/rls.sql"), "utf8"));
  await admin.query(`ALTER ROLE app_user PASSWORD 'app_pw'`);

  // 3) seed (superuser bypasses RLS)
  await admin.query(`
    INSERT INTO "User"(id, email, role) VALUES
      ('${A}',   'a@example.com',     'USER'),
      ('${B}',   'b@example.com',     'USER'),
      ('${R}',   'r@example.com',     'RECRUITER'),
      ('${ADM}', 'admin@example.com', 'ADMIN');
    INSERT INTO "Candidate"(id, "ownerId", "fullName", email, status, "updatedAt") VALUES
      ('${CA}', '${A}', 'Asha (A)',   'a@example.com', 'NEW', now()),
      ('${CB}', '${B}', 'Bharat (B)', 'b@example.com', 'NEW', now());
    INSERT INTO "CandidateRecruiter"("candidateId", "userId") VALUES ('${CB}', '${R}');
  `);

  // 4) point the app at the restricted role BEFORE importing anything that builds a PrismaClient
  const u = new URL(adminUrl);
  u.username = "app_user";
  u.password = "app_pw";
  appUrl = u.toString();
  process.env.DATABASE_URL = appUrl;
  process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 9).toString("base64");

  ({ getServerSession } = (await import("next-auth/next")) as unknown as { getServerSession: ReturnType<typeof vi.fn> });
  idRoute = await import("@/app/api/candidates/[id]/route");
  listRoute = await import("@/app/api/candidates/route");
  disableRoute = await import("@/app/api/admin/users/[id]/disable/route");
});

afterAll(async () => {
  await admin?.end();
  await container?.stop();
});

describe("object-level access through the real API handlers", () => {
  it("A reads A's own record", async () => {
    login("a@example.com");
    const res = await idRoute.GET(call("GET", `/api/candidates/${CA}`), idCtx(CA));
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ id: CA, fullName: "Asha (A)" });
  });

  it("A cannot read B's record: generic 403, no data", async () => {
    login("a@example.com");
    const res = await idRoute.GET(call("GET", `/api/candidates/${CB}`), idCtx(CB));
    const text = await res.text();
    expect(res.status).toBe(403);
    expect(text).not.toContain("Bharat");
    expect(text).not.toContain("b@example.com");
  });

  it("A cannot modify or delete B's record, and B's row is untouched", async () => {
    login("a@example.com");
    expect((await idRoute.PATCH(call("PATCH", `/api/candidates/${CB}`, { fullName: "pwned" }), idCtx(CB))).status).toBe(403);
    expect((await idRoute.DELETE(call("DELETE", `/api/candidates/${CB}`), idCtx(CB))).status).toBe(403);
    const { rows } = await admin.query(`SELECT "fullName" FROM "Candidate" WHERE id = $1`, [CB]);
    expect(rows).toEqual([{ fullName: "Bharat (B)" }]);
  });

  it("list returns only the caller's own records", async () => {
    login("a@example.com");
    const body = await (await listRoute.GET(call("GET", "/api/candidates"), { params: Promise.resolve({}) })).json();
    expect(body.items.map((c: { id: string }) => c.id)).toEqual([CA]);
  });

  it("create stamps ownership from the session even if the body tries to set it", async () => {
    login("a@example.com");
    const spoof = await listRoute.POST(call("POST", "/api/candidates", { fullName: "Spoof", ownerId: B }), { params: Promise.resolve({}) });
    expect(spoof.status).toBe(400); // unknown key rejected

    const ok = await listRoute.POST(call("POST", "/api/candidates", { fullName: "Second profile" }), { params: Promise.resolve({}) });
    expect(ok.status).toBe(201);
    const { id } = await ok.json();
    const { rows } = await admin.query(`SELECT "ownerId" FROM "Candidate" WHERE id = $1`, [id]);
    expect(rows[0].ownerId).toBe(A);
    await admin.query(`DELETE FROM "Candidate" WHERE id = $1`, [id]);
  });
});

describe("roles: recruiter and admin", () => {
  it("recruiter lists only assigned candidates and cannot open others", async () => {
    login("r@example.com");
    const list = await (await listRoute.GET(call("GET", "/api/candidates"), { params: Promise.resolve({}) })).json();
    expect(list.items.map((c: { id: string }) => c.id)).toEqual([CB]);
    expect((await idRoute.GET(call("GET", `/api/candidates/${CA}`), idCtx(CA))).status).toBe(403);
  });

  it("recruiter can set status/notes; notes are stored encrypted, visible to recruiters, hidden from the candidate", async () => {
    login("r@example.com");
    const patch = await idRoute.PATCH(
      call("PATCH", `/api/candidates/${CB}`, { status: "SCREENING", recruiterNotes: "very strong profile" }),
      idCtx(CB)
    );
    expect(patch.status).toBe(200);
    expect(await patch.json()).toMatchObject({ status: "SCREENING", recruiterNotes: "very strong profile" });

    const { rows } = await admin.query(`SELECT "recruiterNotes" FROM "Candidate" WHERE id = $1`, [CB]);
    expect(rows[0].recruiterNotes.startsWith("v1:")).toBe(true);
    expect(rows[0].recruiterNotes).not.toContain("strong");

    login("b@example.com"); // the candidate themself
    const own = await (await idRoute.GET(call("GET", `/api/candidates/${CB}`), idCtx(CB))).json();
    expect(own.fullName).toBe("Bharat (B)");
    expect(own).not.toHaveProperty("recruiterNotes");
  });

  it("a candidate cannot set their own status (property-level), and a recruiter cannot rename the candidate", async () => {
    login("b@example.com");
    expect((await idRoute.PATCH(call("PATCH", `/api/candidates/${CB}`, { status: "OFFER" }), idCtx(CB))).status).toBe(403);
    login("r@example.com");
    expect((await idRoute.PATCH(call("PATCH", `/api/candidates/${CB}`, { fullName: "x" }), idCtx(CB))).status).toBe(403);
  });

  it("admin sees everything", async () => {
    login("admin@example.com");
    const body = await (await listRoute.GET(call("GET", "/api/candidates"), { params: Promise.resolve({}) })).json();
    expect(body.items.map((c: { id: string }) => c.id).sort()).toEqual([CA, CB].sort());
  });

  it("only admins reach the admin route", async () => {
    login("a@example.com");
    expect((await disableRoute.POST(call("POST", `/api/admin/users/${B}/disable`), idCtx(B))).status).toBe(403);
    const { rows } = await admin.query(`SELECT disabled FROM "User" WHERE id = $1`, [B]);
    expect(rows[0].disabled).toBe(false);
  });
});

describe("Postgres row-level security, independent of application code", () => {
  it("fails closed: with no actor set, the app role sees zero rows", async () => {
    const app = new Client({ connectionString: appUrl });
    await app.connect();
    const { rows } = await app.query(`SELECT count(*)::int AS n FROM "Candidate"`);
    expect(rows[0].n).toBe(0);
    await app.end();
  });

  it("raw SQL as user A (bypassing every scope helper) still cannot see or change B's row", async () => {
    const app = new Client({ connectionString: appUrl });
    await app.connect();
    await app.query("BEGIN");
    await app.query(`SELECT set_config('app.user_id', $1, true), set_config('app.role', 'USER', true)`, [A]);

    const visible = await app.query(`SELECT id FROM "Candidate"`); // no WHERE at all
    expect(visible.rows.map((r) => r.id)).toEqual([CA]);

    const update = await app.query(`UPDATE "Candidate" SET "fullName" = 'pwned' WHERE id = $1`, [CB]);
    expect(update.rowCount).toBe(0);
    const del = await app.query(`DELETE FROM "Candidate" WHERE id = $1`, [CB]);
    expect(del.rowCount).toBe(0);

    await expect(
      app.query(`INSERT INTO "Candidate"(id, "ownerId", "fullName", email, "updatedAt") VALUES (gen_random_uuid(), $1, 'x', 'x@example.com', now())`, [B])
    ).rejects.toThrow(/row-level security/i);
    await app.query("ROLLBACK");
    await app.end();
  });

  it("the audit trail is append-only for the app role", async () => {
    const app = new Client({ connectionString: appUrl });
    await app.connect();
    await app.query(`INSERT INTO "AuditLog"(id, event, "requestId") VALUES (gen_random_uuid(), 'test', 'req-1')`);
    await expect(app.query(`UPDATE "AuditLog" SET event = 'tampered'`)).rejects.toThrow(/permission denied/i);
    await expect(app.query(`DELETE FROM "AuditLog"`)).rejects.toThrow(/permission denied/i);
    await app.end();
  });
});

describe("denied attempts are audited; disabled accounts are locked out", () => {
  it("A's earlier cross-user attempts were written to AuditLog", async () => {
    const { rows } = await admin.query(
      `SELECT count(*)::int AS n FROM "AuditLog" WHERE event = 'authz_denied' AND "actorId" = $1`,
      [A]
    );
    expect(rows[0].n).toBeGreaterThan(0);
  });

  it("a disabled user gets 401 on their very next request", async () => {
    login("a@example.com");
    expect((await idRoute.GET(call("GET", `/api/candidates/${CA}`), idCtx(CA))).status).toBe(200);
    await admin.query(`UPDATE "User" SET disabled = true WHERE id = $1`, [A]);
    expect((await idRoute.GET(call("GET", `/api/candidates/${CA}`), idCtx(CA))).status).toBe(401);
  });
});
