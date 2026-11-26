/**
 * Regression tests for the FIXED app. These exist so that if someone
 * later "refactors" auth.js and accidentally reintroduces the IDOR,
 * CI fails instead of the bug shipping quietly.
 */
const request = require("supertest");

// We build a fresh app instance per test file by requiring server.js
// in a child process is overkill here — instead we re-require the
// route logic directly against an express app for speed.
const express = require("express");
const { records } = require("../data");
const { requireAuth, requireOwnership } = require("../auth");

function buildApp() {
  const app = express();

  app.get("/api/v1/dashboard", requireAuth, (req, res) => {
    const { userId, appId } = req.query;
    const record = records.find(
      (r) => String(r.userId) === String(userId) || r.appId === appId
    );
    if (!record) return res.status(404).json({ error: "Not found" });
    if (!requireOwnership(record, req.callerUserId)) {
      return res.status(403).json({ error: "Forbidden: not your record" });
    }
    return res.status(200).json(record);
  });

  // v2: lookup by UUID publicId instead of sequential userId — still
  // requires the same auth + ownership checks (UUIDs are defense in
  // depth, not a substitute for access control).
  app.get("/api/v2/dashboard", requireAuth, (req, res) => {
    const { publicId } = req.query;
    const record = records.find((r) => r.publicId === publicId);
    if (!record) return res.status(404).json({ error: "Not found" });
    if (!requireOwnership(record, req.callerUserId)) {
      return res.status(403).json({ error: "Forbidden: not your record" });
    }
    return res.status(200).json(record);
  });

  return app;
}

describe("GET /api/v1/dashboard (secure)", () => {
  const app = buildApp();

  test("rejects requests with no Authorization header", async () => {
    const res = await request(app).get("/api/v1/dashboard?userId=104");
    expect(res.status).toBe(401);
  });

  test("rejects an authenticated user requesting someone else's record", async () => {
    const res = await request(app)
      .get("/api/v1/dashboard?userId=104")
      .set("Authorization", "Bearer token-101");
    expect(res.status).toBe(403);
  });

  test("allows the authenticated owner to fetch their own record", async () => {
    const res = await request(app)
      .get("/api/v1/dashboard?userId=104")
      .set("Authorization", "Bearer token-104");
    expect(res.status).toBe(200);
    expect(res.body.userId).toBe(104);
  });

  test("returns 404 for an unknown id even when authenticated", async () => {
    const res = await request(app)
      .get("/api/v1/dashboard?userId=999")
      .set("Authorization", "Bearer token-104");
    expect(res.status).toBe(404);
  });
});

describe("GET /api/v2/dashboard (UUID-keyed, secure)", () => {
  const app = buildApp();
  const rahulsPublicId = records.find((r) => r.userId === 104).publicId;

  test("still rejects an unauthenticated request even with a valid UUID", async () => {
    const res = await request(app).get(`/api/v2/dashboard?publicId=${rahulsPublicId}`);
    expect(res.status).toBe(401);
  });

  test("still rejects the wrong authenticated owner", async () => {
    const res = await request(app)
      .get(`/api/v2/dashboard?publicId=${rahulsPublicId}`)
      .set("Authorization", "Bearer token-101");
    expect(res.status).toBe(403);
  });

  test("allows the correct owner, looked up by UUID", async () => {
    const res = await request(app)
      .get(`/api/v2/dashboard?publicId=${rahulsPublicId}`)
      .set("Authorization", "Bearer token-104");
    expect(res.status).toBe(200);
    expect(res.body.userId).toBe(104);
  });
});
