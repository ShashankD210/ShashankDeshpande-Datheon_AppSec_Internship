/**
 * FIXED DEMO APP — the dashboard endpoint now has:
 *   1. Authentication  — is there a valid session/token at all?
 *   2. Authorization   — does THIS caller own THIS specific record?
 *   3. Rate limiting    — throttle repeated lookups per IP (slows enumeration)
 *   4. Audit logging    — every outcome written as structured JSON
 *
 * It also exposes an /api/v2 route keyed by a non-guessable UUID
 * (`publicId`) instead of a sequential integer, as a DEFENSE-IN-DEPTH
 * layer on top of #1 and #2 — not a replacement for them. See
 * docs/LESSONS_LEARNED.md for why.
 *
 * Run:  npm install && npm start
 *
 *   curl -i "http://localhost:3001/api/v1/dashboard?userId=104"
 *     -> 401 Unauthorized
 *   curl -i -H "Authorization: Bearer token-101" \
 *     "http://localhost:3001/api/v1/dashboard?userId=104"
 *     -> 403 Forbidden
 *   curl -i -H "Authorization: Bearer token-104" \
 *     "http://localhost:3001/api/v1/dashboard?userId=104"
 *     -> 200 OK
 *   curl -i -H "Authorization: Bearer token-104" \
 *     "http://localhost:3001/api/v2/dashboard?publicId=<the generated UUID>"
 *     -> 200 OK (same record, looked up by UUID)
 *
 * The UUIDs are generated fresh each time the server starts (see
 * data.js) — look them up by calling GET /api/v1/dashboard?userId=104
 * first and reading `publicId` from the response, or add a quick
 * console.log(records) in data.js while exploring locally.
 */

const express = require("express");
const rateLimit = require("express-rate-limit");
const { records } = require("./data");
const { requireAuth, requireOwnership } = require("./auth");
const { auditLog } = require("./audit-log");

const app = express();
const PORT = process.env.PORT || 3001;

app.set("trust proxy", 1);

// Defense-in-depth #1: slow down brute-force ID enumeration.
// 20 requests per minute per IP to the dashboard routes.
const dashboardLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    auditLog({ req, outcome: "denied", reason: "rate_limited" });
    res.status(429).json({ error: "Too many requests — slow down." });
  }
});

function handleDashboard(lookup) {
  return (req, res) => {
    const record = lookup(req);

    if (!record) {
      auditLog({ req, outcome: "denied", reason: "not_found", callerUserId: req.callerUserId });
      return res.status(404).json({ error: "Not found" });
    }

    if (!requireOwnership(record, req.callerUserId)) {
      auditLog({
        req,
        outcome: "denied",
        reason: "wrong_owner",
        callerUserId: req.callerUserId,
        recordUserId: record.userId
      });
      return res.status(403).json({ error: "Forbidden: not your record" });
    }

    auditLog({
      req,
      outcome: "allowed",
      reason: "ok",
      callerUserId: req.callerUserId,
      recordUserId: record.userId
    });
    return res.status(200).json(record);
  };
}

// v1: lookup by sequential userId or human-readable appId (original shape)
app.get(
  "/api/v1/dashboard",
  dashboardLimiter,
  requireAuth,
  handleDashboard((req) => {
    const { userId, appId } = req.query;
    return records.find(
      (r) => String(r.userId) === String(userId) || r.appId === appId
    );
  })
);

// v2: lookup by non-guessable UUID instead — still requires auth + ownership
app.get(
  "/api/v2/dashboard",
  dashboardLimiter,
  requireAuth,
  handleDashboard((req) => {
    const { publicId } = req.query;
    return records.find((r) => r.publicId === publicId);
  })
);

app.listen(PORT, () => {
  console.log(`[FIXED DEMO] listening on http://localhost:${PORT}`);
});

module.exports = app;
