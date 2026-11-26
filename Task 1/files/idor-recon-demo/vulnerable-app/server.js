/**
 * VULNERABLE DEMO APP — for education / authorized testing only.
 *
 * This server simulates a "student/customer dashboard" that looks up a
 * record by ?userId= or ?appId= in the query string. It never checks
 * whether a request is authenticated, and never checks whether the
 * caller is allowed to see the specific record requested. This is a
 * textbook Insecure Direct Object Reference (IDOR) / Broken Access
 * Control (OWASP A01:2021) bug.
 *
 * Run:  npm install && npm start
 * Try:
 *   curl "http://localhost:3000/api/v1/dashboard?userId=104"
 *   curl "http://localhost:3000/api/v1/dashboard?appId=DT-2026-003"
 *
 * Notice: no Authorization header, no cookie, no session — and it
 * still returns full personal data for ANY id you guess.
 */

const express = require("express");
const records = require("./data");

const app = express();
const PORT = process.env.PORT || 3000;

// A fake "login" endpoint exists, but — this is the bug — nothing
// downstream ever checks whether it was called.
app.get("/api/v1/login", (req, res) => {
  res.json({ note: "Pretend this issues a session. The dashboard route below never checks it." });
});

app.get("/api/v1/dashboard", (req, res) => {
  const { userId, appId } = req.query;

  // BUG: no auth check here at all (no cookie/session/token verification)
  // BUG: no authorization check (no "does this record belong to the caller?")
  const record = records.find(
    (r) => String(r.userId) === String(userId) || r.appId === appId
  );

  if (!record) {
    return res.status(404).json({ error: "Not found" });
  }
  return res.status(200).json(record); // <-- leaks full PII, unauthenticated
});

app.listen(PORT, () => {
  console.log(`[VULNERABLE DEMO] listening on http://localhost:${PORT}`);
  console.log(`Try: curl "http://localhost:${PORT}/api/v1/dashboard?userId=104"`);
});
