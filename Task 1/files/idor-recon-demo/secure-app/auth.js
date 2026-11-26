const { sessions } = require("./data");
const { auditLog } = require("./audit-log");

/**
 * Step 1 of the fix: AUTHENTICATION.
 * Reject the request outright if there's no valid session/token.
 * (No frontend-only "you're not logged in, redirecting..." — this is
 * enforced server-side, which is what the vulnerable app skipped.)
 */
function requireAuth(req, res, next) {
  const header = req.headers["authorization"]; // e.g. "Bearer token-104"
  const token = header && header.startsWith("Bearer ") ? header.slice(7) : null;

  const callerUserId = token ? sessions[token] : undefined;
  if (!callerUserId) {
    auditLog({ req, outcome: "denied", reason: "no_token" });
    return res.status(401).json({ error: "Unauthorized: missing or invalid token" });
  }

  req.callerUserId = callerUserId;
  next();
}

/**
 * Step 2 of the fix: OBJECT-LEVEL AUTHORIZATION.
 * Being logged in is not enough — the authenticated caller must also
 * own the specific record they're asking for. This is the check the
 * vulnerable app never performed.
 */
function requireOwnership(record, callerUserId) {
  return record && record.userId === callerUserId;
}

module.exports = { requireAuth, requireOwnership };
