const fs = require("fs");
const path = require("path");

const LOG_DIR = path.join(__dirname, "logs");
const LOG_FILE = path.join(LOG_DIR, "audit.log");

if (!fs.existsSync(LOG_DIR)) {
  fs.mkdirSync(LOG_DIR, { recursive: true });
}

/**
 * Append one structured JSON line per request outcome. Real-world
 * equivalent: ship this to your SIEM / log pipeline instead of a file,
 * and alert when `outcome: "denied"` spikes for one IP or one path —
 * that pattern is exactly what ID enumeration looks like from the
 * outside (see docs/LESSONS_LEARNED.md).
 */
function auditLog({ req, outcome, reason, callerUserId, recordUserId }) {
  const entry = {
    ts: new Date().toISOString(),
    ip: req.ip,
    method: req.method,
    path: req.originalUrl,
    outcome, // "allowed" | "denied"
    reason, // e.g. "no_token" | "wrong_owner" | "ok" | "not_found"
    callerUserId: callerUserId ?? null,
    recordUserId: recordUserId ?? null
  };
  fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + "\n");
  return entry;
}

module.exports = { auditLog, LOG_FILE };
