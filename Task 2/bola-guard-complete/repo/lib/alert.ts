// lib/alert.ts
// Optional security alerting. Set ALERT_WEBHOOK_URL to a Slack-compatible incoming webhook.
// Alerting must never break or slow a request, so failures are swallowed.

export async function notifySecurity(event: string, details: Record<string, unknown>) {
  const url = process.env.ALERT_WEBHOOK_URL;
  if (!url) return;
  try {
    await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text: `[security] ${event} ${JSON.stringify(details)}` }),
      signal: AbortSignal.timeout(3000),
    });
  } catch {
    /* intentionally ignored */
  }
}
