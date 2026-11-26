# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability reporting
(repository **Security** tab → **Report a vulnerability**) and include:

- a description and the affected file/endpoint,
- steps or a proof of concept to reproduce,
- the impact you expect.

You can expect an acknowledgement within a few days. Please allow reasonable time for a fix before public disclosure.

## Scope and intended use

This repository is a **reference implementation** of cookie-based session security (signed HttpOnly cookies,
rotating refresh tokens, sliding-window rate limiting). Before using it in production you must at least:

- terminate TLS in front of it (all cookies are `Secure`);
- replace the demo user store in `src/server.js` with a real one;
- set `REDIS_URL` so sessions and rate limits are shared and persistent;
- set `TRUST_PROXY` correctly for your network, or IP-based limits will not work;
- keep `SESSION_SECRET` in a secret manager and rotate it (see README, "Signing");
- serve a strict Content-Security-Policy from the app that hosts your front end.

See the README roadmap and production checklist for the full list.

## Secrets

Never commit `.env` or real secrets. If a secret is committed by mistake, treat it as compromised: rotate it
immediately, then remove it from history.
