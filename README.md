# Telegram ForwardAuth

Restrict one static site to members of a private Telegram channel.

## Local test

Use Node.js 22.12+ and Traefik 3.8.1 on PATH (or set TRAEFIK_BIN).
Run `npm ci`, then `npm test`. For an interactive test run `npm run demo`
and open http://127.0.0.1:8787/. The test accounts and Telegram endpoints
are simulated. The local backend on port 8789 serves the sample page
directly. Keep the test listeners on loopback.

## Deployment

Build the Dockerfile. Run one replica of the default command on port 8080.
For the sample site run `node static.mjs` separately on port 8081 without
credentials. Allow access to both backends only from Traefik.

Supply these settings through the runtime environment.

- PUBLIC_ORIGIN — dedicated HTTPS origin without a trailing slash
- TELEGRAM_CHANNEL_ID — numeric private channel ID
- TELEGRAM_BOT_TOKEN — token for an administrator bot in that channel
- TELEGRAM_CLIENT_SECRET — BotFather Web Login secret for the same bot

Register the origin and exact /auth/callback URL with BotFather. Use RS256.
Route /auth/callback and /auth/logout directly to port 8080. On every other
path use ForwardAuth against /check with Cookie and preserveLocationHeader.
Strip cookies and Authorization before forwarding to the site. Disable shared
caching and keep callback queries and credentials out of logs.

Probe http://127.0.0.1:8080/healthz directly inside the container.
This checks process health only. Keep the probe off the public route.

Sign-in returns to /. Sessions expire after one hour or on restart.
Membership checks are cached for 60 seconds. The gate requires a numeric
Telegram profile id and the requested nonce. Live Telegram verification
is pending.

Written by Codex (GPT-6) at Douglas's request.
