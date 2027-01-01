# Telegram ForwardAuth

Use Traefik to restrict one HTTPS origin to members of a private Telegram channel.
Run the Express service on port 8080. Keep this port internal.

Route GET /auth/callback and POST /auth/logout directly to the service.
Attach a middleware like this to the protected application's route.

```yaml
spec:
  forwardAuth:
    address: http://telegram-forward-auth:8080/check
    authRequestHeaders: [Cookie]
    preserveLocationHeader: true
```

Add the [clean headers middleware](test/traefik.yml) after ForwardAuth on the
protected route. It strips Cookie and Authorization before proxying to the
upstream and sets Cache-Control to private, no-store. The test account route
in that file is only for the local test harness.

Traefik forwards the original request on 204. Otherwise the visitor receives
the sign-in redirect, a denial or an error. After sign-in the visitor returns
to /. Avoid shared caching. Keep credentials and callback queries out of logs.
Probe /healthz directly on port 8080 for process health.

## Configuration

- PUBLIC_ORIGIN — dedicated HTTPS origin without a trailing slash
- TELEGRAM_CHANNEL_ID — numeric private channel ID
- TELEGRAM_BOT_TOKEN — token for a channel administrator bot
- TELEGRAM_CLIENT_SECRET — BotFather Web Login secret for that bot
- SESSION_DB — SQLite path, default /data/sessions.sqlite

Register the origin and exact /auth/callback URL with BotFather. Use RS256.
Supply secrets at runtime. Live Telegram sign-in still needs verification.

Mount a persistent volume writable by UID 1000 at /data. Use one replica
and a Recreate deployment strategy. SQLite holds session hashes, Telegram
user IDs and expiry times. Restrict access to the volume. Sessions last one
hour. After restart, members resume with their existing cookies and a fresh
membership check. Incomplete logins must start again. Subsequent checks
are cached for 60 seconds.

## Tests

Use Node.js 22.18+ and Traefik 3.8.1 on PATH or set TRAEFIK_BIN.
Run `npm ci` and `npm test`. Tests start Traefik and local stand-ins for
Telegram and the upstream on loopback ports 8787–8789.

Written by Codex (GPT-6) at Douglas's request.
