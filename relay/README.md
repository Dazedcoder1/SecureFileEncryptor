# Room server

The small server that lets two devices in a room reach each other. It passes on
encrypted data it can't read; the protocol is in
[`docs/ROOMS.md`](../docs/ROOMS.md). It runs on Cloudflare Workers with Durable
Objects, which the free plan includes.

## Running it locally

```bash
cd relay
npm ci
npm run dev      # http://127.0.0.1:8787
npm test         # starts its own copy with wrangler dev
```

To use a local server with the website: `VITE_SFE_RELAY_URL=http://127.0.0.1:8787 npm run dev` in `web/`.

## Putting it online

This needs a Cloudflare account (the free plan is enough for personal use).

1. Make an account at [dash.cloudflare.com](https://dash.cloudflare.com/sign-up).
2. On your computer:
   ```bash
   cd relay
   npm ci
   npx wrangler login     # opens the browser to allow it
   npx wrangler deploy
   ```
   The first time, Cloudflare asks you to pick a `workers.dev` subdomain. The
   last lines show the address, like `https://sfe-relay.yourname.workers.dev`.
3. Check it: opening that address shows `{"service":"sfe-relay","protocol":1}`.
4. On GitHub: **Settings → Secrets and variables → Actions → Variables → New
   repository variable**, name `SFE_RELAY_URL`, value the address from step 2.
5. Run the *Web app* workflow on `main` (Actions → Web app → Run workflow) so
   the website picks it up. The next Android build (and the APK attached to the
   next release) uses it too. Android users can also type the address under
   Settings → Rooms.

Settings in `wrangler.toml`: `WAIT_MINUTES` (how long a room waits for someone
to join, 15) and `MAX_HOURS` (the longest a room stays open, 6).

Updating the server later is `npx wrangler deploy` again. If Cloudflare's
daily free limits are reached, new rooms fail until the next day; see
Cloudflare's Workers pricing page for the current limits.
