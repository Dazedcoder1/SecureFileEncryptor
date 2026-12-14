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
After that, GitHub puts the relay online and connects the website to it.

1. Make an account at [dash.cloudflare.com](https://dash.cloudflare.com/sign-up).
2. In Cloudflare, make an API token: **My Profile → API Tokens → Create
   Token**, pick the **Edit Cloudflare Workers** template, choose your account
   under *Account Resources* and *All zones* under *Zone Resources*, then
   **Continue to summary → Create Token**. Copy the token; Cloudflare shows it
   only once.
3. Copy your **Account ID**. It's on the right of the *Workers & Pages* page,
   and it's the long code after `dash.cloudflare.com/` in the address bar.
4. On GitHub: **Settings → Secrets and variables → Actions → New repository
   secret**. Add `CLOUDFLARE_API_TOKEN` (the token) and `CLOUDFLARE_ACCOUNT_ID`
   (the account ID). Keep the token to these secrets only.
5. Run the *Room relay* workflow (**Actions → Room relay → Run workflow**). It
   picks a `workers.dev` address if the account has none, deploys the relay,
   checks that it answers, shows the address in the run's summary and rebuilds
   the website. It runs again by itself whenever `relay/` changes on `main`.

The website and Android builds find the relay through the same secrets, so the
next Android build (and the APK attached to the next release) uses it too.
Android users can also type an address under Settings → Rooms.

### Other ways

- From your own computer: `cd relay && npm ci && npx wrangler login && npx wrangler deploy`.
- To use a relay hosted somewhere else, set the repository variable
  `SFE_RELAY_URL` (**Settings → Secrets and variables → Actions → Variables**)
  to its address; it takes priority over the Cloudflare secrets. Then run the
  *Web app* workflow on `main`.

Opening the relay's address shows `{"service":"sfe-relay","protocol":1}`.

Settings in `wrangler.toml`: `WAIT_MINUTES` (how long a room waits for someone
to join, 15), `MAX_HOURS` (the longest a room stays open, 6) and
`HOST_SILENT_SECONDS` (how long the device that made a room may go without a
keep-alive before a guest is told it isn't answering, 150) and `AWAY_SECONDS`
(how long a room waits for a device whose connection dropped, 180), and the
attempt limits per network address: `HOST_ATTEMPTS` (rooms opened, 30),
`JOIN_ATTEMPTS` (rooms joined, 20) and `ATTEMPT_MINUTES` (over how long, 10).
A limit of 0 turns it off. The counts live in a second Durable Object class,
`Limits` (migration `v2`), one per address, and are deleted once they have run
down. Local tests with `wrangler dev` come from 127.0.0.1, which isn't limited.

Updates to `relay/` on `main` are deployed by the *Room relay* workflow. If Cloudflare's
daily free limits are reached, new rooms fail until the next day; see
Cloudflare's Workers pricing page for the current limits.
