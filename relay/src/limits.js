// Limits on how often one network address may open and join rooms (see
// docs/ROOMS.md). Without them a script could join every waiting room as its
// guest, which closes it, and take a guess at each code.

const number = (env, name, fallback) => {
  const v = Number(env[name]);
  return Number.isFinite(v) && v >= 0 ? v : fallback;
};

/**
 * Who a request counts against: its IP address, or the /64 network for IPv6,
 * because one home or phone usually gets a whole /64. Loopback addresses only
 * appear when testing on this computer with `wrangler dev`; they aren't limited.
 */
export function networkOf(ip) {
  if (!ip) return null;
  if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.')) return null;
  if (!ip.includes(':')) return ip;
  if (ip.toLowerCase().startsWith('::ffff:') && ip.includes('.')) return networkOf(ip.slice(7));
  // Expand "::" and keep the first four groups.
  const [head, tail = ''] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const gap = Math.max(0, 8 - h.length - t.length);
  const groups = ip.includes('::') ? [...h, ...Array(gap).fill('0'), ...t] : h;
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

/** Seconds to wait before this network may open or join another room; 0 when it may now. */
export async function attemptsLeft(request, env, role) {
  const net = networkOf(request.headers.get('CF-Connecting-IP'));
  if (!net || !env.LIMITS) return 0;
  const limit = role === 'host' ? number(env, 'HOST_ATTEMPTS', 30) : number(env, 'JOIN_ATTEMPTS', 20);
  if (!limit) return 0;
  const minutes = number(env, 'ATTEMPT_MINUTES', 10) || 10;
  try {
    const stub = env.LIMITS.get(env.LIMITS.idFromName(net));
    const r = await stub.fetch(`https://limits/take?kind=${role}&limit=${limit}&minutes=${minutes}`);
    return (await r.json()).wait;
  } catch {
    // If counting fails, let the attempt through rather than break rooms for everyone.
    return 0;
  }
}

/**
 * Counts room attempts for one network address. Each kind (opening, joining)
 * has a bucket of `limit` attempts that refills over `minutes`. The counts are
 * all this keeps, and they are deleted once the bucket would be full again.
 */
export class Limits {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    const q = new URL(request.url).searchParams;
    const kind = q.get('kind') === 'host' ? 'host' : 'guest';
    const limit = Math.max(1, Number(q.get('limit')) || 1);
    const windowMs = Math.max(0.01, Number(q.get('minutes')) || 10) * 60_000;
    const perMs = limit / windowMs;
    const now = Date.now();
    const saved = (await this.ctx.storage.get(kind)) ?? { left: limit, at: now };
    const left = Math.min(limit, saved.left + (now - saved.at) * perMs);
    let wait = 0;
    if (left >= 1) {
      await this.ctx.storage.put(kind, { left: left - 1, at: now });
    } else {
      wait = Math.ceil((1 - left) / perMs / 1000);
      await this.ctx.storage.put(kind, { left, at: now });
    }
    // Forget this network once nothing it did still counts.
    const after = wait ? left : left - 1;
    await this.ctx.storage.setAlarm(now + Math.ceil((limit - after) / perMs));
    return Response.json({ wait });
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}
