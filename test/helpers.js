import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createServer } from '../server.mjs';

export const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'lockpick-'));
const DAY = 86400000;
export const NOW = Date.parse('2026-12-18T10:00:00Z');

const res = (status, body = '', headers = {}) => ({ status, headers: { 'content-type': 'text/html; charset=utf-8', ...headers }, body: Buffer.from(body) });

/**
 * A pretend site. `pages` maps a full URL to a response; anything else gets
 * `fallback`. Nothing touches the network.
 */
export function fakeSite({ host = 'example.com', pages = {}, fallback = res(404, 'Not found', { 'content-type': 'text/plain' }), tls = {}, oldTls = false, txt = {}, cname = {}, mx = {}, open = [], down = false } = {}) {
  const seen = [];
  return {
    seen,
    request: async (url, opts = {}) => {
      seen.push({ url, method: opts.method ?? 'GET', headers: opts.headers ?? {} });
      if (down) throw new Error('connect ECONNREFUSED');
      const r = pages[url];
      if (typeof r === 'function') return r(opts);
      if (r) return r;
      return fallback;
    },
    tlsInfo: async (h, port, o = {}) => {
      if (down) throw new Error('connect ECONNREFUSED');
      if (o.maxVersion) { if (oldTls) return { protocol: 'TLSv1.1', authorized: true }; throw new Error('handshake failure'); }
      return { authorized: true, error: null, protocol: 'TLSv1.3', validTo: new Date(NOW + 80 * DAY).toUTCString(), subject: host, issuer: "Let's Encrypt", ...tls };
    },
    tcp: async (address, port) => open.includes(port),
    dns: { txt: async (n) => txt[n] ?? [], cname: async (n) => cname[n] ?? [], mx: async (n) => mx[n] ?? [] },
    addressesOf: async () => ['203.0.113.5'],
  };
}
export { res };

/** A well-run site that passes everything. */
export function goodSite(extra = {}) {
  const headers = {
    'strict-transport-security': 'max-age=31536000; includeSubDomains', 'content-security-policy': "default-src 'self'; frame-ancestors 'self'",
    'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin-when-cross-origin', server: 'cloudflare', 'set-cookie': ['session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax'],
  };
  return fakeSite({
    pages: {
      'https://example.com/': res(200, '<html><title>Example</title><img src="https://cdn.example.com/a.png"></html>', headers),
      'http://example.com/': res(301, '', { location: 'https://example.com/' }),
      'https://example.com/.well-known/security.txt': res(200, 'Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z', { 'content-type': 'text/plain' }),
    },
    txt: { 'example.com': ['v=spf1 include:_spf.google.com -all'], '_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:d@example.com'], '_lockpick.example.com': [] },
    mx: { 'example.com': [{ exchange: 'aspmx.l.google.com', priority: 1 }] },
    ...extra,
  });
}

export async function start(env = {}, { deps, dataDir = tmpDir(), clock = { t: NOW }, ports, fetch: doFetch } = {}) {
  const alerts = [];
  const server = createServer({ env, dataDir, deps, log: () => {}, now: () => clock.t, ports, schedule: false, fetch: doFetch ?? (async (u, init) => { alerts.push(JSON.parse(init.body).text); return { ok: true }; }) });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  let cookie = '';
  const call = async (p, { method = 'GET', body, headers = {} } = {}) => {
    const r = await fetch(base + p, { method, headers: { ...(method !== 'GET' ? { 'X-Lockpick': '1' } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}), ...(cookie ? { Cookie: cookie } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined });
    const sc = r.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return r;
  };
  const json = async (p, o) => (await call(p, o)).json();
  /** Waits until no scan is running. */
  const settle = async () => { for (let i = 0; i < 100 && server.running.size; i++) await new Promise((r) => setTimeout(r, 10)); };
  return { server, base, call, json, settle, alerts, clock, dataDir, signOut: () => { cookie = ''; }, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}
