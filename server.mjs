// Runs Lockpick.
//   /app/   your dashboard: sites, scans, findings and fixes
// Settings:
//   PORT, HOST                 where to listen (default 127.0.0.1:8080; set HOST=0.0.0.0 on a server)
//   LOCKPICK_PASSWORD          your dashboard password (needed when not on your own computer)
//   LOCKPICK_ALERT_WEBHOOK     optional: a Slack (or similar) incoming-webhook URL for new findings
//   LOCKPICK_DATA_DIR          where everything is kept (default ./data)
//   LOCKPICK_TRUST_PROXY       set to 1 behind a proxy such as Render's
//   LOCKPICK_SECRET            signs sign-in cookies (made and kept in the data folder if not set)
//   LOCKPICK_ALLOW_PRIVATE     set to 1 to scan sites on private addresses (an office network, say)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { Store, InputError } from './src/store.js';
import { runScan, grade } from './src/scan.js';
import { verify, recordValue, FILE_PATH } from './src/verify.js';
import { realDeps, BlockedAddress } from './src/net.js';
import { sameText, loadSecret, sessions, readCookie, sessionCookie, limiter, COOKIE } from './src/auth.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const SITE = path.join(here, 'site');
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8' };
const CSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const LOOPBACK = (ip) => ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';

export function staticFile(urlPath) {
  let rel;
  try { rel = decodeURIComponent(urlPath); } catch { return null; }
  if (rel.endsWith('/')) rel += 'index.html';
  const parts = rel.split('/').filter(Boolean);
  if (!parts.length || !['app', 'shared', 'fonts', 'logo.svg', 'favicon.svg'].includes(parts[0])) return null;
  if (parts.some((p) => p === '..' || p.startsWith('.'))) return null;
  const file = path.join(SITE, ...parts);
  return file.startsWith(SITE + path.sep) ? file : null;
}

/** A plain-text report of a scan, to hand to whoever fixes things. */
export function markdownReport(site, scan) {
  const g = grade(scan.findings, site.accepted);
  const lines = [`# Lockpick report for ${site.url}`, '', `Scanned ${new Date(scan.at).toUTCString()}. Grade ${g.grade} (${g.score} out of 100).`, ''];
  const open = scan.findings.filter((f) => !site.accepted.includes(f.id));
  const accepted = scan.findings.filter((f) => site.accepted.includes(f.id));
  if (!open.length) lines.push('Nothing to fix.', '');
  for (const f of open) lines.push(`## ${f.severity.toUpperCase()}: ${f.title}`, '', f.detail, '', `**How to fix it:** ${f.fix}`, ...(f.evidence ? ['', `Evidence: \`${f.evidence.replace(/`/g, "'")}\``] : []), '');
  if (accepted.length) lines.push('## Accepted', '', ...accepted.map((f) => `- ${f.title}`), '');
  lines.push('## Passed', '', ...scan.passed.map((p) => `- ${p.name}`), '');
  return `${lines.join('\n')}\n`;
}

export function createServer({ env = process.env, dataDir, deps, log = console.log, now = () => Date.now(), fetch: doFetch = fetch, ports, schedule = true } = {}) {
  const dir = dataDir ?? env.LOCKPICK_DATA_DIR ?? path.join(here, 'data');
  const store = new Store(dir, { now });
  const allowPrivate = env.LOCKPICK_ALLOW_PRIVATE === '1';
  const net = deps ?? realDeps({ allowPrivate });
  const password = env.LOCKPICK_PASSWORD || '';
  const trustProxy = env.LOCKPICK_TRUST_PROXY === '1';
  const alertHook = env.LOCKPICK_ALERT_WEBHOOK || '';
  const auth = sessions(loadSecret(env, dir), { now });
  const version = crypto.createHash('sha256').update(password).digest('hex').slice(0, 12);
  const loginLimit = limiter({ max: 10, windowMs: 15 * 60e3, now });
  const running = new Map(); // site id -> { step, of, name }

  const send = (res, status, data, extra = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
    res.end(JSON.stringify(data));
  };
  const remoteOf = (req) => {
    const fwd = req.headers['x-forwarded-for'];
    return trustProxy ? String(fwd || '').split(',').pop().trim() || req.socket.remoteAddress : req.socket.remoteAddress;
  };
  const isAdmin = (req) => {
    const s = auth.read(readCookie(req.headers.cookie, COOKIE));
    if (s?.who === 'admin' && password && s.version === version) return true;
    return !password && LOOPBACK(remoteOf(req)) && !(req.headers['x-forwarded-for'] && !trustProxy);
  };
  async function readJson(req) {
    const chunks = [];
    let size = 0;
    for await (const c of req) { size += c.length; if (size > 20000) throw new InputError('That request is too big.'); chunks.push(c); }
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { throw new InputError("The request isn't valid JSON."); }
  }
  async function alert(text) {
    if (!alertHook) return;
    try { await doFetch(alertHook, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text }) }); } catch (e) { log(`Couldn't send the alert: ${e.message}`); }
  }

  /** Checks ownership, then scans. Only one scan per site at a time. */
  async function scan(site) {
    if (running.has(site.id)) return { started: false, reason: 'A scan of this site is already running.' };
    running.set(site.id, { step: 0, of: 0, name: 'Checking you still own the site' });
    const at = new Date(now()).toISOString();
    try {
      const v = await verify(site, net);
      const before = site.verifiedAt;
      store.markVerified(site.id, v);
      if (!v.ok) {
        if (before) await alert(`Lockpick stopped scanning ${site.url}: the verification record is gone. Add it back to keep the weekly checks.`);
        return { started: false, reason: `Lockpick couldn't confirm you own ${site.url}. ${v.detail}` };
      }
      const previous = store.latest(site.id);
      const result = await runScan(site, net, { now, ports, onProgress: (p) => running.set(site.id, p) });
      const entry = store.addScan(site.id, { at, finishedAt: new Date(now()).toISOString(), status: 'done', ...result });
      const seen = new Set(previous?.status === 'done' ? previous.findings.map((f) => f.id) : []);
      const fresh = entry.findings.filter((f) => !seen.has(f.id) && !site.accepted.includes(f.id) && (f.severity === 'high' || f.severity === 'medium'));
      if (fresh.length) await alert(`Lockpick found ${fresh.length} new problem${fresh.length === 1 ? '' : 's'} on ${site.url} (grade ${entry.grade}):\n${fresh.slice(0, 6).map((f) => `• ${f.severity === 'high' ? 'High' : 'Medium'}: ${f.title}`).join('\n')}`);
      return { started: true, scan: entry };
    } catch (e) {
      const msg = e instanceof BlockedAddress ? e.message : `The scan stopped: ${e.message}`;
      store.addScan(site.id, { at, finishedAt: new Date(now()).toISOString(), status: 'failed', error: msg, findings: [], passed: [] });
      return { started: true, error: msg };
    } finally {
      running.delete(site.id);
    }
  }

  // The schedule: once a minute, scan whatever is due, one site at a time.
  let ticking = false;
  async function tick() {
    if (ticking) return;
    ticking = true;
    try { for (const s of store.due()) await scan(s); } catch (e) { log(e); } finally { ticking = false; }
  }
  const timer = schedule ? setInterval(tick, 60_000) : null;
  timer?.unref?.();

  const siteView = (s) => ({ ...s, record: { name: `_lockpick.${s.host}`, value: recordValue(s.token) }, file: { url: `${s.url}${FILE_PATH}`, contents: s.token }, latest: store.summary(s), running: running.get(s.id) ?? null });

  async function api(req, res, url) {
    const method = req.method;
    const route = url.pathname.replace(/\/+$/, '');
    let m;
    if (route === '/api/login' && method === 'POST') {
      if (req.headers['x-lockpick'] !== '1') return send(res, 403, { error: 'Sign in from the dashboard.' });
      if (!loginLimit.take(remoteOf(req))) return send(res, 429, { error: 'Too many tries. Wait 15 minutes and try again.' });
      const b = await readJson(req);
      if (!password || !sameText(String(b.password ?? ''), password)) return send(res, 401, { error: password ? 'That password isn\'t right.' : 'Set LOCKPICK_PASSWORD to sign in from another computer.' });
      return send(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie(auth.make('admin', version), { secure: trustProxy || req.socket.encrypted }) });
    }
    if (route === '/api/logout' && method === 'POST') return send(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', {}) });
    if (!isAdmin(req)) return send(res, 401, { error: 'Please sign in.', passwordSet: Boolean(password) });
    if (method !== 'GET' && req.headers['x-lockpick'] !== '1') return send(res, 403, { error: 'Changes must come from the dashboard.' });

    if (route === '/api/state' && method === 'GET') return send(res, 200, { sites: store.sites.map(siteView), setup: { passwordSet: Boolean(password), alerts: Boolean(alertHook), allowPrivate } });
    if (route === '/api/sites' && method === 'POST') { const site = store.addSite(await readJson(req)); return send(res, 201, { site: siteView(site) }); }
    if ((m = /^\/api\/sites\/([a-f0-9]{12})(\/[a-z]+)?(?:\/([a-f0-9]{10}))?(\.md)?$/.exec(route))) {
      const [, id, sub, scanId] = m;
      const site = store.site(id);
      if (!site) return send(res, 404, { error: 'That site isn\'t in Lockpick.' });
      if (!sub && method === 'GET') return send(res, 200, { site: siteView(site), scans: store.scans(id).map((s) => ({ id: s.id, at: s.at, status: s.status, error: s.error, ...(s.status === 'done' ? grade(s.findings, site.accepted) : {}) })), latest: store.latest(id) });
      if (!sub && method === 'PUT') return send(res, 200, { site: siteView(store.update(id, await readJson(req))) });
      if (!sub && method === 'DELETE') { store.remove(id); return send(res, 200, { ok: true }); }
      if (sub === '/verify' && method === 'POST') {
        const v = await verify(site, net);
        store.markVerified(id, v);
        return send(res, 200, { ...v, site: siteView(store.site(id)) });
      }
      if (sub === '/scan' && method === 'POST') {
        if (running.has(id)) return send(res, 409, { error: 'A scan of this site is already running.' });
        const p = scan(site);
        // Answer straight away with the scan under way, unless it ends at once (not verified).
        const first = await Promise.race([p, new Promise((r) => setTimeout(() => r(null), 150))]);
        if (first && !first.started) return send(res, 400, { error: first.reason });
        return send(res, 202, { started: true, site: siteView(store.site(id)) });
      }
      if (sub === '/accept' && method === 'POST') { const b = await readJson(req); return send(res, 200, { site: siteView(store.accept(id, String(b.findingId ?? ''), Boolean(b.on))) }); }
      if (sub === '/scans' && scanId && method === 'GET') {
        const s = store.scans(id).find((x) => x.id === scanId);
        return s ? send(res, 200, { scan: s }) : send(res, 404, { error: 'That scan isn\'t kept any more.' });
      }
      if (sub === '/report' && m[4] && method === 'GET') {
        const s = store.latest(id);
        if (!s || s.status !== 'done') return send(res, 404, { error: 'There\'s no finished scan yet.' });
        res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8', 'Content-Disposition': `attachment; filename="lockpick-${site.host}.md"`, 'Cache-Control': 'no-store' });
        return res.end(markdownReport(site, s));
      }
    }
    return send(res, 404, { error: 'Not found.' });
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    try {
      if (url.pathname === '/health') return send(res, 200, { ok: true });
      if (url.pathname.startsWith('/api/')) return await api(req, res, url);
      if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { Allow: 'GET, HEAD' }); return res.end(); }
      if (url.pathname === '/' || url.pathname === '/app') { res.writeHead(302, { Location: '/app/' }); return res.end(); }
      const file = staticFile(url.pathname);
      if (!file || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Not found.'); }
      const headers = { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
      if (file.endsWith('.html')) headers['Content-Security-Policy'] = CSP;
      res.writeHead(200, headers);
      if (req.method === 'HEAD') return res.end();
      fs.createReadStream(file).pipe(res);
    } catch (e) {
      const status = e instanceof InputError ? 400 : 500;
      if (status === 500) log(e);
      if (res.headersSent) return res.end();
      send(res, status, { error: status === 500 ? 'Something went wrong.' : e.message });
    }
  });
  server.on('close', () => clearInterval(timer));
  Object.assign(server, { store, password, scan, tick, running });
  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT) || 8080;
  let server;
  try { server = createServer(); } catch (e) { console.error(e.message); process.exit(1); }
  server.listen(port, process.env.HOST || '127.0.0.1', () => {
    console.log(`Lockpick is running at http://localhost:${port}/app/`);
    if (!server.password) console.log('  No LOCKPICK_PASSWORD set, so the dashboard only works from this computer.');
  });
  process.on('SIGTERM', () => process.exit(0));
  process.on('SIGINT', () => process.exit(0));
}
