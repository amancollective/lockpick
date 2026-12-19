import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { fakeSite, goodSite, res, start, NOW } from './helpers.js';
import { runScan, siteUrl, grade } from '../src/scan.js';
import { verify, recordValue } from '../src/verify.js';
import { isPrivate, makeRequest, makeTcp, addressesOf, BlockedAddress } from '../src/net.js';
import { staticFile } from '../server.mjs';

const SITE = { url: 'https://example.com', token: 'tok123', accepted: [] };
const ids = (r) => r.findings.map((f) => f.id);

test('reads site addresses and refuses private networks', async () => {
  assert.equal(siteUrl('Example.com/pricing?x=1'), 'https://example.com');
  assert.equal(siteUrl('http://shop.example.com:8443'), 'https://shop.example.com:8443');
  assert.throws(() => siteUrl('ftp://example.com'), /https/);
  assert.throws(() => siteUrl('intranet'), /full website address/);
  assert.throws(() => siteUrl('https://user:pw@example.com'), /password/);
  for (const ip of ['10.0.0.1', '127.0.0.1', '172.20.1.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1']) assert.ok(isPrivate(ip), ip);
  for (const ip of ['8.8.8.8', '203.0.114.1', '2606:4700::1111']) assert.ok(!isPrivate(ip), ip);
  await assert.rejects(addressesOf('127.0.0.1', false), BlockedAddress);
  await assert.rejects(addressesOf('localhost', false), BlockedAddress);
  assert.deepEqual(await addressesOf('127.0.0.1', true), ['127.0.0.1']);
});

test('a well-run site passes', async () => {
  const r = await runScan(SITE, goodSite(), { now: () => NOW });
  assert.deepEqual(r.findings, []);
  assert.equal(r.grade, 'A');
  assert.equal(r.score, 100);
  assert.equal(r.failedChecks.length, 0);
  assert.equal(r.passed.length, 20);
  assert.equal(r.certDays, 80);
});

test('a badly set-up site gets every finding, each with a fix', async () => {
  const site = fakeSite({
    pages: {
      'https://example.com/': (o) => res(200, '<html><title>Shop</title><script src="http://cdn.old.com/jquery.js"></script></html>', {
        server: 'nginx/1.18.0', 'x-powered-by': 'PHP/7.4.3', 'set-cookie': ['PHPSESSID=abcdef123456; path=/', 'theme=dark; Path=/; Secure; SameSite=Lax'],
        ...(o.headers?.Origin ? { 'access-control-allow-origin': o.headers.Origin, 'access-control-allow-credentials': 'true' } : {}),
      }),
      'http://example.com/': res(200, '<html>shop</html>'),
      'https://example.com/.git/HEAD': res(200, 'ref: refs/heads/main\n', { 'content-type': 'application/octet-stream' }),
      'https://example.com/.env': res(200, 'APP_KEY=base64:xyz\nDB_PASSWORD=hunter2\n', { 'content-type': 'text/plain' }),
      'https://example.com/phpmyadmin/': res(200, '<title>phpMyAdmin</title>'),
      'https://example.com/.DS_Store': res(200, '\0\0\0\x01Bud1\0\0junk', { 'content-type': 'application/octet-stream' }),
    },
    tls: { validTo: new Date(NOW + 9 * 86400000).toUTCString() },
    oldTls: true,
    txt: { 'example.com': [], '_dmarc.example.com': ['v=DMARC1; p=none'] },
    mx: { 'example.com': [{ exchange: 'mx.example.com', priority: 10 }] },
    open: [6379, 21],
  });
  const r = await runScan(SITE, site, { now: () => NOW });
  for (const id of ['http-redirect', 'certificate-expiring', 'old-tls', 'hsts', 'csp', 'framing', 'nosniff', 'versions', 'cookie-PHPSESSID', 'cors', 'file/.git/HEAD', 'file/.env', 'file/.DS_Store', 'mixed-content', 'panel/phpmyadmin/', 'security-txt', 'spf', 'dmarc', 'port-6379', 'port-21', 'referrer-policy']) assert.ok(ids(r).includes(id), `missing ${id}`);
  assert.ok(!ids(r).includes('cookie-theme'), 'a cookie with every flag is fine');
  for (const f of r.findings) {
    assert.ok(['high', 'medium', 'low', 'info'].includes(f.severity), f.id);
    assert.ok(f.title && f.detail && f.fix, `${f.id} explains itself`);
  }
  assert.equal(r.findings.find((f) => f.id === 'cors').severity, 'high');
  assert.equal(r.findings.find((f) => f.id === 'cookie-PHPSESSID').severity, 'medium');
  assert.match(r.findings.find((f) => f.id === 'cookie-PHPSESSID').evidence, /PHPSESSID=abcdef…/, 'cookie values are cut short');
  assert.equal(r.findings[0].severity, 'high', 'worst first');
  assert.equal(r.grade, 'F');
  assert.equal(r.counts.high > 3, true);
  // Accepting findings lifts the grade.
  const g = grade(r.findings, r.findings.map((f) => f.id));
  assert.equal(g.grade, 'A');
});

test('a site that answers every address with the same page has no false alarms', async () => {
  const page = res(200, '<html><title>App</title><div id=root></div></html>', { 'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff', 'content-security-policy': "frame-ancestors 'none'", 'referrer-policy': 'no-referrer' });
  const site = fakeSite({ fallback: page, pages: { 'http://example.com/': res(308, '', { location: 'https://example.com/' }) } });
  const r = await runScan(SITE, site, { now: () => NOW });
  assert.deepEqual(r.findings.filter((f) => f.area === 'Exposed files' && f.id !== 'security-txt'), []);
  // A text "not found" page that happens to look like an env file is still caught, because it isn't the same as the 404.
});

test('the takeover check needs both a dangling record and the service\'s "nothing here" page', async () => {
  const dangling = fakeSite({ cname: { 'example.com': ['olduser.github.io'] }, pages: { 'https://example.com/': res(404, "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>") } });
  const r = await runScan(SITE, dangling, { now: () => NOW });
  assert.equal(r.findings.find((f) => f.id === 'takeover')?.severity, 'high');
  const fine = fakeSite({ cname: { 'example.com': ['olduser.github.io'] }, pages: { 'https://example.com/': res(200, '<h1>My blog</h1>') } });
  assert.ok(!ids(await runScan(SITE, fine, { now: () => NOW })).includes('takeover'));
});

test('a site that is down gets one clear finding, not a pile of errors', async () => {
  const r = await runScan(SITE, fakeSite({ down: true }), { now: () => NOW });
  assert.deepEqual(ids(r).filter((i) => !['spf', 'dmarc'].includes(i)), ['https']);
  assert.equal(r.failedChecks.length, 0);
});

test('verification by DNS record or file', async () => {
  const want = recordValue('tok123');
  assert.equal((await verify(SITE, fakeSite({ txt: { '_lockpick.example.com': [want] } }))).method, 'dns');
  assert.equal((await verify(SITE, fakeSite({ txt: { 'example.com': ['v=spf1 -all', want] } }))).method, 'dns');
  assert.equal((await verify(SITE, fakeSite({ pages: { 'https://example.com/.well-known/lockpick.txt': res(200, 'tok123\n', { 'content-type': 'text/plain' }) } }))).method, 'file');
  const no = await verify(SITE, fakeSite({ txt: { '_lockpick.example.com': ['lockpick-verification=someoneelse'] } }));
  assert.equal(no.ok, false);
  assert.match(no.detail, /_lockpick\.example\.com/);
});

test('the dashboard: add, verify, scan, accept, report, alerts and the schedule', async () => {
  const deps = goodSite();
  const s = await start({ LOCKPICK_ALERT_WEBHOOK: 'https://hooks.example.com/alerts' }, { deps });
  try {
    const bad = await s.call('/api/sites', { method: 'POST', body: { url: 'not a site' } });
    assert.equal(bad.status, 400);
    const { site } = await s.json('/api/sites', { method: 'POST', body: { url: 'example.com', schedule: 'weekly' } });
    assert.equal(site.url, 'https://example.com');
    assert.equal(site.record.name, '_lockpick.example.com');
    assert.equal(site.record.value, `lockpick-verification=${site.token}`);
    assert.equal((await s.call('/api/sites', { method: 'POST', body: { url: 'https://example.com/' } })).status, 400, 'no duplicates');

    // Not verified yet: no scan.
    let r = await s.call(`/api/sites/${site.id}/scan`, { method: 'POST' });
    assert.equal(r.status, 400);
    assert.match((await r.json()).error, /couldn't confirm you own/);
    assert.equal(deps.seen.filter((x) => x.url === 'https://example.com/').length, 0, 'nothing scanned before verification');

    deps.dns.txt = async (n) => (n === '_lockpick.example.com' ? [site.record.value] : n === 'example.com' ? ['v=spf1 -all'] : n === '_dmarc.example.com' ? ['v=DMARC1; p=reject'] : []);
    const v = await s.json(`/api/sites/${site.id}/verify`, { method: 'POST' });
    assert.equal(v.ok, true);
    assert.ok(v.site.verifiedAt);

    r = await s.call(`/api/sites/${site.id}/scan`, { method: 'POST' });
    assert.equal(r.status, 202);
    await s.settle();
    let detail = await s.json(`/api/sites/${site.id}`);
    assert.equal(detail.latest.status, 'done');
    assert.equal(detail.latest.grade, 'A');
    assert.equal(detail.scans.length, 1);
    assert.equal(s.alerts.length, 0, 'nothing new, no alert');

    // The site gets worse: an exposed .env. The next scan alerts once.
    deps.request = ((orig) => async (url, o) => (url === 'https://example.com/.env' ? res(200, 'SECRET_KEY=abc\n', { 'content-type': 'text/plain' }) : orig(url, o)))(deps.request);
    await s.call(`/api/sites/${site.id}/scan`, { method: 'POST' });
    await s.settle();
    detail = await s.json(`/api/sites/${site.id}`);
    assert.equal(detail.latest.findings[0].id, 'file/.env');
    assert.equal(detail.scans[0].grade, 'D', 'any high finding caps the grade at D');
    assert.equal(s.alerts.length, 1);
    assert.match(s.alerts[0], /1 new problem on https:\/\/example\.com.*High: Your \.env file can be downloaded/s);
    await s.call(`/api/sites/${site.id}/scan`, { method: 'POST' });
    await s.settle();
    assert.equal(s.alerts.length, 1, 'the same problem isn\'t alerted twice');

    // The report to hand to a developer.
    const md = await (await s.call(`/api/sites/${site.id}/report.md`)).text();
    assert.match(md, /# Lockpick report for https:\/\/example\.com/);
    assert.match(md, /## HIGH: Your \.env file can be downloaded/);
    assert.match(md, /\*\*How to fix it:\*\*/);
    assert.match(md, /## Passed/);

    // Accepting the risk.
    const acc = await s.json(`/api/sites/${site.id}/accept`, { method: 'POST', body: { findingId: 'file/.env', on: true } });
    assert.equal(acc.site.latest.grade, 'A');

    // The schedule: a week later the site is due; if the record has gone, scans stop and you're told.
    assert.equal(s.server.store.due().length, 0);
    s.clock.t += 7 * 86400000 + 1;
    assert.equal(s.server.store.due().length, 1);
    deps.dns.txt = async () => [];
    await s.server.tick();
    const st = await s.json('/api/state');
    assert.equal(st.sites[0].verifiedAt, null);
    assert.equal(st.sites[0].nextScanAt, null);
    assert.match(s.alerts.at(-1), /stopped scanning https:\/\/example\.com/);

    const one = await s.json(`/api/sites/${site.id}/scans/${detail.scans[1].id}`);
    assert.equal(one.scan.id, detail.scans[1].id);
    assert.equal((await s.call(`/api/sites/${site.id}`, { method: 'PUT', body: { schedule: 'hourly' } })).status, 400);
    assert.equal((await s.call(`/api/sites/${site.id}`, { method: 'DELETE' })).status, 200);
    assert.equal((await s.json('/api/state')).sites.length, 0);
  } finally { await s.close(); }
});

test('a scan of a private address is refused and recorded', async () => {
  const deps = goodSite({ txt: { '_lockpick.example.com': [] } });
  deps.addressesOf = async () => { throw new BlockedAddress('example.com points to a private address, which Lockpick doesn\'t scan.'); };
  const s = await start({}, { deps });
  try {
    const { site } = await s.json('/api/sites', { method: 'POST', body: { url: 'example.com' } });
    deps.dns.txt = async () => [site.record.value];
    await s.json(`/api/sites/${site.id}/verify`, { method: 'POST' });
    await s.call(`/api/sites/${site.id}/scan`, { method: 'POST' });
    await s.settle();
    const d = await s.json(`/api/sites/${site.id}`);
    assert.equal(d.latest.status, 'failed');
    assert.match(d.latest.error, /private address/);
  } finally { await s.close(); }
});

test('the real network layer: private addresses refused unless allowed, ports read', async () => {
  const target = http.createServer((req, res2) => { res2.writeHead(200, { 'Content-Type': 'text/plain', 'X-Seen-UA': req.headers['user-agent'] }); res2.end('hello'); });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const port = target.address().port;
  try {
    await assert.rejects(makeRequest()(`http://localhost:${port}/`), /private address/);
    const r = await makeRequest({ allowPrivate: true })(`http://localhost:${port}/`);
    assert.equal(r.status, 200);
    assert.equal(r.body.toString(), 'hello');
    assert.match(r.headers['x-seen-ua'], /^Lockpick\//);
    const tcp = makeTcp({ timeout: 500 });
    assert.equal(await tcp('127.0.0.1', port), true);
    const closed = net.createServer(); await new Promise((r2) => closed.listen(0, '127.0.0.1', r2)); const freePort = closed.address().port; await new Promise((r2) => closed.close(r2));
    assert.equal(await tcp('127.0.0.1', freePort), false);
  } finally { await new Promise((r) => target.close(r)); }
});

test('password and static files', async () => {
  const s = await start({ LOCKPICK_PASSWORD: 'open sesame' }, { deps: goodSite() });
  try {
    assert.equal((await s.call('/api/state')).status, 401);
    assert.equal((await s.call('/api/login', { method: 'POST', body: { password: 'nope' } })).status, 401);
    assert.equal((await s.call('/api/login', { method: 'POST', body: { password: 'open sesame' } })).status, 200);
    assert.equal((await s.call('/api/state')).status, 200);
    assert.equal((await s.call('/api/sites', { method: 'POST', body: { url: 'example.com' }, headers: { 'X-Lockpick': '' } })).status, 403);
    const app = await fetch(`${s.base}/app/`);
    assert.match(app.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(staticFile('/app/../server.mjs'), null);
    assert.equal(staticFile('/data/sites.json'), null);
  } finally { await s.close(); }
});

test('reads a real certificate, and spots an old TLS version', async (t) => {
  const { execFileSync } = await import('node:child_process');
  const fs = await import('node:fs');
  const os = await import('node:os');
  const tls = await import('node:tls');
  const { makeTlsInfo } = await import('../src/net.js');
  const dir = fs.mkdtempSync(`${os.tmpdir()}/lockpick-tls-`);
  try { execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${dir}/key.pem`, '-out', `${dir}/cert.pem`, '-days', '20', '-subj', '/CN=localhost'], { stdio: 'ignore' }); } catch { t.skip('openssl isn\'t installed'); return; }
  const opts = { key: fs.readFileSync(`${dir}/key.pem`), cert: fs.readFileSync(`${dir}/cert.pem`) };
  const modern = tls.createServer(opts, (s) => s.end());
  await new Promise((r) => modern.listen(0, '127.0.0.1', r));
  try {
    const read = makeTlsInfo({ allowPrivate: true });
    const info = await read('localhost', modern.address().port);
    assert.equal(info.authorized, false, 'a self-signed certificate isn\'t trusted');
    assert.equal(info.subject, 'localhost');
    const days = Math.round((Date.parse(info.validTo) - Date.now()) / 86400000);
    assert.ok(days >= 19 && days <= 20, `${days} days`);
    await assert.rejects(read('localhost', modern.address().port, { maxVersion: 'TLSv1.1' }), 'TLS 1.2+ only by default');
    await assert.rejects(makeTlsInfo()('localhost', modern.address().port), /private address/);
  } finally { await new Promise((r) => modern.close(r)); }
});
