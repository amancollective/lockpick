// The Lockpick dashboard. On the project's website (or with #demo) it runs as a
// demo with a made-up site and scan, and touches nothing real.
(() => {
  const $ = (id) => document.getElementById(id);
  const ROOT = new URL('../', location.href);
  const DEMO = location.hash === '#demo' || location.hostname.endsWith('github.io');
  let state = null;
  let current = null; // { site, scans, latest }
  let poll = null;

  function el(tag, attrs = {}, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else if (k === 'text') e.textContent = v;
      else e.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) e.append(kid);
    return e;
  }
  let toastTimer;
  function toast(msg) { const t = $('toast'); t.textContent = msg; t.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 3500); }
  const field = (form, name) => form.elements.namedItem(name);
  const when = (iso) => new Date(iso).toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  const ago = (iso) => {
    const m = Math.round((Date.now() - Date.parse(iso)) / 60000);
    if (m < 1) return 'just now';
    if (m < 60) return `${m} minute${m === 1 ? '' : 's'} ago`;
    const h = Math.round(m / 60);
    if (h < 24) return `${h} hour${h === 1 ? '' : 's'} ago`;
    const d = Math.round(h / 24);
    return `${d} day${d === 1 ? '' : 's'} ago`;
  };

  async function api(path, { method = 'GET', body } = {}) {
    if (DEMO) return demoApi(path, method, body);
    const res = await fetch(new URL(`api${path}`, ROOT), { method, headers: { Accept: 'application/json', ...(method !== 'GET' ? { 'Content-Type': 'application/json', 'X-Lockpick': '1' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { const e = new Error(data.error || `Something went wrong (${res.status}).`); e.status = res.status; e.data = data; throw e; }
    return data;
  }

  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('login-error').hidden = true;
    try { await api('/login', { method: 'POST', body: { password: $('login-password').value } }); $('login-password').value = ''; await load(); } catch (err) { $('login-error').textContent = err.message; $('login-error').hidden = false; }
  });
  $('logout').addEventListener('click', async () => { await api('/logout', { method: 'POST' }).catch(() => {}); location.reload(); });

  function show(v) { for (const s of ['home', 'detail']) $(s).hidden = s !== v; }
  async function load() {
    try { state = await api('/state'); } catch (e) {
      if (e.status === 401) {
        $('dash').hidden = true; $('login').hidden = false;
        if (e.data?.passwordSet === false) $('login-lead').textContent = 'This dashboard only opens on the computer running Lockpick until LOCKPICK_PASSWORD is set.';
        return;
      }
      return toast(e.message);
    }
    $('login').hidden = true; $('dash').hidden = false;
    $('demo-note').hidden = !DEMO;
    $('logout').hidden = DEMO || !state.setup.passwordSet;
    renderHome();
    if (current) await openSite(current.site.id); else show('home');
  }
  for (const id of ['home-link', 'back']) $(id).addEventListener('click', (e) => { e.preventDefault(); current = null; clearTimeout(poll); show('home'); load(); });

  const counts = (c) => el('div', { class: 'counts' }, ...['high', 'medium', 'low'].filter((k) => c?.[k]).map((k) => el('span', { class: `sev ${k}`, text: `${c[k]} ${k}` })), c && !c.high && !c.medium && !c.low ? el('span', { class: 'sev info', text: 'Nothing to fix' }) : null);

  // ---------- all sites ----------
  function renderHome() {
    $('empty').hidden = state.sites.length > 0;
    $('sites').replaceChildren(...state.sites.map((s) => {
      const l = s.latest;
      const status = s.running ? 'Scanning now…' : !s.verifiedAt ? (s.lostVerificationAt ? 'Verification record removed, so scans have stopped' : 'Waiting for you to prove it\'s yours') : l ? (l.status === 'failed' ? `Last scan failed ${ago(l.at)}` : `Scanned ${ago(l.at)}`) : 'Not scanned yet';
      return el('button', { class: 'site-row', type: 'button', onclick: () => openSite(s.id) },
        el('span', { class: `grade ${l?.grade ?? ''}`, text: l?.grade ?? '–', 'aria-label': l?.grade ? `Grade ${l.grade}` : 'No grade yet' }),
        el('span', {}, el('span', { class: 'url', text: s.url.replace('https://', '') }), el('br'), el('span', { class: 'mute', text: status })),
        l?.status === 'done' ? counts(l.counts) : el('span'));
    }));
  }
  $('add-site').addEventListener('click', () => { $('site-form').reset(); $('sf-error').hidden = true; $('site-form').hidden = false; field($('site-form'), 'url').focus(); });
  $('sf-cancel').addEventListener('click', () => { $('site-form').hidden = true; });
  $('site-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const { site } = await api('/sites', { method: 'POST', body: { url: field(f, 'url').value, schedule: field(f, 'schedule').value } });
      f.hidden = true;
      current = { site };
      await load();
    } catch (err) { $('sf-error').textContent = err.message; $('sf-error').hidden = false; }
  });

  // ---------- one site ----------
  function finding(f, accepted) {
    return el('article', { class: `finding ${f.severity}${accepted ? ' accepted' : ''}` },
      el('div', { class: 'head' }, el('h3', { text: f.title }), el('span', { class: `sev ${f.severity}`, text: accepted ? 'accepted' : f.severity })),
      el('p', { class: 'quiet', text: f.detail }),
      el('div', { class: 'fix' }, el('b', { text: 'How to fix it: ' }), f.fix),
      f.evidence ? el('div', { class: 'ev', text: f.evidence }) : null,
      el('div', { class: 'actions' },
        el('span', { class: 'mute', text: f.area }),
        el('button', { class: 'btn small', type: 'button', onclick: () => accept(f.id, !accepted), text: accepted ? 'Show as a problem again' : 'Accept this risk' })));
  }
  function renderSite() {
    const { site, scans, latest } = current;
    const sum = site.latest;
    $('d-url').textContent = site.url.replace('https://', '');
    $('d-grade').className = `grade big ${sum?.grade ?? ''}`;
    $('d-grade').textContent = sum?.grade ?? '–';
    $('d-when').textContent = latest ? (latest.status === 'failed' ? `The last scan, ${ago(latest.at)}, didn't finish.` : `Scanned ${when(latest.at)}. Score ${sum.score} out of 100.`) : 'Not scanned yet.';
    $('d-counts').replaceChildren(sum?.status === 'done' ? counts(sum.counts) : '');
    $('verify').hidden = Boolean(site.verifiedAt);
    $('v-name').textContent = site.record.name;
    $('v-value').textContent = site.record.value;
    $('v-token').textContent = site.file.contents;
    $('v-file').textContent = site.file.url;
    $('scan-now').disabled = !site.verifiedAt || Boolean(site.running);
    $('report').hidden = !(latest?.status === 'done');
    $('report').href = DEMO ? '#' : new URL(`api/sites/${site.id}/report.md`, ROOT).href;
    $('running').hidden = !site.running;
    if (site.running) {
      $('run-step').textContent = site.running.of ? `${site.running.name} (${site.running.step} of ${site.running.of})` : site.running.name;
      $('run-bar').style.width = `${site.running.of ? (site.running.step / site.running.of) * 100 : 3}%`;
    }
    $('d-failed').hidden = latest?.status !== 'failed';
    if (latest?.status === 'failed') $('d-failed').textContent = latest.error;
    const done = latest?.status === 'done';
    const open = done ? latest.findings.filter((f) => !site.accepted.includes(f.id)) : [];
    const acc = done ? latest.findings.filter((f) => site.accepted.includes(f.id)) : [];
    $('findings').replaceChildren(...open.map((f) => finding(f, false)), ...acc.map((f) => finding(f, true)));
    $('all-clear').hidden = !(done && !open.length);
    $('passed-box').hidden = !done;
    if (done) {
      $('passed-title').textContent = `${latest.passed.length} checks passed${latest.failedChecks?.length ? `, ${latest.failedChecks.length} couldn't run` : ''}`;
      $('passed').replaceChildren(...latest.passed.map((p) => el('li', { text: p.name })), ...(latest.failedChecks ?? []).map((c) => el('li', { class: 'error', text: `${c.name}: couldn't run (${c.error})` })));
    }
    $('d-schedule').value = site.schedule;
    $('d-next').textContent = site.nextScanAt ? `Next scan ${when(site.nextScanAt)}.` : site.verifiedAt ? 'Scans only when you press Scan now.' : 'Scans start once you prove the site is yours.';
    $('history').replaceChildren(...(scans ?? []).map((s) => el('tr', {},
      el('td', { text: when(s.at) }),
      el('td', { text: s.status === 'done' ? s.grade : 'Didn\'t finish' }),
      el('td', { text: s.counts?.high ?? '–' }), el('td', { text: s.counts?.medium ?? '–' }), el('td', { text: s.counts?.low ?? '–' }))));
    if (!scans?.length) $('history').append(el('tr', {}, el('td', { colspan: '5', class: 'mute', text: 'No scans yet.' })));
  }
  async function openSite(id) {
    try { current = await api(`/sites/${id}`); } catch (e) { current = null; return toast(e.message); }
    renderSite();
    show('detail');
    clearTimeout(poll);
    if (current.site.running) poll = setTimeout(() => openSite(id), DEMO ? 400 : 1500);
  }
  $('verify-now').addEventListener('click', async () => {
    $('v-error').hidden = true;
    try {
      const v = await api(`/sites/${current.site.id}/verify`, { method: 'POST' });
      if (!v.ok) { $('v-error').textContent = v.detail; $('v-error').hidden = false; return; }
      toast('Verified. Starting the first scan.');
      await startScan();
    } catch (e) { $('v-error').textContent = e.message; $('v-error').hidden = false; }
  });
  async function startScan() {
    try { await api(`/sites/${current.site.id}/scan`, { method: 'POST' }); } catch (e) { toast(e.message); }
    await openSite(current.site.id);
  }
  $('scan-now').addEventListener('click', startScan);
  async function accept(findingId, on) {
    try { await api(`/sites/${current.site.id}/accept`, { method: 'POST', body: { findingId, on } }); await openSite(current.site.id); } catch (e) { toast(e.message); }
  }
  $('d-schedule').addEventListener('change', async (e) => {
    try { await api(`/sites/${current.site.id}`, { method: 'PUT', body: { schedule: e.target.value } }); await openSite(current.site.id); toast('Saved.'); } catch (err) { toast(err.message); }
  });
  $('delete-site').addEventListener('click', async () => {
    if (!confirm(`Remove ${current.site.url}? Its scan history is deleted too.`)) return;
    try { await api(`/sites/${current.site.id}`, { method: 'DELETE' }); current = null; await load(); } catch (e) { toast(e.message); }
  });
  $('report').addEventListener('click', (e) => { if (DEMO) { e.preventDefault(); toast('The demo has no report file to download.'); } });
  for (const b of document.querySelectorAll('[data-copy]')) b.addEventListener('click', async () => { try { await navigator.clipboard.writeText($(b.dataset.copy).textContent); toast('Copied.'); } catch { toast('Select the text and copy it.'); } });

  // ---------- the demo ----------
  let demo = null;
  function demoData() {
    const ago2 = (h) => new Date(Date.now() - h * 3600000).toISOString();
    const findings = [
      { id: 'file/.env', area: 'Exposed files', severity: 'high', title: 'Your .env file can be downloaded', detail: 'https://shop.example.com/.env answered with the real file. It usually holds database passwords and API keys.', fix: 'Move .env out of the public folder or block it in your web server. Then change every password and key that was in it, because it may already have been copied.', evidence: '/.env · 412 bytes read' },
      { id: 'port-6379', area: 'Open ports', severity: 'high', title: 'Redis (port 6379) is open to the internet', detail: 'Anyone can connect to Redis on your server and try to get in. Open databases are among the most common causes of data leaks.', fix: 'Close port 6379 in your server\'s firewall or your cloud provider\'s security group, and let only your app\'s servers connect.', evidence: '203.0.113.5:6379 accepted a connection' },
      { id: 'framing', area: 'Headers', severity: 'medium', title: 'Any site can show your pages in a hidden frame', detail: 'An attacker can load your site invisibly inside theirs and trick a signed-in visitor into clicking buttons they can\'t see (clickjacking).', fix: 'Add Content-Security-Policy: frame-ancestors \'self\' (or X-Frame-Options: SAMEORIGIN for older browsers).' },
      { id: 'dmarc', area: 'Email', severity: 'medium', title: 'No DMARC record', detail: 'DMARC tells inboxes what to do with mail that fails SPF and DKIM. Without it, fake mail from your domain usually still gets delivered.', fix: 'Add a TXT record at _dmarc.shop.example.com: v=DMARC1; p=none; rua=mailto:you@shop.example.com. Watch the reports for a few weeks, then move to p=quarantine and p=reject.' },
      { id: 'cookie-session', area: 'Headers', severity: 'medium', title: 'The session cookie is missing HttpOnly', detail: 'Without HttpOnly, any script on the page, including an injected one, can read it.', fix: 'Set the cookie with Secure; HttpOnly; SameSite=Lax. Most frameworks have a setting for this.', evidence: 'session=s%3Aab…; Path=/; Secure; SameSite=Lax' },
      { id: 'versions', area: 'Headers', severity: 'low', title: 'Your server says which software and version it runs', detail: 'Version numbers let an attacker look up known holes for exactly what you run, without trying anything.', fix: 'Hide them: in nginx set server_tokens off; in Express call app.disable(\'x-powered-by\'); in PHP set expose_php = Off.', evidence: 'Server: nginx/1.18.0 · X-Powered-By: Express' },
      { id: 'security-txt', area: 'Exposed files', severity: 'info', title: 'No security.txt file', detail: 'When someone finds a problem on your site, security.txt tells them who to tell, so the report reaches you instead of getting lost.', fix: 'Add /.well-known/security.txt with a Contact: line and an Expires: date. securitytxt.org makes one for you.' },
    ];
    const passed = ['The site answers over HTTPS', 'Plain HTTP sends visitors to HTTPS', 'The certificate is trusted and not about to run out', 'Old TLS versions (1.0 and 1.1) are switched off', 'Browsers are told to always use HTTPS (HSTS)', 'A Content Security Policy limits what can run on the page', 'Browsers are told not to guess file types', 'Other sites can\'t read signed-in pages (CORS)', 'Full page addresses aren\'t sent to other sites', 'Folders don\'t list their files', 'The page loads nothing over plain HTTP', 'Database tools aren\'t open to the internet', 'The domain doesn\'t point at a service someone else could claim'].map((name, i) => ({ id: `p${i}`, name }));
    const scan = { id: 'demoscan01', at: ago2(3), status: 'done', findings, passed, failedChecks: [] };
    const old = { id: 'demoscan00', at: ago2(171), status: 'done', findings: findings.slice(1), passed };
    const site = (id, url, extra) => ({ id, url, host: url.slice(8), token: '3f9c2b7e8a1d4c6f0b5e9a2d7c4f1e8b', schedule: 'weekly', accepted: [], verifiedAt: ago2(400), nextScanAt: new Date(Date.now() + 4 * 86400000).toISOString(), record: { name: `_lockpick.${url.slice(8)}`, value: 'lockpick-verification=3f9c2b7e8a1d4c6f0b5e9a2d7c4f1e8b' }, file: { url: `${url}/.well-known/lockpick.txt`, contents: '3f9c2b7e8a1d4c6f0b5e9a2d7c4f1e8b' }, running: null, ...extra });
    return {
      sites: [site('a1b2c3d4e5f6', 'https://shop.example.com'), site('b2c3d4e5f6a1', 'https://docs.example.com'), site('c3d4e5f6a1b2', 'https://staging.example.com', { verifiedAt: null, nextScanAt: null })],
      scans: { a1b2c3d4e5f6: [scan, old], b2c3d4e5f6a1: [{ id: 'demoscan02', at: ago2(26), status: 'done', findings: findings.slice(6), passed }], c3d4e5f6a1b2: [] },
    };
  }
  function demoGrade(findings, accepted) {
    const cost = { high: 25, medium: 10, low: 3, info: 0 };
    const counted = findings.filter((f) => !accepted.includes(f.id));
    const score = Math.max(0, 100 - counted.reduce((a, f) => a + cost[f.severity], 0));
    const g = counted.some((f) => f.severity === 'high') ? (score >= 50 ? 'D' : 'F') : score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
    return { score, grade: g, counts: Object.fromEntries(['high', 'medium', 'low', 'info'].map((s) => [s, counted.filter((f) => f.severity === s).length])) };
  }
  function demoApi(path, method, body) {
    demo ??= demoData();
    const view = (s) => { const l = demo.scans[s.id]?.[0]; return { ...s, latest: l ? { id: l.id, at: l.at, status: l.status, ...demoGrade(l.findings, s.accepted) } : null }; };
    let m;
    if (path === '/state') return { sites: demo.sites.map(view), setup: { passwordSet: true } };
    if (path === '/sites' && method === 'POST') {
      const url = `https://${String(body.url || '').trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase()}`;
      if (!/\.[a-z]{2,}$/.test(url)) throw new Error('Type the address of your site, like example.com.');
      const s = { ...demo.sites[2], id: Math.random().toString(16).slice(2, 14).padEnd(12, '0'), url, host: url.slice(8), schedule: body.schedule, record: { name: `_lockpick.${url.slice(8)}`, value: demo.sites[2].record.value }, file: { url: `${url}/.well-known/lockpick.txt`, contents: demo.sites[2].file.contents } };
      demo.sites.push(s); demo.scans[s.id] = [];
      return { site: view(s) };
    }
    if ((m = /^\/sites\/([a-f0-9]+)(\/\w+)?$/.exec(path))) {
      const s = demo.sites.find((x) => x.id === m[1]);
      if (!s) throw new Error('That site isn\'t in Lockpick.');
      const scans = demo.scans[s.id];
      if (!m[2] && method === 'GET') return { site: view(s), latest: scans[0] ?? null, scans: scans.map((x) => ({ id: x.id, at: x.at, status: x.status, ...demoGrade(x.findings, s.accepted) })) };
      if (m[2] === '/verify') return { ok: false, detail: `The demo can't look up DNS. On your own Lockpick, this checks for the TXT record on ${s.record.name} or the file at ${s.file.url}.` };
      if (m[2] === '/scan') {
        if (!s.verifiedAt) throw new Error('Prove the site is yours first.');
        let step = 0;
        s.running = { step: 0, of: 20, name: 'Checking you still own the site' };
        const names = demo.scans.a1b2c3d4e5f6[0].passed.map((p) => p.name);
        const t = setInterval(() => {
          step += 4;
          if (step >= 20) { clearInterval(t); s.running = null; scans.unshift({ ...scans[0] ?? demo.scans.a1b2c3d4e5f6[0], id: `demo${Date.now()}`, at: new Date().toISOString() }); return; }
          s.running = { step, of: 20, name: names[step % names.length] };
        }, 300);
        return { started: true };
      }
      if (m[2] === '/accept') { s.accepted = s.accepted.filter((x) => x !== body.findingId); if (body.on) s.accepted.push(body.findingId); return { site: view(s) }; }
      if (method === 'PUT') { s.schedule = body.schedule; s.nextScanAt = body.schedule === 'off' ? null : new Date(Date.now() + (body.schedule === 'daily' ? 1 : 7) * 86400000).toISOString(); return { site: view(s) }; }
      if (method === 'DELETE') { demo.sites = demo.sites.filter((x) => x !== s); return { ok: true }; }
    }
    throw new Error('The demo can\'t do that.');
  }

  load();
})();
