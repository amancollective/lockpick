// Every check Lockpick runs. Each one only reads: it makes GET, HEAD or OPTIONS
// requests, reads the certificate, looks up DNS records or opens and closes a
// TCP connection. Each finding says what it means and how to fix it in plain words.
//
// A check is { id, area, name, run(ctx) } and run() returns a list of findings
// (empty when the site passes). A finding is { id, severity, title, detail, fix,
// evidence? }. Severity is high, medium, low or info.

const DAY = 86400000;
const html = (r) => /text\/html/i.test(String(r?.headers?.['content-type'] ?? ''));
const text = (r) => r?.body ? r.body.toString('utf8') : '';
const header = (r, name) => {
  const v = r?.headers?.[name];
  return Array.isArray(v) ? v.join(', ') : v ?? '';
};
const cut = (s, n = 160) => (s.length > n ? `${s.slice(0, n)}…` : s);

// ---------- HTTPS ----------
const httpsWorks = {
  id: 'https', area: 'HTTPS', name: 'The site answers over HTTPS',
  async run(ctx) {
    if (ctx.home) return [];
    return [{ id: 'https', severity: 'high', title: 'The site doesn\'t answer over HTTPS', detail: `Lockpick couldn't load ${ctx.origin}/: ${ctx.homeError}. Without HTTPS, anyone on the same Wi-Fi or network can read and change what visitors send and see.`, fix: 'Turn on HTTPS with your host. Most hosts, and services like Cloudflare, give you a free certificate in a few clicks.' }];
  },
};

const httpRedirect = {
  id: 'http-redirect', area: 'HTTPS', name: 'Plain HTTP sends visitors to HTTPS',
  async run(ctx) {
    let r;
    try { r = await ctx.request(`http://${ctx.host}/`, { maxBytes: 4096 }); } catch { return []; } // nothing listening on port 80 is fine
    const loc = header(r, 'location');
    if (r.status >= 300 && r.status < 400 && /^https:\/\//i.test(loc)) return [];
    if (r.status >= 300 && r.status < 400 && loc.startsWith('/')) return [];
    return [{ id: 'http-redirect', severity: 'medium', title: 'Plain HTTP doesn\'t send visitors to HTTPS', detail: `http://${ctx.host}/ answered ${r.status}${loc ? ` and pointed to ${cut(loc, 80)}` : ''} instead of redirecting to the HTTPS address. Anyone who types the address without https:// gets an unprotected page.`, fix: 'Add a permanent redirect (301 or 308) from every http:// address to the same https:// address. Most hosts have a "Force HTTPS" or "Always use HTTPS" switch.', evidence: `HTTP ${r.status}` }];
  },
};

const certificate = {
  id: 'certificate', area: 'HTTPS', name: 'The certificate is trusted and not about to run out',
  async run(ctx) {
    let info;
    try { info = await ctx.tlsInfo(ctx.host, ctx.port); } catch (e) { return ctx.home ? [{ id: 'certificate', severity: 'medium', title: 'Lockpick couldn\'t read the certificate', detail: e.message, fix: 'Check the certificate with your host.' }] : []; }
    ctx.tls = info;
    const out = [];
    if (!info.authorized) out.push({ id: 'certificate-untrusted', severity: 'high', title: 'Browsers won\'t trust the certificate', detail: `The certificate failed the check browsers make (${info.error ?? 'unknown reason'}). Visitors see a full-page warning, and many will leave.`, fix: 'Get a certificate from a trusted authority for this exact name. Free ones from Let\'s Encrypt work in every browser. Make sure the server also sends the intermediate certificate.', evidence: `${info.subject ?? ''} from ${info.issuer ?? 'unknown issuer'}` });
    if (info.validTo) {
      const days = Math.floor((Date.parse(info.validTo) - ctx.now()) / DAY);
      ctx.certDays = days;
      if (days < 0) out.push({ id: 'certificate-expired', severity: 'high', title: 'The certificate has run out', detail: `It ran out on ${new Date(info.validTo).toDateString()}. Browsers block the site with a warning.`, fix: 'Renew the certificate now, and turn on automatic renewal so it can\'t happen again.' });
      else if (days < 14) out.push({ id: 'certificate-expiring', severity: 'high', title: `The certificate runs out in ${days} day${days === 1 ? '' : 's'}`, detail: `It's valid until ${new Date(info.validTo).toDateString()}. After that, browsers block the site.`, fix: 'Renew it now, and check that automatic renewal is working: Let\'s Encrypt certificates should renew 30 days before they run out.' });
      else if (days < 30) out.push({ id: 'certificate-expiring', severity: 'medium', title: `The certificate runs out in ${days} days`, detail: `It's valid until ${new Date(info.validTo).toDateString()}. Automatic renewal usually happens by now.`, fix: 'Check that automatic renewal is set up and working.' });
    }
    return out;
  },
};

const oldTls = {
  id: 'old-tls', area: 'HTTPS', name: 'Old TLS versions (1.0 and 1.1) are switched off',
  async run(ctx) {
    if (!ctx.home) return [];
    try {
      const info = await ctx.tlsInfo(ctx.host, ctx.port, { maxVersion: 'TLSv1.1' });
      return [{ id: 'old-tls', severity: 'medium', title: `The server still accepts ${info.protocol}`, detail: 'TLS 1.0 and 1.1 have known weaknesses, and browsers stopped using them in 2020. Leaving them on only helps attackers who can force a weaker connection.', fix: 'In your server or CDN settings, set the minimum TLS version to 1.2.', evidence: info.protocol }];
    } catch { return []; }
  },
};

const hsts = {
  id: 'hsts', area: 'HTTPS', name: 'Browsers are told to always use HTTPS (HSTS)',
  async run(ctx) {
    if (!ctx.home) return [];
    const v = header(ctx.home, 'strict-transport-security');
    const age = Number(/max-age\s*=\s*"?(\d+)/i.exec(v)?.[1] ?? NaN);
    if (!v) return [{ id: 'hsts', severity: 'medium', title: 'Browsers aren\'t told to always use HTTPS', detail: 'Without the Strict-Transport-Security header, a visitor\'s first request can still go over plain HTTP, where it can be intercepted and redirected.', fix: 'Add the header Strict-Transport-Security: max-age=31536000; includeSubDomains once every page works over HTTPS.' }];
    if (!(age >= 15552000)) return [{ id: 'hsts', severity: 'low', title: 'The HTTPS-only rule (HSTS) is very short', detail: `max-age is ${Number.isFinite(age) ? `${age} seconds` : 'missing'}. Browsers forget the rule quickly, which leaves a gap.`, fix: 'Raise it to at least six months: max-age=15552000, or a year: max-age=31536000.', evidence: cut(v) }];
    return [];
  },
};

// ---------- headers ----------
const csp = {
  id: 'csp', area: 'Headers', name: 'A Content Security Policy limits what can run on the page',
  async run(ctx) {
    if (!ctx.home || !html(ctx.home)) return [];
    if (header(ctx.home, 'content-security-policy')) return [];
    return [{ id: 'csp', severity: 'low', title: 'No Content Security Policy', detail: 'A Content Security Policy tells browsers which scripts may run on your pages. Without one, a single bug that lets someone inject a script gives them the whole page.', fix: 'Start with Content-Security-Policy-Report-Only to see what would break, then switch to Content-Security-Policy. At the least, frame-ancestors \'self\' stops other sites framing yours.' }];
  },
};

const nosniff = {
  id: 'nosniff', area: 'Headers', name: 'Browsers are told not to guess file types',
  async run(ctx) {
    if (!ctx.home) return [];
    if (/nosniff/i.test(header(ctx.home, 'x-content-type-options'))) return [];
    return [{ id: 'nosniff', severity: 'low', title: 'Browsers may guess file types', detail: 'Without X-Content-Type-Options: nosniff, a browser can treat an uploaded text file as a script.', fix: 'Add the header X-Content-Type-Options: nosniff to every response.' }];
  },
};

const framing = {
  id: 'framing', area: 'Headers', name: 'Other sites can\'t show your pages in a frame',
  async run(ctx) {
    if (!ctx.home || !html(ctx.home)) return [];
    if (header(ctx.home, 'x-frame-options') || /frame-ancestors/i.test(header(ctx.home, 'content-security-policy'))) return [];
    return [{ id: 'framing', severity: 'medium', title: 'Any site can show your pages in a hidden frame', detail: 'An attacker can load your site invisibly inside theirs and trick a signed-in visitor into clicking buttons they can\'t see (clickjacking).', fix: 'Add Content-Security-Policy: frame-ancestors \'self\' (or X-Frame-Options: SAMEORIGIN for older browsers).' }];
  },
};

const referrer = {
  id: 'referrer-policy', area: 'Headers', name: 'Full page addresses aren\'t sent to other sites',
  async run(ctx) {
    if (!ctx.home || !html(ctx.home)) return [];
    if (header(ctx.home, 'referrer-policy')) return [];
    return [{ id: 'referrer-policy', severity: 'info', title: 'No Referrer-Policy header', detail: 'Modern browsers already default to a safe setting, but older ones send the full page address, including anything in it like a reset token, to every site you link to.', fix: 'Add Referrer-Policy: strict-origin-when-cross-origin.' }];
  },
};

const versions = {
  id: 'versions', area: 'Headers', name: 'Server software versions aren\'t shown',
  async run(ctx) {
    if (!ctx.home) return [];
    const shown = [['Server', header(ctx.home, 'server')], ['X-Powered-By', header(ctx.home, 'x-powered-by')], ['X-AspNet-Version', header(ctx.home, 'x-aspnet-version')]]
      .filter(([k, v]) => v && (k !== 'Server' || /\d/.test(v)));
    if (!shown.length) return [];
    return [{ id: 'versions', severity: 'low', title: 'Your server says which software and version it runs', detail: 'Version numbers let an attacker look up known holes for exactly what you run, without trying anything.', fix: 'Hide them: in nginx set server_tokens off; in Express call app.disable(\'x-powered-by\'); in PHP set expose_php = Off.', evidence: shown.map(([k, v]) => `${k}: ${cut(v, 60)}`).join(' · ') }];
  },
};

const cookies = {
  id: 'cookies', area: 'Headers', name: 'Cookies are marked Secure, HttpOnly and SameSite',
  async run(ctx) {
    if (!ctx.home) return [];
    const raw = ctx.home.headers['set-cookie'] ?? [];
    const list = Array.isArray(raw) ? raw : [raw];
    const out = [];
    for (const c of list.slice(0, 20)) {
      const name = c.split('=')[0].trim();
      const attrs = c.toLowerCase();
      const session = /sess|auth|token|sid|jwt|login|remember/i.test(name);
      const missing = [];
      if (!/;\s*secure/.test(attrs)) missing.push('Secure');
      if (session && !/;\s*httponly/.test(attrs)) missing.push('HttpOnly');
      if (!/;\s*samesite/.test(attrs)) missing.push('SameSite');
      if (!missing.length) continue;
      const serious = missing.includes('Secure') || missing.includes('HttpOnly');
      out.push({ id: `cookie-${name}`.slice(0, 80), severity: serious && session ? 'medium' : 'low', title: `The ${cut(name, 40)} cookie is missing ${missing.join(', ')}`, detail: `${missing.includes('Secure') ? 'Without Secure it can be sent over plain HTTP. ' : ''}${missing.includes('HttpOnly') ? 'Without HttpOnly, any script on the page, including an injected one, can read it. ' : ''}${missing.includes('SameSite') ? 'Without SameSite, other sites can make the browser send it along with requests they trigger.' : ''}`.trim(), fix: `Set the cookie with ${['Secure', session ? 'HttpOnly' : null, 'SameSite=Lax'].filter(Boolean).join('; ')}. Most frameworks have a setting for this.`, evidence: cut(c.replace(/=([^;]{6})[^;]*/, '=$1…'), 120) });
    }
    return out;
  },
};

const cors = {
  id: 'cors', area: 'Headers', name: 'Other sites can\'t read signed-in pages (CORS)',
  async run(ctx) {
    if (!ctx.home) return [];
    const evil = 'https://lockpick-check.invalid';
    let r;
    try { r = await ctx.request(`${ctx.origin}/`, { headers: { Origin: evil }, maxBytes: 2048 }); } catch { return []; }
    const allow = header(r, 'access-control-allow-origin');
    const creds = /true/i.test(header(r, 'access-control-allow-credentials'));
    if (allow === evil && creds) return [{ id: 'cors', severity: 'high', title: 'Any website can read your pages as a signed-in visitor', detail: 'The site copies whatever Origin it\'s sent into Access-Control-Allow-Origin, and allows credentials. Any page a signed-in user visits could read their data from your site.', fix: 'Only allow the exact origins you trust, from a fixed list. Never echo the Origin header back with credentials allowed.', evidence: `Access-Control-Allow-Origin: ${allow} · Allow-Credentials: true` }];
    if (allow === evil) return [{ id: 'cors', severity: 'low', title: 'The site lets any website read its responses', detail: 'It echoes back any Origin. That\'s fine for public data, but risky if any of these pages show private information.', fix: 'If only some sites need access, allow those exact origins instead of echoing the Origin header.', evidence: `Access-Control-Allow-Origin: ${allow}` }];
    return [];
  },
};

// ---------- exposed files ----------
const FILES = [
  { path: '/.git/HEAD', test: (s) => /^ref: refs\//.test(s), severity: 'high', title: 'Your git folder can be downloaded', detail: 'Anyone can download the site\'s source code and its whole history, including any password or key ever committed.', fix: 'Block /.git in your web server (nginx: location ~ /\\.git { deny all; }), or deploy without the .git folder. Then change any secret that was ever in the repository.' },
  { path: '/.env', test: (s) => /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m.test(s), severity: 'high', title: 'Your .env file can be downloaded', detail: 'It usually holds database passwords and API keys.', fix: 'Move .env out of the public folder or block it in your web server. Then change every password and key that was in it, because it may already have been copied.' },
  { path: '/.env.production', test: (s) => /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m.test(s), severity: 'high', title: 'Your .env.production file can be downloaded', detail: 'It usually holds live database passwords and API keys.', fix: 'Remove it from the public folder or block it, then change every secret it held.' },
  { path: '/.aws/credentials', test: (s) => /aws_access_key_id/i.test(s), severity: 'high', title: 'An AWS credentials file can be downloaded', detail: 'Anyone can use these keys to run things on your AWS account.', fix: 'Delete the keys in AWS now (IAM, then Security credentials), make new ones, and remove the file from the server.' },
  { path: '/.htpasswd', test: (s) => /^[^:\s<]+:\S{6,}$/m.test(s), severity: 'high', title: 'Your .htpasswd file can be downloaded', detail: 'It holds user names and password hashes that can be cracked offline.', fix: 'Move it outside the web folder, then change those passwords.' },
  { path: '/wp-config.php.bak', test: (s) => /DB_PASSWORD/.test(s), severity: 'high', title: 'A backup of wp-config.php can be read', detail: 'It holds your WordPress database password and secret keys, in plain text.', fix: 'Delete the backup file, then change the database password and the keys in wp-config.php.' },
  { path: '/wp-config.php~', test: (s) => /DB_PASSWORD/.test(s), severity: 'high', title: 'An editor backup of wp-config.php can be read', detail: 'It holds your WordPress database password and secret keys, in plain text.', fix: 'Delete the file, then change the database password and the keys in wp-config.php.' },
  { path: '/backup.sql', test: (s) => /(CREATE TABLE|INSERT INTO)/i.test(s), severity: 'high', title: 'A database backup can be downloaded', detail: 'Anyone can download your data, including users\' details.', fix: 'Delete the file from the public folder and keep backups somewhere private. Check whether you need to tell affected users.' },
  { path: '/dump.sql', test: (s) => /(CREATE TABLE|INSERT INTO)/i.test(s), severity: 'high', title: 'A database dump can be downloaded', detail: 'Anyone can download your data, including users\' details.', fix: 'Delete the file from the public folder and keep backups somewhere private. Check whether you need to tell affected users.' },
  { path: '/server-status', test: (s) => /Apache Server Status/i.test(s), severity: 'medium', title: 'Apache\'s status page is public', detail: 'It shows every request being served, including other visitors\' addresses and the pages they\'re on.', fix: 'Limit /server-status to your own address, or turn off mod_status.' },
  { path: '/phpinfo.php', test: (s) => /phpinfo\(\)|PHP Version \d/.test(s), severity: 'medium', title: 'A phpinfo page is public', detail: 'It shows your PHP set-up, paths and sometimes environment secrets.', fix: 'Delete phpinfo.php.' },
  { path: '/.DS_Store', test: (s, b) => b.subarray(0, 8).toString('latin1') === '\0\0\0\x01Bud1', severity: 'low', title: 'A .DS_Store file lists your folder\'s contents', detail: 'Macs leave these files behind. They reveal the names of files in the folder, including ones you didn\'t link to.', fix: 'Delete .DS_Store files from the server and add them to .gitignore.' },
  { path: '/debug.log', test: (s) => /PHP (Warning|Fatal|Notice)|\[\d{2}-\w{3}-\d{4}/.test(s), severity: 'low', title: 'A debug log can be read', detail: 'Logs reveal file paths, errors and sometimes user details.', fix: 'Turn off logging to the public folder (in WordPress, set WP_DEBUG_LOG to a private path) and delete the file.' },
];

const exposedFiles = {
  id: 'exposed-files', area: 'Exposed files', name: 'No private files can be downloaded',
  async run(ctx) {
    if (!ctx.home && !ctx.origin) return [];
    // Some sites answer every address with the same page. Learn what "not found" looks like first.
    let miss = null;
    try { miss = text(await ctx.request(`${ctx.origin}/lockpick-${Math.random().toString(36).slice(2, 10)}.txt`, { maxBytes: 16384 })); } catch { /* fine */ }
    const out = [];
    for (const f of FILES) {
      let r;
      try { r = await ctx.request(`${ctx.origin}${f.path}`, { maxBytes: 65536 }); } catch { continue; }
      if (r.status !== 200) continue;
      const s = text(r);
      if (miss !== null && s === miss) continue;
      if (html(r) && !f.path.endsWith('status') && !f.path.endsWith('.php')) continue;
      if (!f.test(s, r.body)) continue;
      out.push({ id: `file${f.path}`, severity: f.severity, title: f.title, detail: `${ctx.origin}${f.path} answered with the real file. ${f.detail}`, fix: f.fix, evidence: `${f.path} · ${r.body.length.toLocaleString('en')} bytes read` });
    }
    return out;
  },
};

const listing = {
  id: 'listing', area: 'Exposed files', name: 'Folders don\'t list their files',
  async run(ctx) {
    if (!ctx.home) return [];
    const s = text(ctx.home);
    if (/<title>\s*Index of \//i.test(s)) return [{ id: 'listing', severity: 'medium', title: 'The site lists the files in its folders', detail: 'Visitors can browse every file in the folder, including ones you didn\'t mean to share.', fix: 'Turn off directory listing (Apache: Options -Indexes; nginx: autoindex off) and add an index page.' }];
    return [];
  },
};

const mixedContent = {
  id: 'mixed-content', area: 'Exposed files', name: 'The page loads nothing over plain HTTP',
  async run(ctx) {
    if (!ctx.home || !html(ctx.home)) return [];
    const s = text(ctx.home);
    const scripts = [...s.matchAll(/<(?:script|iframe)\b[^>]*\bsrc\s*=\s*["']?(http:\/\/[^"'\s>]+)/gi)].map((m) => m[1]);
    const styles = [...s.matchAll(/<link\b[^>]*\bhref\s*=\s*["']?(http:\/\/[^"'\s>]+)[^>]*>/gi)].filter((m) => /stylesheet/i.test(m[0])).map((m) => m[1]);
    const images = [...s.matchAll(/<img\b[^>]*\bsrc\s*=\s*["']?(http:\/\/[^"'\s>]+)/gi)].map((m) => m[1]);
    if (scripts.length || styles.length) return [{ id: 'mixed-content', severity: 'medium', title: 'The page loads scripts or styles over plain HTTP', detail: 'Browsers block these, so parts of the page may be broken, and on older browsers anyone on the network could swap them for their own.', fix: 'Change these addresses to https://, or host the files yourself.', evidence: cut([...scripts, ...styles].slice(0, 3).join(' · '), 200) }];
    if (images.length) return [{ id: 'mixed-content', severity: 'low', title: 'The page loads images over plain HTTP', detail: 'Browsers show a "not fully secure" warning, and the images can be swapped on the way.', fix: 'Change these image addresses to https://.', evidence: cut(images.slice(0, 3).join(' · '), 200) }];
    return [];
  },
};

const panels = {
  id: 'admin-pages', area: 'Exposed files', name: 'Database tools aren\'t open to the internet',
  async run(ctx) {
    if (!ctx.home) return [];
    const out = [];
    for (const [p, re, f] of [
      ['/phpmyadmin/', /phpMyAdmin/, { severity: 'medium', title: 'phpMyAdmin is open to the internet', detail: 'Anyone can try passwords against your database from here, and old versions have known holes.', fix: 'Limit it to your own address, put it behind a separate password, or remove it and connect over SSH instead.' }],
      ['/adminer.php', /Adminer|adminer\.org/i, { severity: 'medium', title: 'Adminer is open to the internet', detail: 'It\'s a full database tool. Anyone can try passwords against your database from here.', fix: 'Delete adminer.php when you\'re not using it, or limit it to your own address.' }],
    ]) {
      try {
        const r = await ctx.request(`${ctx.origin}${p}`, { maxBytes: 32768 });
        if (r.status === 200 && re.test(text(r))) out.push({ id: `panel${p}`, ...f, evidence: `${p} · HTTP 200` });
      } catch { /* fine */ }
    }
    return out;
  },
};

const securityTxt = {
  id: 'security-txt', area: 'Exposed files', name: 'Security researchers know how to reach you',
  async run(ctx) {
    if (!ctx.home) return [];
    try {
      const r = await ctx.request(`${ctx.origin}/.well-known/security.txt`, { maxBytes: 8192 });
      if (r.status === 200 && /^Contact:/mi.test(text(r))) return [];
    } catch { /* fine */ }
    return [{ id: 'security-txt', severity: 'info', title: 'No security.txt file', detail: 'When someone finds a problem on your site, security.txt tells them who to tell, so the report reaches you instead of getting lost.', fix: 'Add /.well-known/security.txt with a Contact: line (an email or a form address) and an Expires: date. securitytxt.org makes one for you.' }];
  },
};

// ---------- DNS and email ----------
const emailAuth = {
  id: 'email', area: 'Email', name: 'Email can\'t easily be faked from your domain (SPF and DMARC)',
  async run(ctx) {
    const domain = ctx.host.replace(/^www\./, '');
    if (/^[\d.]+$|:/.test(domain)) return [];
    const [txt, dmarc, mx] = await Promise.all([ctx.dns.txt(domain), ctx.dns.txt(`_dmarc.${domain}`), ctx.dns.mx(domain)]);
    const out = [];
    const spf = txt.find((t) => /^v=spf1/i.test(t));
    if (!spf) {
      out.push(mx.length
        ? { id: 'spf', severity: 'medium', title: 'No SPF record, so anyone can send email as you', detail: `${domain} receives email but doesn't say which servers may send it. Scammers can send mail that looks like it's from you.`, fix: 'Add a TXT record on the domain listing your mail provider, for example v=spf1 include:_spf.google.com ~all for Google Workspace. Your provider\'s help pages give the exact line.' }
        : { id: 'spf', severity: 'low', title: 'No SPF record', detail: `${domain} doesn't send email, but doesn't say so. Scammers can send mail that looks like it's from you.`, fix: 'Add a TXT record on the domain: v=spf1 -all. It tells everyone that no server sends mail for this domain.' });
    } else if (/\+all/.test(spf)) {
      out.push({ id: 'spf', severity: 'medium', title: 'The SPF record lets every server send as you', detail: 'It ends with +all, which means any server in the world is allowed.', fix: 'Change +all to ~all or -all.', evidence: cut(spf) });
    }
    const d = dmarc.find((t) => /^v=DMARC1/i.test(t));
    if (!d) out.push({ id: 'dmarc', severity: mx.length ? 'medium' : 'low', title: 'No DMARC record', detail: 'DMARC tells inboxes what to do with mail that fails SPF and DKIM. Without it, fake mail from your domain usually still gets delivered.', fix: `Add a TXT record at _dmarc.${domain}: v=DMARC1; p=none; rua=mailto:you@${domain}. Watch the reports for a few weeks, then move to p=quarantine and p=reject.` });
    else if (/p\s*=\s*none/i.test(d)) out.push({ id: 'dmarc', severity: 'low', title: 'DMARC only watches, it doesn\'t block', detail: 'The record is set to p=none, so fake mail from your domain is still delivered.', fix: 'Once the reports show your real mail passes, change p=none to p=quarantine, then p=reject.', evidence: cut(d) });
    return out;
  },
};

const TAKEOVER = [
  [/\.github\.io\.?$/i, /There isn't a GitHub Pages site here/i, 'GitHub Pages'],
  [/\.herokuapp\.com\.?$|\.herokudns\.com\.?$/i, /no such app|There's nothing here, yet/i, 'Heroku'],
  [/\.s3[.-].*amazonaws\.com\.?$|\.s3\.amazonaws\.com\.?$/i, /NoSuchBucket/, 'Amazon S3'],
  [/\.azurewebsites\.net\.?$|\.cloudapp\.net\.?$/i, /404 Web Site not found/i, 'Azure'],
  [/\.myshopify\.com\.?$/i, /Sorry, this shop is currently unavailable/i, 'Shopify'],
  [/\.ghost\.io\.?$/i, /Domain error|Failed to resolve DNS path/i, 'Ghost'],
];
const takeover = {
  id: 'takeover', area: 'Email', name: 'The domain doesn\'t point at a service someone else could claim',
  async run(ctx) {
    const cnames = await ctx.dns.cname(ctx.host);
    for (const target of cnames) {
      const hit = TAKEOVER.find(([re]) => re.test(target));
      if (!hit) continue;
      let body = '';
      try { body = text(await ctx.request(`${ctx.origin}/`, { maxBytes: 16384 })); } catch { try { body = text(await ctx.request(`http://${ctx.host}/`, { maxBytes: 16384 })); } catch { /* fine */ } }
      if (hit[1].test(body)) return [{ id: 'takeover', severity: 'high', title: `Someone else could take over ${ctx.host}`, detail: `${ctx.host} points to ${target} on ${hit[2]}, but nothing is set up there. Anyone with a ${hit[2]} account could claim it and put their own site on your address.`, fix: `Either set the site up again on ${hit[2]}, or delete the CNAME record for ${ctx.host} in your DNS.`, evidence: `CNAME ${target}` }];
    }
    return [];
  },
};

// ---------- ports ----------
export const PORTS = [
  [3306, 'MySQL', 'high'], [5432, 'PostgreSQL', 'high'], [6379, 'Redis', 'high'], [27017, 'MongoDB', 'high'], [9200, 'Elasticsearch', 'high'],
  [11211, 'Memcached', 'high'], [2375, 'Docker', 'high'], [21, 'FTP', 'medium'], [23, 'Telnet', 'medium'], [3389, 'Remote Desktop', 'medium'], [5900, 'VNC', 'medium'],
];
const ports = {
  id: 'ports', area: 'Open ports', name: 'Databases and remote-access ports are closed to the internet',
  async run(ctx) {
    if (!ctx.addresses?.length) return [];
    const out = [];
    const list = ctx.ports ?? PORTS;
    for (const [port, what, severity] of list) {
      let open = false;
      for (const a of ctx.addresses.slice(0, 2)) if (await ctx.tcp(a, port)) { open = true; break; }
      if (!open) continue;
      const db = severity === 'high';
      out.push({ id: `port-${port}`, severity, title: `${what} (port ${port}) is open to the internet`, detail: db ? `Anyone can connect to ${what} on your server and try to get in. Open databases are among the most common causes of data leaks.` : `${what} on port ${port} accepts connections from anywhere. It's a common target for password guessing${port === 21 || port === 23 ? ', and it sends passwords unencrypted' : ''}.`, fix: db ? `Close port ${port} in your server's firewall or your cloud provider's security group, and let only your app's servers connect.` : `Close port ${port} in your firewall, or limit it to the addresses you connect from.${port === 21 || port === 23 ? ' Use SFTP or SSH instead.' : ''}`, evidence: `${ctx.addresses[0]}:${port} accepted a connection` });
    }
    return out;
  },
};

export const CHECKS = [httpsWorks, httpRedirect, certificate, oldTls, hsts, csp, framing, nosniff, cookies, cors, referrer, versions, exposedFiles, listing, mixedContent, panels, securityTxt, emailAuth, takeover, ports];
export const FILE_PATHS = FILES.map((f) => f.path);
