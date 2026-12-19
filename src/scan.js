// Runs every check against one site and works out a grade.
import { CHECKS } from './checks.js';

export const SEVERITIES = ['high', 'medium', 'low', 'info'];
const COST = { high: 25, medium: 10, low: 3, info: 0 };

/** A score out of 100 and a letter, leaving out findings the owner has accepted. */
export function grade(findings, accepted = []) {
  const counted = findings.filter((f) => !accepted.includes(f.id));
  const score = Math.max(0, 100 - counted.reduce((a, f) => a + COST[f.severity], 0));
  const letter = counted.some((f) => f.severity === 'high') ? (score >= 50 ? 'D' : 'F') : score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, counted.filter((f) => f.severity === s).length]));
  return { score, grade: letter, counts };
}

/** The scheme, host and port of a site, from whatever the owner typed. */
export function siteUrl(input) {
  let s = String(input ?? '').trim();
  if (!s) throw new Error('Type the address of your site, like example.com.');
  if (!/^[a-z]+:\/\//i.test(s)) s = `https://${s}`;
  let u;
  try { u = new URL(s); } catch { throw new Error(`"${input}" isn't a website address.`); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Lockpick checks websites: the address should start with https://.');
  if (u.username || u.password) throw new Error('Leave the user name and password out of the address.');
  if (!u.hostname.includes('.') && u.hostname !== 'localhost') throw new Error(`"${u.hostname}" isn't a full website address, like example.com.`);
  return `https://${u.host}`.toLowerCase();
}

async function loadHome(ctx) {
  let url = `${ctx.origin}/`;
  for (let i = 0; i < 4; i++) {
    const r = await ctx.request(url, { maxBytes: 512 * 1024 });
    const loc = r.headers.location;
    if (r.status >= 300 && r.status < 400 && loc) {
      const next = new URL(loc, url);
      if (next.hostname !== ctx.host) return r; // don't follow to another site
      url = next.href;
      continue;
    }
    return r;
  }
  throw new Error('The home page redirects in a loop.');
}

/**
 * Scans one site. `deps` has request, tlsInfo, tcp, dns and addressesOf (see net.js).
 * Answers { findings, passed, failedChecks, ...grade }.
 */
export async function runScan(site, deps, { now = () => Date.now(), ports, onProgress = () => {} } = {}) {
  const u = new URL(site.url);
  const ctx = { host: u.hostname, port: Number(u.port) || 443, origin: `https://${u.host}`, request: deps.request, tlsInfo: deps.tlsInfo, tcp: deps.tcp, dns: deps.dns, now, ports };
  ctx.addresses = await deps.addressesOf(ctx.host); // throws for private addresses
  try { ctx.home = await loadHome(ctx); } catch (e) { ctx.home = null; ctx.homeError = e.message; }
  const findings = [];
  const passed = [];
  const failedChecks = [];
  for (const [i, check] of CHECKS.entries()) {
    onProgress({ step: i + 1, of: CHECKS.length, name: check.name });
    try {
      const found = await check.run(ctx);
      if (found.length) findings.push(...found.map((f) => ({ ...f, area: check.area }))); else passed.push({ id: check.id, area: check.area, name: check.name });
    } catch (e) {
      failedChecks.push({ id: check.id, name: check.name, error: e.message });
    }
  }
  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  return { findings, passed, failedChecks, certDays: ctx.certDays ?? null, server: ctx.home ? String(ctx.home.headers.server ?? '') : null, ...grade(findings, site.accepted) };
}
