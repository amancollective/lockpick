// Lockpick's data, kept as JSON files in the data folder:
//   sites.json          your sites, their verification and schedule
//   scans/<site>.json   the last 25 scans of each site
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { siteUrl, grade } from './scan.js';
import { newToken } from './verify.js';

export class InputError extends Error {}
const SCHEDULES = { off: 0, daily: 86400000, weekly: 7 * 86400000 };
const KEEP = 25;

function writeJson(file, data) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 1));
  fs.renameSync(tmp, file);
}
function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { if (e.code === 'ENOENT') return fallback; throw e; }
}

export class Store {
  constructor(dir, { now = () => Date.now() } = {}) {
    this.dir = dir;
    this.now = now;
    fs.mkdirSync(path.join(dir, 'scans'), { recursive: true });
    this.file = path.join(dir, 'sites.json');
    this.sites = readJson(this.file, []);
  }
  save() { writeJson(this.file, this.sites); }
  site(id) { return this.sites.find((s) => s.id === id) ?? null; }

  addSite({ url, schedule = 'weekly' }) {
    let clean;
    try { clean = siteUrl(url); } catch (e) { throw new InputError(e.message); }
    if (!(schedule in SCHEDULES)) throw new InputError('Choose how often to scan: daily, weekly or off.');
    if (this.sites.some((s) => s.url === clean)) throw new InputError(`${clean} is already in Lockpick.`);
    if (this.sites.length >= 200) throw new InputError('Lockpick keeps up to 200 sites.');
    const site = { id: crypto.randomBytes(6).toString('hex'), url: clean, host: new URL(clean).hostname, token: newToken(), verifiedAt: null, verifyMethod: null, schedule, accepted: [], createdAt: new Date(this.now()).toISOString(), lastScanAt: null, nextScanAt: null };
    this.sites.push(site);
    this.save();
    return site;
  }
  update(id, { schedule }) {
    const site = this.site(id);
    if (!site) return null;
    if (schedule !== undefined) {
      if (!(schedule in SCHEDULES)) throw new InputError('Choose how often to scan: daily, weekly or off.');
      site.schedule = schedule;
      this.planNext(site);
    }
    this.save();
    return site;
  }
  markVerified(id, result) {
    const site = this.site(id);
    if (!site) return null;
    if (result.ok) { site.verifiedAt ??= new Date(this.now()).toISOString(); site.verifyMethod = result.method; site.lostVerificationAt = null; } else if (site.verifiedAt) { site.lostVerificationAt = new Date(this.now()).toISOString(); site.verifiedAt = null; }
    this.planNext(site);
    this.save();
    return site;
  }
  planNext(site) {
    const every = SCHEDULES[site.schedule];
    site.nextScanAt = every && site.verifiedAt ? new Date((site.lastScanAt ? Date.parse(site.lastScanAt) : this.now()) + (site.lastScanAt ? every : 0)).toISOString() : null;
  }
  accept(id, findingId, on) {
    const site = this.site(id);
    if (!site) return null;
    site.accepted = site.accepted.filter((f) => f !== findingId);
    if (on) site.accepted.push(String(findingId).slice(0, 120));
    this.save();
    return site;
  }
  remove(id) {
    const before = this.sites.length;
    this.sites = this.sites.filter((s) => s.id !== id);
    if (before === this.sites.length) return false;
    fs.rmSync(this.scansFile(id), { force: true });
    this.save();
    return true;
  }

  scansFile(id) { return path.join(this.dir, 'scans', `${id}.json`); }
  scans(id) { return readJson(this.scansFile(id), []); }
  latest(id) { return this.scans(id)[0] ?? null; }
  addScan(id, scan) {
    const site = this.site(id);
    if (!site) return null;
    const list = this.scans(id);
    const entry = { id: crypto.randomBytes(5).toString('hex'), ...scan };
    list.unshift(entry);
    writeJson(this.scansFile(id), list.slice(0, KEEP));
    site.lastScanAt = entry.finishedAt;
    this.planNext(site);
    this.save();
    return entry;
  }
  /** The latest scan's grade, worked out again with the findings the owner has accepted. */
  summary(site) {
    const s = this.latest(site.id);
    if (!s) return null;
    if (s.status !== 'done') return { id: s.id, at: s.at, status: s.status, error: s.error };
    return { id: s.id, at: s.at, status: s.status, ...grade(s.findings, site.accepted), certDays: s.certDays };
  }
  due() {
    const t = this.now();
    return this.sites.filter((s) => s.verifiedAt && s.nextScanAt && Date.parse(s.nextScanAt) <= t);
  }
}
