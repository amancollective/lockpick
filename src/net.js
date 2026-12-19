// The only ways Lockpick touches a site: plain requests, a TLS handshake to read
// the certificate, DNS look-ups and a plain TCP connection to see if a port is open.
// Every connection goes through `publicLookup`, which refuses private, loopback and
// other internal addresses, so Lockpick can't be used to reach a network it's on.
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import net from 'node:net';
import dns from 'node:dns';

export const USER_AGENT = 'Lockpick/1.0 (+https://github.com/amancollective/lockpick; a security check the site owner asked for)';

export class BlockedAddress extends Error {}

/** True for addresses that aren't on the public internet. */
export function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (net.isIPv6(ip)) {
    const x = ip.toLowerCase();
    if (x.startsWith('::ffff:')) return isPrivate(x.slice(7));
    return x === '::' || x === '::1' || /^f[cd]/.test(x) || /^fe[89ab]/.test(x) || x.startsWith('ff') || x.startsWith('2001:db8') || x.startsWith('64:ff9b');
  }
  return true;
}

/** A DNS lookup for sockets that only hands back public addresses (unless allowPrivate). */
export function publicLookup(allowPrivate) {
  return (hostname, options, cb) => {
    if (typeof options === 'function') { cb = options; options = {}; }
    dns.lookup(hostname, { ...options, all: true }, (err, list) => {
      if (err) return cb(err);
      const ok = list.filter((a) => allowPrivate || !isPrivate(a.address));
      if (!ok.length) return cb(new BlockedAddress(`${hostname} points to a private address, which Lockpick doesn't scan.`));
      if (options.all) return cb(null, ok);
      cb(null, ok[0].address, ok[0].family);
    });
  };
}

/** The public addresses a host name points to. */
export async function addressesOf(host, allowPrivate) {
  const list = net.isIP(host) ? [{ address: host }] : await dns.promises.lookup(host, { all: true });
  const ok = list.map((a) => a.address).filter((a) => allowPrivate || !isPrivate(a));
  if (!ok.length) throw new BlockedAddress(`${host} points to a private address, which Lockpick doesn't scan.`);
  return [...new Set(ok)];
}

/**
 * One request. Never follows redirects, reads at most `maxBytes` of the body and
 * gives up after `timeout` ms. Answers { status, headers, body, url }.
 */
export function makeRequest({ allowPrivate = false, timeout = 8000 } = {}) {
  const lookup = publicLookup(allowPrivate);
  return (url, { method = 'GET', headers = {}, maxBytes = 256 * 1024 } = {}) => new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(u, {
      method, lookup, timeout, rejectUnauthorized: false, servername: net.isIP(u.hostname) ? undefined : u.hostname,
      headers: { 'User-Agent': USER_AGENT, Accept: '*/*', ...headers },
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => { if (size < maxBytes) { chunks.push(c); size += c.length; } else res.destroy(); });
      const done = () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).subarray(0, maxBytes), url });
      res.on('end', done);
      res.on('close', done);
      res.on('error', done);
    });
    req.on('timeout', () => req.destroy(new Error(`${u.host} didn't answer within ${Math.round(timeout / 1000)} seconds.`)));
    req.on('error', reject);
    req.end();
  });
}

/**
 * Reads a site's certificate. With `maxVersion`, only that TLS version or older is
 * offered, to see whether the server still accepts it.
 */
export function makeTlsInfo({ allowPrivate = false, timeout = 8000 } = {}) {
  const lookup = publicLookup(allowPrivate);
  return (host, port = 443, { maxVersion } = {}) => new Promise((resolve, reject) => {
    const opts = { host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, lookup, timeout };
    if (maxVersion) Object.assign(opts, { minVersion: 'TLSv1', maxVersion, ciphers: 'DEFAULT@SECLEVEL=0' });
    const socket = tls.connect(opts, () => {
      const cert = socket.getPeerCertificate();
      const out = { authorized: socket.authorized, error: socket.authorizationError ? String(socket.authorizationError) : null, protocol: socket.getProtocol(), validTo: cert?.valid_to ?? null, validFrom: cert?.valid_from ?? null, subject: cert?.subject?.CN ?? null, issuer: cert?.issuer?.O ?? cert?.issuer?.CN ?? null, altNames: cert?.subjectaltname ?? '' };
      socket.end();
      resolve(out);
    });
    socket.on('timeout', () => socket.destroy(new Error('The TLS handshake took too long.')));
    socket.on('error', reject);
  });
}

/** Whether a TCP port accepts a connection. Connects and closes; sends nothing. */
export function makeTcp({ timeout = 1500 } = {}) {
  return (address, port) => new Promise((resolve) => {
    const socket = net.connect({ host: address, port });
    const finish = (open) => { socket.destroy(); resolve(open); };
    socket.setTimeout(timeout, () => finish(false));
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

/** DNS look-ups that answer [] instead of throwing when a record doesn't exist. */
export const realDns = {
  async txt(name) { try { return (await dns.promises.resolveTxt(name)).map((parts) => parts.join('')); } catch { return []; } },
  async cname(name) { try { return await dns.promises.resolveCname(name); } catch { return []; } },
  async mx(name) { try { return await dns.promises.resolveMx(name); } catch { return []; } },
  async caa(name) { try { return await dns.promises.resolveCaa(name); } catch { return []; } },
};

/** Everything a scan needs, ready to use. Tests swap pieces out. */
export function realDeps({ allowPrivate = false } = {}) {
  return { request: makeRequest({ allowPrivate }), tlsInfo: makeTlsInfo({ allowPrivate }), tcp: makeTcp(), dns: realDns, addressesOf: (h) => addressesOf(h, allowPrivate) };
}
