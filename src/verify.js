// Lockpick only scans sites whose owner has proved they control them, with either
// a DNS record or a small file. It checks again before every scan, so removing the
// record stops the scans.
import crypto from 'node:crypto';

export const newToken = () => crypto.randomBytes(16).toString('hex');
export const recordValue = (token) => `lockpick-verification=${token}`;
export const FILE_PATH = '/.well-known/lockpick.txt';

export async function verify(site, deps) {
  const host = new URL(site.url).hostname;
  const want = recordValue(site.token);
  const names = [host, `_lockpick.${host}`];
  for (const name of names) {
    const records = await deps.dns.txt(name);
    if (records.some((r) => r.trim() === want)) return { ok: true, method: 'dns', detail: `Found the TXT record on ${name}.` };
  }
  try {
    const r = await deps.request(`${site.url}${FILE_PATH}`, { maxBytes: 4096 });
    if (r.status === 200 && r.body.toString('utf8').includes(site.token)) return { ok: true, method: 'file', detail: `Found ${FILE_PATH}.` };
  } catch { /* fall through */ }
  return { ok: false, detail: `Lockpick couldn't find the TXT record on _lockpick.${host} or the file at ${site.url}${FILE_PATH}. DNS changes can take up to an hour to show up.` };
}
