import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const source = 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt';
const response = await fetch(source, { headers: { 'User-Agent': 'LinkGuard-browser-extension/1.0' }, signal: AbortSignal.timeout(20000) });
if (!response.ok) throw new Error(`Phishing.Database download failed: HTTP ${response.status}`);
if (Number(response.headers.get('content-length') || 0) > 20 * 1024 * 1024) throw new Error('Feed exceeds 20 MB size cap');
const text = await response.text();
if (new TextEncoder().encode(text).byteLength > 20 * 1024 * 1024) throw new Error('Feed exceeds 20 MB size cap');

function stripWww(host) {
  const value = host.toLowerCase().replace(/\.+$/, '');
  return value.startsWith('www.') && (value.match(/\./g) || []).length >= 2 ? value.slice(4) : value;
}

const hashes = new Set();
for (let line of text.split(/\r?\n/)) {
  if (line.startsWith('#')) continue;
  line = line.split('#')[0].trim();
  if (!line) continue;
  const host = stripWww(line.split(/\s+/).at(-1));
  if (!host.includes('.') || host.includes('/')) continue;
  let ascii;
  try { ascii = stripWww(new URL(`http://${host}`).hostname); } catch { continue; }
  const digest = createHash('sha256').update(`d:${ascii}`).digest();
  hashes.add(digest.subarray(0, 8).toString('hex'));
}

const signed = value => Buffer.from(value, 'hex').readBigInt64BE();
const sorted = [...hashes].sort((a, b) => signed(a) < signed(b) ? -1 : signed(a) > signed(b) ? 1 : 0);
if (sorted.length < 1000) throw new Error(`Sanity floor failed: ${sorted.length} < 1000`);
const assets = fileURLToPath(new URL('../assets/', import.meta.url));
await mkdir(assets, { recursive: true });
await writeFile(`${assets}/phishing_database.seed`, Buffer.concat(sorted.map(value => Buffer.from(value, 'hex'))));
await writeFile(`${assets}/seed-meta.json`, `${JSON.stringify({ updatedAt: Date.now(), entries: sorted.length }, null, 2)}\n`);
console.log(`Phishing.Database seed: ${sorted.length} unique domain hashes`);
