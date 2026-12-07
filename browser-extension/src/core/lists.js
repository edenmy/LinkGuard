import { parse, hash64, urlKey, fullKey, domainKey, stripWww } from './canonicalizer.js';

// Parse each of the Android feed formats, then hash in parallel to avoid hundreds of thousands
// of sequential crypto round trips during refresh.
export async function compileFeed(text, type) {
  const keys = [];
  for (let line of text.split(/\r?\n/)) {
    if (type === 'csv') line = line.trim();
    else line = line.split('#')[0].trim();
    if (!line || line.startsWith('#')) continue;
    if (type === 'domains') {
      const host = stripWww(line.split(/\s+/).at(-1));
      if (!host.includes('.') || host.includes('/')) continue;
      try { keys.push(domainKey(new URL(`http://${host}`).hostname)); } catch { /* skip invalid hosts */ }
      continue;
    }
    let raw = line;
    if (type === 'csv') {
      raw = line.split(',').map(value => value.trim().replace(/^"|"$/g, '')).find(value => /^https?:\/\//i.test(value));
      if (!raw) continue;
    }
    const url = parse(raw);
    if (url) keys.push(urlKey(fullKey(url)));
  }
  const hashes = await Promise.all(keys.map(hash64));
  return [...new Set(hashes.map(String))].map(BigInt).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
}

export function encodeHashes(values) {
  const buffer = new ArrayBuffer(values.length * 8);
  const view = new DataView(buffer);
  values.forEach((value, index) => view.setBigInt64(index * 8, value, false));
  return buffer;
}

export function decodeHashes(buffer) {
  if (buffer.byteLength % 8) return new BigInt64Array();
  const view = new DataView(buffer);
  const values = new BigInt64Array(buffer.byteLength / 8);
  for (let index = 0; index < values.length; index++) values[index] = view.getBigInt64(index * 8, false);
  return values;
}

export function buildFeedStats(feeds, listMeta = {}, settings = {}) {
  const hasUrlhausKey = Boolean(settings?.urlhausKey);
  return feeds.map(feed => {
    const item = listMeta?.[feed.id] || {};
    let status = 'not_downloaded';
    if (feed.id === 'urlhaus' && !hasUrlhausKey) status = 'needs_key';
    else if (item.entries > 0) status = 'ready';
    else if (item.lastError) status = 'failed';
    return {
      id: feed.id,
      name: feed.name,
      entries: item.entries || 0,
      updatedAt: item.updatedAt || null,
      seed: Boolean(item.seed),
      status,
      error: item.lastError || null,
    };
  });
}

export function formatFeedStatus(feed, message, formatDate = timestamp => new Date(timestamp).toLocaleString()) {
  if (feed.status === 'ready') {
    const updated = feed.updatedAt ? formatDate(feed.updatedAt) : '—';
    return `${feed.name}: ${feed.entries.toLocaleString()} · ${updated}`;
  }
  if (feed.status === 'needs_key') return `${feed.name}: ${message('feedNeedsKey')}`;
  if (feed.status === 'failed') return `${feed.name}: ${message('feedFailed')}: ${feed.error}`;
  return `${feed.name}: ${message('feedNotDownloaded')}`;
}
