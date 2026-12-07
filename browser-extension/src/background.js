import { check, registrable } from './core/link-checker.js';
import { buildFeedStats, compileFeed, decodeHashes, encodeHashes } from './core/lists.js';
import { getList, putList } from './core/list-store.js';
import { NavigationTokenStore } from './core/navigation-token.js';

const PSL_URL = chrome.runtime.getURL('assets/public_suffix_list.dat');
const SEED_URL = chrome.runtime.getURL('assets/phishing_database.seed');
const FEEDS = [
  { id: 'phishing_database', name: 'Phishing.Database', url: 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt', type: 'domains', min: 1000 },
  { id: 'openphish', name: 'OpenPhish', url: 'https://openphish.com/feed.txt', type: 'urls', min: 20 },
  { id: 'urlhaus', name: 'URLhaus', url: key => `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(key)}/recent.csv`, type: 'csv', min: 10 },
];
const REASONS = new Set(['USERINFO_IN_URL', 'PUBLIC_IP_HOST', 'MIXED_SCRIPTS', 'NON_LATIN_LOOKALIKE', 'PUNYCODE', 'BRAND_IMPERSONATION', 'DANGEROUS_DOWNLOAD_APK', 'DANGEROUS_DOWNLOAD', 'DEEP_SUBDOMAINS', 'NON_STANDARD_PORT', 'LONG_HOST', 'ABUSED_TLD', 'PHISHING_KEYWORDS', 'URL_SHORTENER']);
let rulesPromise;
let listsPromise;
let refreshPromise;
let metaWriteQueue = Promise.resolve();
const navigationIds = new Map();
const allowTokens = new NavigationTokenStore();

function loadRules() {
  if (!rulesPromise) {
    rulesPromise = fetch(PSL_URL)
      .then(response => response.text())
      .then(text => {
        const rules = text.split(/\r?\n/).filter(line => line && !line.startsWith('//'));
        return new Set(rules.map(rule => {
          const marker = rule[0] === '!' ? '!' : rule.startsWith('*.') ? '*.' : '';
          const value = marker === '!' ? rule.slice(1) : marker === '*.' ? rule.slice(2) : rule;
          try { return marker + new URL(`http://${value}`).hostname; }
          catch { return rule; }
        }));
      });
  }
  return rulesPromise;
}

async function loadLists() {
  const { listMeta = {} } = await chrome.storage.local.get('listMeta');
  const result = [];
  for (const [id] of Object.entries(listMeta)) {
    const buffer = await getList(id);
    if (buffer) result.push({ id, name: FEEDS.find(feed => feed.id === id)?.name || id, values: decodeHashes(buffer) });
  }
  return result;
}

function currentLists() {
  if (!listsPromise) listsPromise = loadLists().catch(error => { listsPromise = null; throw error; });
  return listsPromise;
}

async function fetchText(url, headers = {}, maxBytes = 20 * 1024 * 1024) {
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(15000), cache: 'no-store' });
  if (response.status === 304) return { response, text: '' };
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > maxBytes) throw new Error('feed exceeds size cap');
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) { await reader.cancel(); throw new Error('feed exceeds size cap'); }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return { response, text: new TextDecoder().decode(bytes) };
}

function updateListMeta(feedId, updater) {
  const next = metaWriteQueue.then(async () => {
    const { listMeta = {} } = await chrome.storage.local.get('listMeta');
    const updated = { ...listMeta, [feedId]: updater(listMeta[feedId] || {}) };
    await chrome.storage.local.set({ listMeta: updated });
    listsPromise = null;
    return updated;
  });
  metaWriteQueue = next.catch(() => {});
  return next;
}

async function installSeed() {
  const [{ listMeta = {} }, metaResponse, seedResponse] = await Promise.all([
    chrome.storage.local.get('listMeta'), fetch(chrome.runtime.getURL('assets/seed-meta.json')), fetch(SEED_URL),
  ]);
  const seedMeta = await metaResponse.json();
  const existing = listMeta.phishing_database;
  if (!existing || existing.updatedAt < seedMeta.updatedAt) {
    const buffer = await seedResponse.arrayBuffer();
    await putList('phishing_database', buffer);
    await updateListMeta('phishing_database', () => ({ entries: decodeHashes(buffer).length, updatedAt: seedMeta.updatedAt, seed: true }));
  }
}

async function refreshFeed(feed, urlhausKey) {
  if (feed.id === 'urlhaus' && !urlhausKey) return;
  const { listMeta = {} } = await chrome.storage.local.get('listMeta');
  const prior = listMeta[feed.id] || {};
  try {
    const url = typeof feed.url === 'function' ? feed.url(urlhausKey) : feed.url;
    const headers = {};
    if (prior.etag) headers['If-None-Match'] = prior.etag;
    if (prior.lastModified) headers['If-Modified-Since'] = prior.lastModified;
    const { response, text } = await fetchText(url, headers);
    if (response.status === 304) {
      await updateListMeta(feed.id, current => {
        const next = { ...current, lastAttemptAt: Date.now() };
        delete next.lastError;
        return next;
      });
      return;
    }
    const values = await compileFeed(text, feed.type);
    if (values.length < feed.min) throw new Error(`only ${values.length} entries; minimum ${feed.min}`);
    if (prior.entries && values.length * 2 < prior.entries) throw new Error(`shrink check rejected ${values.length}/${prior.entries}`);
    await putList(feed.id, encodeHashes(values));
    await updateListMeta(feed.id, () => ({
      updatedAt: Date.now(),
      entries: values.length,
      etag: response.headers.get('ETag'),
      lastModified: response.headers.get('Last-Modified'),
    }));
  } catch (error) {
    console.warn(`LinkGuard feed ${feed.id}: ${error.message}`);
    await updateListMeta(feed.id, current => ({
      ...current,
      entries: current.entries || 0,
      lastAttemptAt: Date.now(),
      lastError: error.message || 'fetch failed',
    }));
  }
}

function refresh() {
  if (!refreshPromise) {
    refreshPromise = chrome.storage.local.get('settings')
      .then(({ settings }) => Promise.all(FEEDS.map(feed => refreshFeed(feed, settings?.urlhausKey))))
      .then(() => chrome.storage.local.get('listMeta').then(({ listMeta = {} }) => listMeta))
      .finally(() => { refreshPromise = null; });
  }
  return refreshPromise;
}

function ensureAlarm() { chrome.alarms.create('refresh', { periodInMinutes: 720 }); }
chrome.runtime.onInstalled.addListener(() => { ensureAlarm(); installSeed().then(refresh).catch(error => console.warn('LinkGuard setup:', error.message)); });
chrome.runtime.onStartup.addListener(ensureAlarm);
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === 'refresh') refresh(); });

chrome.webNavigation.onBeforeNavigate.addListener(async details => {
  if (details.frameId !== 0 || !/^https?:/i.test(details.url)) return;
  const id = (navigationIds.get(details.tabId) || 0) + 1;
  navigationIds.set(details.tabId, id);
  if (allowTokens.consume(details.tabId, details.url)) return;
  try {
    const [{ settings = {} }, lists, rules] = await Promise.all([chrome.storage.local.get('settings'), currentLists(), loadRules()]);
    if (navigationIds.get(details.tabId) !== id || settings.enabled === false) return;
    const expand = settings.expandShorteners ? async url => {
      try {
        const response = await fetch(url.href, { method: 'HEAD', credentials: 'omit', redirect: 'manual', signal: AbortSignal.timeout(1500) });
        const location = response.headers.get('Location');
        return location ? new URL(location, url.href).href : null;
      } catch { return null; }
    } : undefined;
    const verdict = await check(details.url, { hashes: lists, reg: rules, expand });
    if (navigationIds.get(details.tabId) !== id || !['DANGEROUS', 'SUSPICIOUS'].includes(verdict.verdict)) return;
    const query = new URLSearchParams({ url: verdict.url || details.url, verdict: verdict.verdict, reasons: verdict.reasons.filter(reason => REASONS.has(reason)).join(','), lists: verdict.lists.join(','), tab: String(details.tabId) });
    await chrome.tabs.update(details.tabId, { url: `${chrome.runtime.getURL('warning.html')}?${query}` });
    await increment(verdict.verdict);
  } catch (error) { console.warn('LinkGuard navigation check failed:', error.message); }
});

async function increment(verdict) {
  const day = new Date().toISOString().slice(0, 10);
  const { counters = {} } = await chrome.storage.local.get('counters');
  const current = counters.day === day ? counters : { day, total: 0, dangerous: 0, suspicious: 0 };
  current.total++;
  current[verdict.toLowerCase()]++;
  await chrome.storage.local.set({ counters: current });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.action === 'continue') {
    const tabId = Number(message.tabId);
    if (Number.isInteger(tabId) && tabId >= 0 && typeof message.url === 'string') {
      // Invalidate any outstanding check for this tab before starting the allowed navigation.
      navigationIds.set(tabId, (navigationIds.get(tabId) || 0) + 1);
      allowTokens.issue(tabId, message.url);
      chrome.tabs.update(tabId, { url: message.url }, () => {
        if (chrome.runtime.lastError) allowTokens.clear(tabId);
      });
    }
    sendResponse({ ok: true });
    return false;
  }
  if (message.action === 'back') {
    const tabId = Number(message.tabId);
    if (Number.isInteger(tabId) && tabId >= 0) {
      chrome.tabs.goBack(tabId, () => {
        if (chrome.runtime.lastError) chrome.tabs.remove(tabId);
      });
    }
    sendResponse({ ok: true });
    return false;
  }
  if (message.action === 'refresh') { refresh().then(() => sendResponse({ ok: true })); return true; }
  if (message.action === 'stats') {
    Promise.all([chrome.storage.local.get(['listMeta', 'counters', 'settings']), loadRules()]).then(([state, rules]) => {
      const lists = buildFeedStats(FEEDS, state.listMeta, state.settings);
      sendResponse({ lists, counters: state.counters || {}, settings: state.settings || { enabled: true }, domains: rules.size });
    });
    return true;
  }
  return false;
});
