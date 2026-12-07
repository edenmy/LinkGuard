import { parse, matchHost, fullKey, hostPathKey, domainKey, urlKey, hash64, unwrapChain, unwrapOnce } from './canonicalizer.js';
import { evaluate, SHORTENERS, WEIGHT } from './heuristics.js';

const NO_DOMAIN = new Set([
  'google.com', 'docs.google.com', 'drive.google.com', 'sites.google.com', 'forms.gle', 'facebook.com',
  'instagram.com', 'microsoft.com', 'live.com', 'office.com', 'sharepoint.com', 'onedrive.live.com',
  '1drv.ms', 'apple.com', 'icloud.com', 'amazon.com', 'amazonaws.com', 'dropbox.com', 'github.com',
  'githubusercontent.com', 'gitlab.com', 'bit.ly', 't.co', 'wa.me', 'whatsapp.com', 'youtube.com',
  'linkedin.com', 'twitter.com', 'x.com', 'telegram.org', 't.me', 'wix.com', 'wixsite.com', 'weebly.com',
  'blogspot.com', 'wordpress.com', 'notion.site', 'canva.com', 'cloudflare.com', 'pages.dev', 'workers.dev',
  'netlify.app', 'vercel.app', 'firebaseapp.com', 'web.app', 'herokuapp.com', 'glitch.me', '000webhostapp.com',
  'ipfs.io',
]);

export function registrable(host, rules) {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  let suffixLength = 1;
  for (let i = 0; i < labels.length; i++) {
    const tail = labels.slice(i).join('.');
    if (rules.has(`!${tail}`)) return labels.slice(i).join('.');
    if (rules.has(tail)) suffixLength = Math.max(suffixLength, labels.length - i);
    if (rules.has(`*.${labels.slice(i + 1).join('.')}`)) suffixLength = Math.max(suffixLength, labels.length - i);
  }
  return labels.slice(-Math.min(labels.length, suffixLength + 1)).join('.');
}

export function lookupKeys(url, rules) {
  const host = matchHost(url);
  const keys = [urlKey(fullKey(url)), urlKey(hostPathKey(url))];
  if (host.includes(':') || /^\d+(\.\d+){3}$/.test(host)) return [...keys, domainKey(host)];
  if (!NO_DOMAIN.has(host)) keys.push(urlKey(host));
  const top = registrable(host, rules) || host;
  let current = host;
  while (true) {
    if (!NO_DOMAIN.has(current)) keys.push(domainKey(current));
    if (current === top || !current.includes('.')) break;
    current = current.slice(current.indexOf('.') + 1);
  }
  return [...new Set(keys)];
}

export function containsSorted(array, value) {
  if (!array) return false;
  let low = 0;
  let high = array.length - 1;
  while (low <= high) {
    const middle = (low + high) >>> 1;
    if (array[middle] === value) return true;
    if (array[middle] < value) low = middle + 1;
    else high = middle - 1;
  }
  return false;
}

export async function check(raw, { hashes = [], reg = new Set(), allowHosts = new Set(), allowOnce = new Set(), expand } = {}) {
  const url = parse(raw);
  if (!url) return { verdict: 'INVALID', reasons: [], url: null, lists: [], allowed: false };
  const registrableDomain = host => registrable(host, reg);
  let chain = unwrapChain(url, registrableDomain);
  let eligible = chain.length < 6 && chain.slice(0, -1).every(item => unwrapOnce(item, registrableDomain)) && !unwrapOnce(chain.at(-1), registrableDomain);
  if (expand) {
    let hops = 0;
    while (hops < 4 && SHORTENERS.has(matchHost(chain.at(-1)))) {
      const target = await expand(chain.at(-1));
      const next = target && parse(target);
      if (!next || chain.some(item => item.href === next.href)) break;
      eligible = false;
      chain.push(...unwrapChain(next, registrableDomain));
      hops++;
    }
  }
  const reasons = new Set();
  for (const item of chain) for (const reason of evaluate(item, host => registrable(host, reg)).reasons) reasons.add(reason);
  const matches = new Set();
  for (const item of chain) {
    const keys = await Promise.all(lookupKeys(item, reg).map(hash64));
    for (const list of hashes) if (keys.some(key => list.values instanceof BigInt64Array ? containsSorted(list.values, key) : list.values.has(key))) matches.add(list.id || list.name);
  }
  // Blocklist matches always win over allowlist decisions.
  const allowed = eligible && (allowOnce.has(String(raw)) || allowOnce.has(url.href) || allowHosts.has(matchHost(chain.at(-1))));
  const score = [...reasons].reduce((sum, reason) => sum + (WEIGHT[reason] || 0), 0);
  const noLists = hashes.every(list => !list.values || list.values.length === 0 || list.values.size === 0);
  const verdict = matches.size ? 'DANGEROUS' : allowed ? 'SAFE' : score >= 3 ? 'SUSPICIOUS' : noLists ? 'UNCHECKED' : 'SAFE';
  return { verdict, reasons: [...reasons], url: url.href, finalUrl: chain.at(-1).href, lists: [...matches], allowed, allowlistEligible: eligible };
}
