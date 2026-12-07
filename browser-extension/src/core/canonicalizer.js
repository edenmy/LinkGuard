// URL normalization and redirector handling shared by the checker and feed compiler.
const controls = /[\u0000-\u001f\u007f]/g;

function normalizeIpv4(host) {
  const parts = host.split('.');
  if (parts.at(-1) === '') parts.pop();
  const last = parts.at(-1);
  if (!last || !(/^\d+$/.test(last) || /^0x/i.test(last))) return host;
  if (!parts.length || parts.length > 4) return null;
  const numbers = [];
  for (const part of parts) {
    if (!part) return null;
    const radix = /^0x/i.test(part) ? 16 : part.length > 1 && part[0] === '0' ? 8 : 10;
    const digits = radix === 16 ? part.slice(2) || '0' : radix === 8 ? part.slice(1) : part;
    if (digits && !(radix === 16 ? /^[\da-f]+$/i : radix === 8 ? /^[0-7]+$/ : /^\d+$/).test(digits)) return null;
    numbers.push(digits ? BigInt(parseInt(digits, radix)) : 0n);
  }
  if (numbers.slice(0, -1).some(n => n > 255n)) return null;
  if (numbers.at(-1) >= 1n << BigInt(8 * (5 - numbers.length))) return null;
  let address = numbers.at(-1);
  numbers.slice(0, -1).forEach((n, i) => address += n << BigInt(8 * (3 - i)));
  return [24n, 16n, 8n, 0n].map(shift => Number(address >> shift & 255n)).join('.');
}

export function parse(raw) {
  let value = String(raw).trim().replace(controls, '');
  if (!value) return null;
  const lower = value.toLowerCase();
  if (!lower.startsWith('http://') && !lower.startsWith('https://')) {
    if (/^[a-z][a-z0-9+.-]*:/.test(lower) && !/^[^/:]+:\d/.test(lower)) return null;
    value = `http://${value}`;
  }
  let url;
  try { url = new URL(value); } catch { return null; }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname) return null;
  const host = normalizeIpv4(url.hostname);
  if (host === null) return null;
  try { url.hostname = host; } catch { return null; }
  return url;
}

export function stripWww(host) {
  const value = host.toLowerCase().replace(/\.+$/, '');
  return value.startsWith('www.') && (value.match(/\./g) || []).length >= 2 ? value.slice(4) : value;
}
export const matchHost = url => stripWww(url.hostname);
export function hostPathKey(url) {
  const port = url.port && url.port !== (url.protocol === 'https:' ? '443' : '80') ? `:${url.port}` : '';
  return `${matchHost(url)}${port}${url.pathname.replace(/\/+$/, '')}`;
}
export const fullKey = url => `${hostPathKey(url)}${url.search}`;
export const domainKey = host => `d:${stripWww(host)}`;
export const urlKey = key => `u:${key}`;

export async function hash64(key) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key)));
  let value = 0n;
  for (const byte of digest.slice(0, 8)) value = value << 8n | BigInt(byte);
  return value >= 1n << 63n ? value - (1n << 64n) : value;
}

// Google redirectors are only google.<public suffix> and www.google.<public suffix>.
export function isGoogleRedirector(url, registrableDomain) {
  const host = url.hostname;
  const suffix = host.replace(/^www\./, '');
  if (!/^(?:www\.)?google\./.test(host) || !/^google\./.test(suffix)) return false;
  if (registrableDomain) return registrableDomain(host) === suffix;
  return /^(?:www\.)?google\.(?:[a-z]{2,3}|com\.[a-z]{2}|co\.[a-z]{2})$/.test(host);
}
export function unwrapOnce(url, registrableDomain) {
  const host = url.hostname;
  const path = url.pathname;
  const param = name => url.searchParams.get(name);
  let target = null;
  if (isGoogleRedirector(url, registrableDomain) && path === '/url') target = param('q') || param('url');
  else if (['l.facebook.com', 'lm.facebook.com', 'l.messenger.com', 'l.instagram.com', 'l.threads.net'].includes(host)) target = param('u');
  else if (['youtube.com', 'www.youtube.com', 'm.youtube.com'].includes(host) && path === '/redirect') target = param('q');
  else if (host.endsWith('.safelinks.protection.outlook.com')) target = param('url');
  else if (host === 'slack-redir.net' && path === '/link' || host === 'out.reddit.com' || host === 'www.linkedin.com' && path === '/redir/redirect') target = param('url');
  else if (host === 'href.li') target = url.search.slice(1);
  else if (host === 'vk.com' && path === '/away.php') target = param('to');
  return target ? parse(target) : null;
}
export function unwrapChain(url, registrableDomain) {
  const chain = [url];
  for (let i = 0; i < 5; i++) {
    const next = unwrapOnce(chain.at(-1), registrableDomain);
    if (!next || chain.some(item => item.href === next.href)) break;
    chain.push(next);
  }
  return chain;
}
