import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parse, hostPathKey, fullKey, hash64, unwrapChain, unwrapOnce } from '../src/core/canonicalizer.js';
import { evaluate, SHORTENERS } from '../src/core/heuristics.js';
import { check, registrable, containsSorted } from '../src/core/link-checker.js';
import { buildFeedStats, compileFeed, decodeHashes, encodeHashes, formatFeedStatus } from '../src/core/lists.js';
import { NavigationTokenStore } from '../src/core/navigation-token.js';
import { resolveLocale } from '../src/core/locale.js';

const psl = new Set(['com', 'org', 'net', 'co.il', 'il', 'co.uk', 'uk', 'ck', '*.ck', '!www.ck', 'jp', 'рф', 'xn--p1ai']);
const domainResolver = host => registrable(host, psl);

test('manifest CSP allows every feed and shortener fetch host', () => {
  const root = resolve(import.meta.dirname, '..');
  const manifest = JSON.parse(readFileSync(resolve(root, 'manifest.json'), 'utf8'));
  const background = readFileSync(resolve(root, 'src/background.js'), 'utf8');
  const connectSrc = manifest.content_security_policy.extension_pages.split(';').map(part => part.trim()).find(part => part.startsWith('connect-src '))?.slice('connect-src '.length);
  assert.ok(connectSrc, 'extension_pages must define connect-src');
  const allowed = new Set(connectSrc.split(' ').filter(source => source !== "'self'").map(source => new URL(source).hostname));
  const feedHosts = [...background.matchAll(/url:\s*'(https?:\/\/[^']+)'/g)].map(([, url]) => new URL(url).hostname);
  assert.ok(feedHosts.length > 0, 'expected feed URL declarations in background.js');
  for (const host of feedHosts) assert.ok(allowed.has(host), `connect-src must allow FEEDS host ${host}`);
  for (const host of SHORTENERS) {
    assert.ok(connectSrc.split(' ').includes(`https://${host}`), `connect-src must allow https://${host}`);
    assert.ok(connectSrc.split(' ').includes(`http://${host}`), `connect-src must allow http://${host}`);
  }
});

test('Kotlin canonicalization: scheme, www, fragments, backslashes and query preservation', () => {
  assert.equal(fullKey(parse('http://www.evil-login.example/paypal/signin.php?id=1#top')), 'evil-login.example/paypal/signin.php?id=1');
  assert.equal(hostPathKey(parse('https://BAD-DOMAIN.EXAMPLE\\path')), 'bad-domain.example/path');
  assert.equal(fullKey(parse('https://example.com/path?q=a\\b')), 'example.com/path?q=a\\b');
  assert.equal(fullKey(parse('example.com/path')), 'example.com/path');
});

test('numeric IPv4 forms and invalid boundaries match browser parsing', () => {
  const cases = { '16909060': '1.2.3.4', '0x7f.1': '127.0.0.1', '1.2.772': '1.2.3.4', '017700000001': '127.0.0.1', '0x7f000001': '127.0.0.1', '127.1': '127.0.0.1', '0x': '0.0.0.0', '1.16777215': '1.255.255.255', '4294967295': '255.255.255.255' };
  for (const [input, expected] of Object.entries(cases)) assert.equal(parse(`http://${input}/`).hostname, expected);
  for (const input of ['08', '1.2.3.256', '256.1.1.1', '1.16777216', '4294967296', '1..2']) assert.equal(parse(`http://${input}/`), null);
});

test('Kotlin hash golden values use signed 64-bit representation', async () => {
  assert.equal((await hash64('d:example.com')).toString(), '-8547268120725523902');
});

test('PSL exact, wildcard, exception, and IDN rules', () => {
  assert.equal(registrable('a.b.co.uk', psl), 'b.co.uk');
  assert.equal(registrable('a.b.ck', psl), 'a.b.ck');
  assert.equal(registrable('www.ck', psl), 'www.ck');
  assert.equal(registrable('a.www.ck', psl), 'www.ck');
  assert.equal(registrable(parse('https://пример.рф').hostname, psl), 'xn--e1afmkfd.xn--p1ai');
});

test('redirectors unwrap only exact provider hosts and nested wrappers', () => {
  assert.equal(parse('https://www.google.com/url?q=https://bad.example').hostname, 'www.google.com');
  assert.equal(unwrapOnce(parse('https://google.evil.com/url?q=https://bad.example')), null);
  assert.equal(unwrapChain(parse('https://www.google.com/url?q=https%3A%2F%2Fl.facebook.com%2F%3Fu%3Dhttps%253A%252F%252Fbad.example')).at(-1).hostname, 'bad.example');
});

test('heuristics cover scripts, malformed paths, IPv6 and Kotlin weak-signal cases', () => {
  const reasons = url => evaluate(parse(url), domainResolver).reasons;
  assert.ok(reasons('https://www.pаypal.com/').has('MIXED_SCRIPTS'));
  assert.equal(evaluate(parse('https://www.pаypal.com/'), domainResolver).score, 4);
  assert.ok(reasons('https://раураl.com/').has('MIXED_SCRIPTS'));
  assert.ok(!reasons('https://ドメイン名例.jp/').has('MIXED_SCRIPTS'));
  assert.ok(!reasons('https://שלום.co.il/').has('MIXED_SCRIPTS'));
  assert.ok(reasons('https://раураӏ.com/').has('NON_LATIN_LOOKALIKE'));
  assert.ok(reasons('https://xn--ppal-43d.com/').has('PUNYCODE'));
  assert.ok(!reasons('http://[::1]/').has('PUBLIC_IP_HOST'));
  assert.doesNotThrow(() => reasons('https://example.com/%ZZ.exe'));
  for (const url of ['https://www.google.com/', 'https://www.paypal.com/signin', 'https://pineapple.com/', 'https://bit.ly/3abc', 'http://192.168.1.1/']) assert.ok(evaluate(parse(url), domainResolver).score < 3, url);
  for (const url of ['https://paypal.com@evil.example/', 'https://paypal.account-verify.example.com/', 'https://paypal-secure.com/login', 'https://free-app.example/download/app.apk', 'http://45.33.12.7/login']) assert.ok(evaluate(parse(url), domainResolver).score >= 3, url);
  const benign = [
    'https://mail.google.com/mail/u/0/', 'https://www.google.co.il/', 'https://maps.google.de/',
    'https://login.microsoftonline.com/common/oauth2', 'https://accounts.google.com/signin',
    'https://www.bankhapoalim.co.il/', 'https://www.leumi.co.il/', 'https://www.applebees.com/',
    'https://github.com/user/repo', 'https://user.github.io/', 'https://en.wikipedia.org/wiki/Test',
    'https://www.amazon.de/dp/123', 'https://wa.me/972500000000', 'https://store.steampowered.com/',
    'https://www.netflix.com/browse', 'https://שלום.co.il/', 'http://192.168.1.1/',
  ];
  for (const url of benign) assert.ok(evaluate(parse(url), domainResolver).score < 3, url);
  assert.ok(evaluate(parse('https://leumi-update.top/'), domainResolver).score >= 3);
  assert.ok(evaluate(parse('http://3405803781/'), domainResolver).reasons.has('PUBLIC_IP_HOST'));
});

test('Android list key matching covers exact URLs, roots, domains and shared platforms', async () => {
  const { createHash } = await import('node:crypto');
  const hash = key => { const bytes = createHash('sha256').update(key).digest(); let value = bytes.readBigInt64BE(); return value; };
  const values = new Set([
    hash('u:evil-login.example/paypal/signin.php?id=1'),
    hash('u:phish-root.example'),
    hash('u:sites.google.com/view/fake-bank-login'),
    hash('d:bad-domain.example'),
    hash('d:www-listed.example'),
  ]);
  const list = [{ name: 'combined', values }];
  assert.equal((await check('https://evil-login.example/paypal/signin.php?id=1', { hashes: list, reg: psl })).verdict, 'DANGEROUS');
  assert.equal((await check('http://www.evil-login.example/paypal/signin.php?id=1#top', { hashes: list, reg: psl })).verdict, 'DANGEROUS');
  assert.equal((await check('https://evil-login.example/about', { hashes: list, reg: psl })).verdict, 'SAFE');
  assert.equal((await check('https://phish-root.example/any/page?x=1', { hashes: list, reg: psl })).verdict, 'DANGEROUS');
  assert.equal((await check('https://a.b.bad-domain.example/x', { hashes: list, reg: psl })).verdict, 'DANGEROUS');
  assert.equal((await check('https://notbad-domain.example/', { hashes: list, reg: psl })).verdict, 'SAFE');
  assert.equal((await check('https://sites.google.com/view/fake-bank-login', { hashes: list, reg: psl })).verdict, 'DANGEROUS');
  assert.equal((await check('https://sites.google.com/view/my-real-site', { hashes: list, reg: psl })).verdict, 'SAFE');
  assert.equal((await check('https://docs.google.com/document/d/abc', { hashes: list, reg: psl })).verdict, 'SAFE');
  assert.equal((await check('https://google.evil.com/url?q=https://bad-domain.example/', { hashes: list, reg: psl })).finalUrl, 'https://google.evil.com/url?q=https://bad-domain.example/');
});

test('redirector depth and shortener expansion follow Android allowlist rules', async () => {
  let nested = 'https://example.org/';
  for (let index = 0; index < 6; index++) nested = `https://www.google.com/url?q=${encodeURIComponent(nested)}`;
  const limited = await check(nested, { hashes: [], reg: psl, allowHosts: new Set(['google.com']) });
  assert.equal(limited.allowlistEligible, false);
  assert.equal(limited.allowed, false);

  const expanded = await check('https://www.bit.ly/abc', {
    hashes: [],
    reg: psl,
    expand: async () => 'https://bad-domain.example/path',
  });
  assert.equal(expanded.allowlistEligible, false);
  assert.equal(expanded.reasons.includes('URL_SHORTENER'), true);
  const malformed = await check('javascript:alert(1)', { hashes: [] });
  assert.equal(malformed.verdict, 'INVALID');
});

test('continue token is exact, tab-scoped, one-use, and expires', () => {
  const tokens = new NavigationTokenStore(1000);
  tokens.issue(4, 'https://danger.example/path', 10);
  assert.equal(tokens.consume(5, 'https://danger.example/path', 20), false);
  assert.equal(tokens.consume(4, 'https://danger.example/other', 20), false);
  assert.equal(tokens.consume(4, 'https://danger.example/path', 20), true);
  assert.equal(tokens.consume(4, 'https://danger.example/path', 21), false);
  tokens.issue(4, 'https://danger.example/path', 10);
  assert.equal(tokens.consume(4, 'https://danger.example/path', 1011), false);
});

test('verdicts, allowlist precedence, and per-URL allow-once behavior', async () => {
  assert.equal((await check('javascript:alert(1)')).verdict, 'INVALID');
  assert.equal((await check('https://example.org/')).verdict, 'UNCHECKED');
  const target = 'https://paypal-secure-login.xyz/';
  assert.equal((await check(target, { hashes: [], allowOnce: new Set([target]) })).verdict, 'SAFE');
  assert.equal((await check(target, { hashes: [] })).verdict, 'SUSPICIOUS');
  assert.equal((await check('https://www.google.com/url?q=https%3A%2F%2Fpaypal-secure-login.xyz%2F', { hashes: [], allowHosts: new Set(['paypal-secure-login.xyz']), reg: psl })).verdict, 'SAFE');
  assert.equal((await check('https://www.google.com/url?q=https%3A%2F%2Fpaypal-verify.xyz%2F', { hashes: [], allowHosts: new Set(['paypal-secure-login.xyz']), reg: psl })).verdict, 'SUSPICIOUS');
  assert.equal((await check('https://example.org/', { hashes: [], allowHosts: new Set(['example.org']) })).verdict, 'SAFE');
  assert.ok(parse('example.com/path'));
  assert.ok(parse('example.com:8080/path'));
  assert.equal(parse('   '), null);
  const digest = await hash64('d:paypal-secure-login.xyz');
  assert.equal((await check(target, { hashes: [{ name: 'block', values: new Set([digest]) }], allowOnce: new Set([target]) })).verdict, 'DANGEROUS');
});

test('feed compiler supports domains, URLs and CSV; sorted hash search works', async () => {
  for (const [type, text] of [['domains', '0.0.0.0 evil.example\nwww.www-listed.example'], ['urls', '# comment\nhttps://evil.example/path'], ['csv', '"id","url"\n"1","https://evil.example/path"']]) {
    const result = await compileFeed(text, type);
    assert.ok(result.length > 0);
    assert.ok(result.every((value, index) => index === 0 || result[index - 1] <= value));
    assert.deepEqual([...decodeHashes(encodeHashes(result))], result);
  }
  const values = new BigInt64Array([-8n, 0n, 12n]);
  assert.equal(containsSorted(values, 0n), true);
  assert.equal(containsSorted(values, 13n), false);
});

test('locale resolution sets RTL for Hebrew and LTR otherwise', () => {
  assert.deepEqual(resolveLocale('he'), { lang: 'he', dir: 'rtl' });
  assert.deepEqual(resolveLocale('he-IL'), { lang: 'he', dir: 'rtl' });
  assert.deepEqual(resolveLocale('HE'), { lang: 'he', dir: 'rtl' });
  assert.deepEqual(resolveLocale('en'), { lang: 'en', dir: 'ltr' });
  assert.deepEqual(resolveLocale('en-US'), { lang: 'en', dir: 'ltr' });
  assert.deepEqual(resolveLocale(''), { lang: 'en', dir: 'ltr' });
});

test('check reports feed id when present on matched list', async () => {
  const digest = await hash64('d:bad.example');
  const verdict = await check('https://bad.example/login', {
    hashes: [{ id: 'phishing_database', name: 'Phishing.Database', values: new Set([digest]) }],
    reg: psl,
  });
  assert.equal(verdict.verdict, 'DANGEROUS');
  assert.deepEqual(verdict.lists, ['phishing_database']);
});

test('buildFeedStats and formatFeedStatus cover ready, not downloaded, failed and needs key', () => {
  const feeds = [
    { id: 'phishing_database', name: 'Phishing.Database' },
    { id: 'openphish', name: 'OpenPhish' },
    { id: 'urlhaus', name: 'URLhaus' },
  ];
  const msg = key => ({ feedNeedsKey: 'needs key', feedFailed: 'failed', feedNotDownloaded: 'not downloaded yet' }[key] || key);
  const date = ts => `T${ts}`;

  const initial = buildFeedStats(feeds, { phishing_database: { entries: 100, updatedAt: 42, seed: true } }, {});
  assert.deepEqual(initial.map(f => f.status), ['ready', 'not_downloaded', 'needs_key']);
  assert.equal(formatFeedStatus(initial[0], msg, date), 'Phishing.Database: 100 · T42');
  assert.equal(formatFeedStatus(initial[1], msg, date), 'OpenPhish: not downloaded yet');
  assert.equal(formatFeedStatus(initial[2], msg, date), 'URLhaus: needs key');

  const errored = buildFeedStats(feeds, {
    phishing_database: { entries: 100, updatedAt: 42, lastError: 'HTTP 500' },
    openphish: { entries: 0, lastError: 'Failed to fetch' },
  }, { urlhausKey: 'secret' });
  assert.deepEqual(errored.map(f => f.status), ['ready', 'failed', 'not_downloaded']);
  assert.equal(formatFeedStatus(errored[1], msg, date), 'OpenPhish: failed: Failed to fetch');
  assert.equal(formatFeedStatus(errored[2], msg, date), 'URLhaus: not downloaded yet');
});
