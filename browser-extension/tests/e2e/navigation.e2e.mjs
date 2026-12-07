// Run manually from an environment with Playwright installed; this is intentionally
// not named *.test.mjs so node --test does not launch a browser.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';

function loadPlaywright() {
  const candidates = [];
  if (process.env.PLAYWRIGHT_DIR) {
    const dir = resolve(process.env.PLAYWRIGHT_DIR);
    candidates.push(() => createRequire(join(dir, 'package.json'))('playwright'));
    candidates.push(() => createRequire(import.meta.url)(dir));
  }
  candidates.push(() => createRequire(join(process.cwd(), 'package.json'))('playwright'));
  candidates.push(() => createRequire(import.meta.url)('playwright'));
  for (const load of candidates) {
    try { return load(); } catch {}
  }
  throw new Error('Could not resolve playwright; run from a directory with playwright installed or set PLAYWRIGHT_DIR');
}

const { chromium } = loadPlaywright();

const extensionPath = process.argv[2];
assert.ok(extensionPath, 'pass the absolute browser-extension directory');
const shotsDir = process.env.SHOTS_DIR
  || (existsSync(resolve(extensionPath, '..', '.delegate-logs')) ? resolve(extensionPath, '..', '.delegate-logs', 'shots') : null);
if (shotsDir) mkdirSync(shotsDir, { recursive: true });

const context = await chromium.launchPersistentContext('', {
  channel: 'chromium',
  headless: true,
  args: ['--lang=he', `--disable-extensions-except=${extensionPath}`, `--load-extension=${extensionPath}`],
});
try {
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  await new Promise(resolve => setTimeout(resolve, 2500));
  const page = await context.newPage();
  // Fulfill page HTTP(S) requests after webNavigation.onBeforeNavigate inspects them,
  // so dead/unroutable targets and offline environments still test Continue and Go back.
  await page.route(/^https?:/, route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    body: '<!doctype html><title>Test Target</title><a id="danger" href="https://0532816450.mexigas.com.mx/login">Danger</a>',
  }));
  const isWarningUrl = () => page.url().startsWith('chrome-extension://') && new URL(page.url()).pathname.endsWith('/warning.html');
  const warning = async url => {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 12000 }).catch(() => {});
    await page.waitForTimeout(1200);
    return isWarningUrl();
  };

  assert.equal(await warning('https://0532816450.mexigas.com.mx/login'), true, 'seed list hit should warn');
  const isHebrew = (await page.evaluate(() => chrome.i18n.getUILanguage())).toLowerCase().startsWith('he');
  assert.equal(await page.locator('#title').innerText(), isHebrew ? 'הקישור המסוכן נחסם' : 'Dangerous link blocked');
  assert.equal(await page.locator('html').getAttribute('dir'), isHebrew ? 'rtl' : 'ltr');
  const dangerReasons = await page.locator('#reasons').innerText();
  assert.ok(dangerReasons.includes('Phishing.Database'), `expected Phishing.Database in #reasons, got: ${dangerReasons}`);
  const dangerShieldFill = await page.locator('.warning .shield-fill').evaluate(el => getComputedStyle(el).fill);
  assert.equal(dangerShieldFill, 'rgb(198, 55, 55)', 'dangerous warning shield must be red');
  if (shotsDir) await page.screenshot({ path: join(shotsDir, 'dangerous.png') });

  let savedSuspiciousShot = false;
  for (const url of ['http://3405803781/', 'https://xn--pypal-4ve.com/signin']) {
    assert.equal(await warning(url), true, `heuristic warning for ${url}`);
    assert.equal(await page.locator('.warning').evaluate(el => el.classList.contains('suspicious')), true);
    const suspiciousShieldFill = await page.locator('.warning .shield-fill').evaluate(el => getComputedStyle(el).fill);
    assert.equal(suspiciousShieldFill, 'rgb(217, 137, 25)', 'suspicious warning shield must be amber');
    const reasonsText = await page.locator('#reasons').innerText();
    assert.ok(reasonsText.trim().length > 0, `expected heuristic reasons for ${url}`);
    if (shotsDir && !savedSuspiciousShot) {
      await page.screenshot({ path: join(shotsDir, 'suspicious.png') });
      savedSuspiciousShot = true;
    }
  }
  for (const url of ['https://example.com/', 'https://www.google.com/']) {
    assert.equal(await warning(url), false, `safe site should load: ${url}`);
  }

  await page.goto('https://example.com/', { waitUntil: 'domcontentloaded', timeout: 12000 });
  await page.locator('#danger').click();
  await page.waitForURL(url => url.protocol === 'chrome-extension:' && url.pathname.endsWith('/warning.html'), { timeout: 8000 });
  await page.locator('#continue').click();
  await page.waitForURL('https://0532816450.mexigas.com.mx/login', { timeout: 10000 });
  assert.equal(page.url(), 'https://0532816450.mexigas.com.mx/login', 'continue must open the exact URL');
  await page.waitForTimeout(800);
  assert.equal(page.url().startsWith('chrome-extension://'), false, 'continued navigation must not be re-blocked');

  await page.goto('https://example.com/', { waitUntil: 'domcontentloaded', timeout: 12000 });
  await page.locator('#danger').click();
  await page.waitForURL(url => url.protocol === 'chrome-extension:' && url.pathname.endsWith('/warning.html'), { timeout: 8000 });
  await page.locator('#back').click();
  await page.waitForURL('https://example.com/', { timeout: 8000 });

  const extensionId = new URL(worker.url()).host;
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  const feedDeadline = Date.now() + 30000;
  let listMeta;
  let statsLastError;
  while (Date.now() < feedDeadline) {
    const stats = await popup.evaluate(async () => {
      try {
        return { value: await chrome.runtime.sendMessage({ action: 'stats' }), lastError: chrome.runtime.lastError?.message || null };
      } catch (error) {
        return { value: null, lastError: error.message };
      }
    });
    statsLastError = stats.lastError;
    if (!statsLastError && stats.value?.lists) {
      listMeta = Object.fromEntries(stats.value.lists.map(item => [item.id, item]));
      if (listMeta.openphish?.entries > 20) break;
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  assert.equal(statsLastError, null, `stats message should have no runtime.lastError: ${statsLastError}`);
  assert.ok(listMeta?.openphish?.entries > 20, `OpenPhish should download more than 20 entries within 30s; got ${listMeta?.openphish?.entries ?? 'no stats'}`);

  await popup.waitForFunction(() => {
    const feeds = document.querySelector('#feeds')?.textContent || '';
    return Number(document.querySelector('#count')?.textContent) >= 4
      && feeds.includes('Phishing.Database')
      && feeds.includes('OpenPhish')
      && feeds.includes('URLhaus');
  });
  assert.ok(Number(await popup.locator('#danger').innerText()) >= 2);
  assert.ok(Number(await popup.locator('#suspicious').innerText()) >= 2);
  const feedsText = await popup.locator('#feeds').innerText();
  assert.match(feedsText, /Phishing\.Database:\s*[1-9][\d,]*/);
  assert.match(feedsText, /OpenPhish:\s*(?:[1-9][\d,]*|failed:|not downloaded yet|נכשל:|טרם הורד)/);
  assert.match(feedsText, /URLhaus:\s*(?:needs key|נדרש מפתח)/);
  if (shotsDir) await popup.screenshot({ path: join(shotsDir, 'popup.png') });
  console.log('navigation e2e: passed');
} finally {
  await context.close();
}
