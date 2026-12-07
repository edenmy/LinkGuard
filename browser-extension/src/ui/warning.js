import { resolveLocale } from '../core/locale.js';

const knownReasons = new Set(['USERINFO_IN_URL', 'PUBLIC_IP_HOST', 'MIXED_SCRIPTS', 'NON_LATIN_LOOKALIKE', 'PUNYCODE', 'BRAND_IMPERSONATION', 'DANGEROUS_DOWNLOAD_APK', 'DANGEROUS_DOWNLOAD', 'DEEP_SUBDOMAINS', 'NON_STANDARD_PORT', 'LONG_HOST', 'ABUSED_TLD', 'PHISHING_KEYWORDS', 'URL_SHORTENER']);
const query = new URLSearchParams(location.search);
const url = query.get('url') || '';
const tabId = Number(query.get('tab'));
const dangerous = query.get('verdict') === 'DANGEROUS';
const reasons = (query.get('reasons') || '').split(',').filter(reason => knownReasons.has(reason));
const lists = (query.get('lists') || '').split(',').filter(id => ['phishing_database', 'openphish', 'urlhaus'].includes(id));

const { lang, dir } = resolveLocale(chrome.i18n.getUILanguage());
document.documentElement.lang = lang;
document.documentElement.dir = dir;
document.querySelector('.warning').classList.toggle('danger', dangerous);
document.querySelector('.warning').classList.toggle('suspicious', !dangerous);
document.querySelector('#title').textContent = chrome.i18n.getMessage(dangerous ? 'dangerTitle' : 'suspiciousTitle');
document.querySelector('#url').textContent = url;
const reasonList = document.querySelector('#reasons');
for (const listId of lists) {
  const item = document.createElement('li');
  item.className = 'matched-list';
  item.textContent = `${chrome.i18n.getMessage('matchedList')}: ${chrome.i18n.getMessage(`list_${listId}`) || listId}`;
  reasonList.append(item);
}
for (const reason of reasons) {
  const item = document.createElement('li');
  item.textContent = chrome.i18n.getMessage(`reason_${reason}`) || reason;
  reasonList.append(item);
}

document.querySelector('#back').addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ action: 'back', tabId });
});
document.querySelector('#continue').addEventListener('click', async () => {
  if (!Number.isInteger(tabId) || tabId < 0 || !url) return;
  await chrome.runtime.sendMessage({ action: 'continue', tabId, url });
});
