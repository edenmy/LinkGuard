document.querySelectorAll('[data-i18n]').forEach(element => {
  element.textContent = chrome.i18n.getMessage(element.dataset.i18n) || element.dataset.i18n;
});

const keyInput = document.querySelector('#key');
const expansionInput = document.querySelector('#expand');
const status = document.querySelector('#status');

chrome.storage.local.get('settings').then(({ settings = {} }) => {
  keyInput.value = settings.urlhausKey || '';
  expansionInput.checked = Boolean(settings.expandShorteners);
});

document.querySelector('#save').addEventListener('click', async () => {
  const { settings = {} } = await chrome.storage.local.get('settings');
  settings.urlhausKey = keyInput.value.trim();
  settings.expandShorteners = expansionInput.checked;
  await chrome.storage.local.set({ settings });
  status.textContent = chrome.i18n.getMessage('saved');
});
