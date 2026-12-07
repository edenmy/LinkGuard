import { formatFeedStatus } from '../core/lists.js';

const message = key => chrome.i18n.getMessage(key) || key;
const element = selector => document.querySelector(selector);

async function load() {
  const state = await chrome.runtime.sendMessage({ action: 'stats' });
  element('#enabled').checked = state.settings.enabled !== false;
  element('#toggleLabel').textContent = message('protection');
  element('#count').textContent = state.counters.total || 0;
  element('#danger').textContent = state.counters.dangerous || 0;
  element('#suspicious').textContent = state.counters.suspicious || 0;
  const list = element('#feeds');
  list.replaceChildren();
  for (const feed of state.lists) {
    const item = document.createElement('li');
    item.textContent = formatFeedStatus(feed, message);
    list.append(item);
  }
}

element('#enabled').addEventListener('change', async event => {
  const { settings = {} } = await chrome.storage.local.get('settings');
  settings.enabled = event.target.checked;
  await chrome.storage.local.set({ settings });
});
element('#refresh').addEventListener('click', async () => {
  const button = element('#refresh');
  button.disabled = true;
  try {
    await chrome.runtime.sendMessage({ action: 'refresh' });
    await load();
  } finally {
    button.disabled = false;
  }
});
element('#options').addEventListener('click', () => chrome.runtime.openOptionsPage());
load();
