import { resolveLocale } from '../core/locale.js';

// Apply localized labels and the matching text direction to static extension UI.
document.querySelectorAll('[data-i18n]').forEach(element => {
  element.textContent = chrome.i18n.getMessage(element.dataset.i18n) || element.dataset.i18n;
});

const { lang, dir } = resolveLocale(chrome.i18n.getUILanguage());
document.documentElement.lang = lang;
document.documentElement.dir = dir;
