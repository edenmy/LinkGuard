/** Resolve HTML lang and dir attributes from the extension UI language. */
export function resolveLocale(uiLanguage = '') {
  const isHebrew = String(uiLanguage).toLowerCase().startsWith('he');
  return { lang: isHebrew ? 'he' : 'en', dir: isHebrew ? 'rtl' : 'ltr' };
}
