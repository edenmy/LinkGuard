import { stripWww } from './canonicalizer.js';

export const WEIGHT = {
  USERINFO_IN_URL: 3,
  PUBLIC_IP_HOST: 3,
  MIXED_SCRIPTS: 3,
  NON_LATIN_LOOKALIKE: 2,
  PUNYCODE: 1,
  BRAND_IMPERSONATION: 3,
  DANGEROUS_DOWNLOAD_APK: 3,
  DANGEROUS_DOWNLOAD: 2,
  DEEP_SUBDOMAINS: 1,
  NON_STANDARD_PORT: 1,
  LONG_HOST: 1,
  ABUSED_TLD: 1,
  PHISHING_KEYWORDS: 1,
  URL_SHORTENER: 1,
};

const BRANDS = {
  paypal: ['paypal.com', 'paypal.me', 'paypalobjects.com'],
  apple: ['apple.com', 'icloud.com', 'apple.co'],
  icloud: ['icloud.com', 'apple.com'],
  microsoft: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com'],
  office365: ['office.com', 'microsoft.com'],
  outlook: ['outlook.com', 'live.com', 'office.com', 'microsoft.com'],
  google: ['google.com', 'google.co.il', 'googleapis.com', 'googleusercontent.com', 'goo.gl'],
  gmail: ['gmail.com', 'google.com'],
  facebook: ['facebook.com', 'fb.com', 'fb.me', 'facebook.net'],
  instagram: ['instagram.com'],
  whatsapp: ['whatsapp.com', 'whatsapp.net', 'wa.me'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazonaws.com', 'amzn.to'],
  netflix: ['netflix.com'],
  binance: ['binance.com'],
  coinbase: ['coinbase.com'],
  metamask: ['metamask.io'],
  leumi: ['leumi.co.il', 'bankleumi.co.il'],
  hapoalim: ['bankhapoalim.co.il'],
  discountbank: ['discountbank.co.il'],
  mizrahi: ['mizrahi-tefahot.co.il'],
  isracard: ['isracard.co.il'],
  paybox: ['payboxapp.com'],
  israelpost: ['israelpost.co.il'],
  dhl: ['dhl.com', 'dhl.co.il', 'dhl.de'],
  fedex: ['fedex.com'],
};

export const SHORTENERS = new Set('bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly shorturl.at tiny.cc rb.gy s.id t.ly lnkd.in bl.ink short.io v.gd qr.co tinyurl.is'.split(' '));
const ABUSED_TLDS = new Set('zip mov top xyz click country gq tk ml cf ga work support rest cam icu buzz monster sbs cfd'.split(' '));
const KEYWORDS = /(login|log-in|signin|sign-in|verify|verification|secure|account|update|wallet|unlock|suspend|confirm)/;
const DANGEROUS_EXTENSIONS = /\.(exe|scr|bat|cmd|msi|jar|vbs|ps1|js|hta|dmg|pkg)$/;

function decodePunycode(input) {
  const base = 36;
  const tmin = 1;
  const tmax = 26;
  const skew = 38;
  const damp = 700;
  let n = 128;
  let index = 0;
  let bias = 72;
  const output = [];
  const delimiter = input.lastIndexOf('-');
  if (delimiter >= 0) {
    for (const char of input.slice(0, delimiter)) output.push(char.codePointAt(0));
    input = input.slice(delimiter + 1);
  }
  const digit = char => char >= 'a' && char <= 'z' ? char.charCodeAt(0) - 97 : char >= 'A' && char <= 'Z' ? char.charCodeAt(0) - 65 : char >= '0' && char <= '9' ? char.charCodeAt(0) - 22 : base;
  const adapt = (delta, points, firstTime) => {
    delta = firstTime ? Math.floor(delta / damp) : Math.floor(delta / 2);
    delta += Math.floor(delta / points);
    let k = 0;
    while (delta > Math.floor(((base - tmin) * tmax) / 2)) {
      delta = Math.floor(delta / (base - tmin));
      k += base;
    }
    return k + Math.floor((base - tmin + 1) * delta / (delta + skew));
  };
  for (let position = 0; position < input.length;) {
    const oldIndex = index;
    let weight = 1;
    for (let k = base;; k += base) {
      if (position >= input.length) return '';
      const value = digit(input[position++]);
      index += value * weight;
      const threshold = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
      if (value < threshold) break;
      weight *= base - threshold;
    }
    bias = adapt(index - oldIndex, output.length + 1, oldIndex === 0);
    n += Math.floor(index / (output.length + 1));
    index %= output.length + 1;
    output.splice(index, 0, n);
    index++;
  }
  return String.fromCodePoint(...output);
}

function scriptOf(character) {
  const scripts = [
    'Adlam', 'Ahom', 'Anatolian_Hieroglyphs', 'Arabic', 'Armenian', 'Avestan', 'Balinese', 'Bamum', 'Bassa_Vah',
    'Batak', 'Bengali', 'Bhaiksuki', 'Bopomofo', 'Brahmi', 'Braille', 'Buginese', 'Buhid', 'Canadian_Aboriginal',
    'Carian', 'Caucasian_Albanian', 'Chakma', 'Cham', 'Cherokee', 'Chorasmian', 'Coptic', 'Cuneiform',
    'Cypriot', 'Cypro_Minoan', 'Cyrillic', 'Deseret', 'Devanagari', 'Dives_Akuru', 'Dogra', 'Duployan',
    'Egyptian_Hieroglyphs', 'Elbasan', 'Elymaic', 'Ethiopic', 'Georgian', 'Glagolitic', 'Gothic', 'Grantha',
    'Greek', 'Gujarati', 'Gunjala_Gondi', 'Gurmukhi', 'Han', 'Hangul', 'Hanifi_Rohingya', 'Hanunoo', 'Hatran',
    'Hebrew', 'Hiragana', 'Imperial_Aramaic', 'Inscriptional_Pahlavi', 'Inscriptional_Parthian',
    'Javanese', 'Kaithi', 'Kannada', 'Katakana', 'Kawi', 'Kayah_Li', 'Kharoshthi', 'Khitan_Small_Script',
    'Khudawadi', 'Lao', 'Latin', 'Lepcha', 'Limbu', 'Linear_A', 'Linear_B', 'Lisu', 'Lycian', 'Lydian',
    'Mahajani', 'Makasar', 'Malayalam', 'Mandaic', 'Manichaean', 'Marchen', 'Masaram_Gondi', 'Medefaidrin',
    'Meetei_Mayek', 'Mende_Kikakui', 'Meroitic_Cursive', 'Meroitic_Hieroglyphs', 'Miao', 'Modi', 'Mongolian',
    'Mro', 'Multani', 'Myanmar', 'Nabataean', 'Nag_Mundari', 'Nandinagari', 'New_Tai_Lue', 'Newa', 'Nko',
    'Nushu', 'Ogham', 'Ol_Chiki', 'Old_Hungarian', 'Old_Italic', 'Old_North_Arabian', 'Old_Permic',
    'Old_Persian', 'Old_Sogdian', 'Old_South_Arabian', 'Old_Turkic', 'Old_Uyghur', 'Oriya', 'Osage',
    'Osmanya', 'Pahawh_Hmong', 'Palmyrene', 'Pau_Cin_Hau', 'Phags_Pa', 'Phoenician', 'Psalter_Pahlavi',
    'Rejang', 'Runic', 'Samaritan', 'Saurashtra', 'Sharada', 'Shavian', 'Siddham', 'SignWriting', 'Sinhala',
    'Sogdian', 'Sora_Sompeng', 'Soyombo', 'Sundanese', 'Syloti_Nagri', 'Syriac', 'Tagalog', 'Tagbanwa',
    'Tai_Le', 'Tai_Tham', 'Tai_Viet', 'Takri', 'Tamil', 'Tangsa', 'Tangut', 'Telugu', 'Thaana', 'Thai',
    'Tibetan', 'Tifinagh', 'Tirhuta', 'Toto', 'Ugaritic', 'Vai', 'Vithkuqi', 'Wancho', 'Warang_Citi', 'Yezidi', 'Yi',
  ];
  for (const script of scripts) {
    try {
      if (new RegExp(`\\p{Script=${script}}`, 'u').test(character)) return script;
    } catch { /* Some older browser engines do not know newer Unicode scripts. */ }
  }
  return null;
}

function isPrivateIp(host) {
  const value = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (value.includes(':')) return value === '::1' || value.startsWith('fe80') || value.startsWith('fc') || value.startsWith('fd');
  const parts = value.split('.').map(Number);
  return parts[0] === 10 || parts[0] === 127 || parts[0] === 192 && parts[1] === 168 || parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31 || parts[0] === 169 && parts[1] === 254;
}

function isIpLiteral(host) {
  return host.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function scriptReasons(labels) {
  let lookalike = false;
  const tld = labels.at(-1);
  const cjkScripts = new Set(['Latin', 'Han', 'Hiragana', 'Katakana']);
  const confusableScripts = new Set(['Cyrillic', 'Greek']);
  const confusableTlds = new Set(['ru', 'ua', 'by', 'bg', 'kz', 'rs', 'mk', 'gr']);
  for (const label of labels.filter(value => value.startsWith('xn--'))) {
    let unicode;
    try { unicode = decodePunycode(label.slice(4)); } catch { continue; }
    const scripts = new Set([...unicode].map(scriptOf).filter(Boolean));
    if (scripts.size > 1 && ![...scripts].every(script => cjkScripts.has(script))) return 'MIXED_SCRIPTS';
    if (scripts.size === 1 && confusableScripts.has([...scripts][0]) && !tld.startsWith('xn--') && !confusableTlds.has(tld)) lookalike = true;
  }
  return lookalike ? 'NON_LATIN_LOOKALIKE' : null;
}

export function evaluate(url, registrable) {
  const reasons = new Set();
  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const ip = isIpLiteral(host);
  if (url.username || url.password) reasons.add('USERINFO_IN_URL');
  if (ip && !isPrivateIp(host)) reasons.add('PUBLIC_IP_HOST');
  if (url.port && url.port !== (url.protocol === 'https:' ? '443' : '80')) reasons.add('NON_STANDARD_PORT');

  // URL.pathname is already encoded, matching Kotlin's encodedPath and never decoding bad escapes.
  const path = url.pathname.toLowerCase();
  if (path.endsWith('.apk')) reasons.add('DANGEROUS_DOWNLOAD_APK');
  else if (DANGEROUS_EXTENSIONS.test(path)) reasons.add('DANGEROUS_DOWNLOAD');

  if (!ip) {
    const labels = host.split('.');
    if (labels.some(label => label.startsWith('xn--'))) {
      reasons.add('PUNYCODE');
      const scriptReason = scriptReasons(labels);
      if (scriptReason) reasons.add(scriptReason);
    }
    const top = registrable(host) || host;
    const subdomain = host.length > top.length ? host.slice(0, -top.length - 1) : '';
    const registrableLabel = top.split('.')[0];
    if (subdomain && subdomain.split('.').length > 3) reasons.add('DEEP_SUBDOMAINS');
    if (host.length > 50) reasons.add('LONG_HOST');
    if (ABUSED_TLDS.has(labels.at(-1))) reasons.add('ABUSED_TLD');
    if (SHORTENERS.has(stripWww(host))) reasons.add('URL_SHORTENER');

    const tokens = new Set(registrableLabel.split(/[-0-9]+/));
    const impersonatesBrand = Object.entries(BRANDS).some(([brand, owners]) => !owners.includes(top) && registrableLabel !== brand && (subdomain.includes(brand) || tokens.has(brand)));
    if (impersonatesBrand) reasons.add('BRAND_IMPERSONATION');
    if (KEYWORDS.test(subdomain) || KEYWORDS.test(registrableLabel)) reasons.add('PHISHING_KEYWORDS');
  }

  return { reasons, score: [...reasons].reduce((score, reason) => score + WEIGHT[reason], 0) };
}
