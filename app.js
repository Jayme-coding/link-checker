'use strict';

const VERDICTS = ['No warning signs found', 'Suspicious', 'Dangerous'];

// Brands often impersonated, with their real domains. Add your own here.
const BRANDS = {
  paypal: ['paypal.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com'],
  google: ['google.com', 'google.com.au'],
  apple: ['apple.com'],
  amazon: ['amazon.com', 'amazon.com.au', 'amazonaws.com'],
  facebook: ['facebook.com'],
  netflix: ['netflix.com'],
  mygov: ['my.gov.au'],
  auspost: ['auspost.com.au'],
  commbank: ['commbank.com.au'],
  linkt: ['linkt.com.au'],
};
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'rebrand.ly', 'cutt.ly'];
const ODD_ENDINGS = ['zip', 'mov', 'top', 'xyz', 'click', 'country', 'gq', 'tk'];
const RUNNABLE = /\.(exe|scr|msi|bat|cmd|ps1|vbs|js|jar|apk|hta|lnk|iso|img|docm|xlsm)$/i;

// The part of a hostname that someone actually registers, e.g. example.com.au
function mainDomain(host) {
  const parts = host.split('.');
  const twoPart = /^(com|net|org|gov|edu|co)\.[a-z]{2}$/.test(parts.slice(-2).join('.'));
  return parts.slice(twoPart ? -3 : -2).join('.');
}

// True if the words differ by at most one added, removed or changed letter
function nearlySame(a, b) {
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  let j = 0;
  while (j < a.length - i && j < b.length - i && a[a.length - 1 - j] === b[b.length - 1 - j]) j++;
  return Math.max(a.length, b.length) - i - j <= 1;
}

function checkLink(input) {
  let text = input.trim();
  if (!/^[a-z][a-z0-9+.-]*:(?!\d)/i.test(text)) text = 'https://' + text;

  let url;
  try { url = new URL(text); } catch { return null; }

  const findings = [];
  const add = (severity, message) => findings.push({ severity, message });

  if (!['http:', 'https:'].includes(url.protocol)) {
    add('high', `This is a "${url.protocol}" link, not a normal web address. It may run code or hide content.`);
    return { shown: url.protocol + '[content hidden]', findings, level: 2 };
  }

  const host = url.hostname.replace(/\.$/, '');
  const domain = mainDomain(host);
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');

  if (url.username || url.password) add('high', `Text before "@" is a disguise. The link really goes to ${host}.`);
  if (url.protocol === 'http:') add('low', 'The connection is not encrypted (http).');
  if (url.port) add('low', `It uses an unusual port (${url.port}).`);
  if (isIp) add('medium', 'It uses a raw IP address instead of a website name.');
  if (host.split('.').some(p => p.startsWith('xn--'))) add('medium', 'The name uses special characters that can imitate normal letters.');
  if (SHORTENERS.includes(domain)) add('medium', 'It is a shortened link, so the real destination is hidden.');
  if (!isIp && ODD_ENDINGS.includes(host.split('.').pop())) add('low', 'The domain ending is one to be careful with.');
  if (!isIp && host.split('.').length > 4) add('low', 'It has many subdomains, which can hide the real domain.');
  if (RUNNABLE.test(url.pathname)) add('medium', 'It points to a file that can run code on your device.');

  if (!isIp) {
    const words = host.split(/[.-]/);
    for (const [brand, real] of Object.entries(BRANDS)) {
      if (real.includes(domain)) continue;
      const fake = words.some(word => {
        const plain = word.replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm');
        return plain === brand || (brand.length >= 6 && plain.includes(brand)) || (brand.length >= 6 && nearlySame(word, brand));
      });
      if (fake) add('high', `It looks like it is imitating "${brand}", but the real domain is ${domain}.`);
    }
  }

  const count = s => findings.filter(f => f.severity === s).length;
  const level = count('high') ? 2 : (count('medium') || count('low') > 1) ? 1 : 0;

  // Hide anything private before the link is shown or sent
  const query = [...url.searchParams.keys()].map(k => `${k}=[hidden]`).join('&');
  const shown = `${url.protocol}//${url.host}${url.pathname}${query ? '?' + query : ''}`;

  return { shown, findings, level };
}

if (typeof document !== 'undefined') {
  const $ = id => document.getElementById(id);

  $('form').addEventListener('submit', event => {
    event.preventDefault();
    const check = checkLink($('link').value);

    const show = (level, summary, advice) => {
      $('result').hidden = false;
      $('result').className = level === null ? '' : `level-${level}`;
      $('verdict').textContent = level === null ? 'Could not read that link' : VERDICTS[level];
      $('summary').textContent = summary;
      $('advice').textContent = advice;
      $('reasons').replaceChildren(...(check?.findings ?? []).map(f => {
        const item = document.createElement('li');
        item.textContent = f.message;
        return item;
      }));
    };

    if (!check) return show(null, 'Check the address and try again.', '');

    const advice = check.level
      ? 'Do not open it. Contact the sender another way to confirm.'
      : 'This does not mean it is safe. Only open it if you expected it and trust the sender.';
    show(check.level, `Checked: ${check.shown}`, advice);
  });
}

if (typeof module !== 'undefined') module.exports = { checkLink };
