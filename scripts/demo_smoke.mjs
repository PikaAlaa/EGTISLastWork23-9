// Smoke test of every console page against the running ETIS DEMO (scripts/Start-ETIS-Demo.ps1).
//
//   node scripts/demo_smoke.mjs [--base http://127.0.0.1:5180] [--out demo-output/smoke] [--headed]
//
// Arabic and English, light and dark, 1366x768 and 390x844. For each page, and for the first detail view
// a page offers, it fails on: console errors or uncaught exceptions, failed or non-2xx API calls, an empty
// state although the demo database has data, missing i18n keys (a raw key, or Arabic fallback text in the
// English UI), and horizontal page overflow. Then it runs two live analyses typed into the scan page: an
// invented Arabic SMS and an invented English URL. All data is invented; requests to any host other than
// 127.0.0.1 are blocked by the driver and only counted. Exit code 0 only when every check passes.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from './lib/edge-cdp.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const arg = (name, fallback) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : fallback;
};
const BASE = arg('--base', 'http://127.0.0.1:5180');
const OUT = join(ROOT, arg('--out', 'demo-output/smoke'));
const HEADED = process.argv.includes('--headed');
const ONLY = arg('--only', '');
// The extension endpoints accept only Host 127.0.0.1:8000 (browser-extension §2.2). When the demo backend had to
// use another port, --backend-not-8000 tolerates exactly that one 403 and reports how often it was seen.
const BACKEND_NOT_8000 = process.argv.includes('--backend-not-8000');
const EXTENSION_STATUS = '/api/extension/v1/status';
let toleratedExtension403 = 0;

const PAGES = ['scan', 'threats', 'stats', 'incidents', 'files', 'network', 'host', 'devices', 'indicators', 'attack', 'gps'];
const LANGS = ['ar', 'en'];
const THEMES = ['light', 'dark'];
const SIZES = [[1366, 768], [390, 844]];
const locales = Object.fromEntries(LANGS.map((l) => [l, JSON.parse(readFileSync(
  join(ROOT, `etis-frontend/src/i18n/locales/${l}.json`), 'utf8'))]));
const TOP_KEYS = Object.keys(locales.en);
const get = (obj, path) => path.split('.').reduce((o, k) => (o == null ? o : o[k]), obj);

// Empty states that must not show on the demo database (list level, and detail level after a click).
const EMPTY = {
  threats: ['threats.noResults'], incidents: ['incidents.noResults'], files: ['files.noScans'],
  network: ['network.noImports'], host: ['host.noImports'], devices: ['devices.empty'], attack: ['attack.noFindings'],
};
const EMPTY_DETAIL = {
  files: ['files.noFindings'], network: ['network.noFindings'], host: ['host.noFindings'], devices: ['devices.noneCounted'],
  incidents: [], attack: [], indicators: [],
};
// How to open the first detail view on each page.
const DETAIL = {
  incidents: `document.querySelector('main tbody tr')`,
  files: `document.querySelector('main tbody tr')`,
  network: `document.querySelector('main tbody tr')`,
  host: `document.querySelector('main tbody tr')`,
  devices: `document.querySelector('main tbody tr')`,
  attack: `[...document.querySelectorAll('main [aria-pressed]')].find(b => /\\d/.test(b.textContent))`,
};

const problems = [];
const record = (where, kind, detail) => problems.push({ ...where, kind, detail: String(detail).slice(0, 300) });

function analyseEvents(page, where) {
  for (const { method, params } of page.events) {
    if (method === 'Runtime.exceptionThrown') {
      record(where, 'uncaught_exception', params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
    } else if (method === 'Runtime.consoleAPICalled' && ['error', 'assert'].includes(params.type)) {
      record(where, 'console_error', params.args.map((a) => a.value ?? a.description ?? '').join(' '));
    } else if (method === 'Log.entryAdded' && params.entry.level === 'error') {
      const url = params.entry.url || '';
      const external = url && !/^https?:\/\/(127\.0\.0\.1|localhost)(:|\/)/.test(url);
      if (BACKEND_NOT_8000 && url.endsWith(EXTENSION_STATUS) && params.entry.text.includes('403')) continue;
      if (!external) record(where, 'console_error', `${params.entry.source}: ${params.entry.text} ${url}`);
    } else if (method === 'Network.responseReceived') {
      const { url, status } = params.response;
      if (BACKEND_NOT_8000 && status === 403 && url.endsWith(EXTENSION_STATUS)) { toleratedExtension403++; continue; }
      if (url.includes('/api/') && (status < 200 || status >= 300)) record(where, 'api_failure', `${status} ${url}`);
    } else if (method === 'Network.loadingFailed' && !params.errorText.startsWith('net::ERR_BLOCKED_BY_CLIENT')
               && !params.canceled) {
      record(where, 'request_failed', `${params.errorText} ${params.type}`);
    }
  }
}

async function domChecks(page, where, lang, emptyKeys) {
  const info = await page.eval(`(() => {
    const doc = document.documentElement;
    const texts = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const el = n.parentElement;
      if (el?.closest('[translate=no]')) continue;  // engine codes and article titles are shown as they are
      if (!el || !el.offsetParent && getComputedStyle(el).position !== 'fixed') continue;
      const t = n.textContent.trim(); if (t) texts.push(t);
    }
    for (const el of document.querySelectorAll('[aria-label],[title],input[placeholder],textarea[placeholder]')) {
      if (el.closest('[translate=no]')) continue;
      for (const a of ['aria-label', 'title', 'placeholder']) { const v = el.getAttribute(a); if (v) texts.push(v.trim()); }
    }
    let widest = null;
    if (doc.scrollWidth > window.innerWidth + 1) {
      for (const el of document.querySelectorAll('body *')) {
        const r = el.getBoundingClientRect();
        if (r.right > window.innerWidth + 1 || r.left < -1) {
          if (!widest || r.width < widest.w) widest = { w: r.width, tag: el.tagName, cls: String(el.className).slice(0, 80),
            text: (el.textContent || '').trim().slice(0, 60) };
        }
      }
    }
    return { texts, scrollWidth: doc.scrollWidth, innerWidth: window.innerWidth, widest, lang: doc.lang, dir: doc.dir };
  })()`);
  if (info.lang !== lang) record(where, 'wrong_language', `html lang=${info.lang}`);
  if (info.scrollWidth > info.innerWidth + 1) {
    record(where, 'horizontal_overflow', `scrollWidth ${info.scrollWidth} > ${info.innerWidth}; ${JSON.stringify(info.widest)}`);
  }
  const keyLike = /^[a-z][A-Za-z0-9]*(\.[A-Za-z0-9_]+)+$/;
  for (const t of info.texts) {
    if (keyLike.test(t) && TOP_KEYS.includes(t.split('.')[0])) record(where, 'missing_i18n_key', t);
  }
  if (lang === 'en') {
    // The language button and the recommended-action "show in Arabic" toggle are meant to be Arabic.
    const arabic = info.texts.filter((t) => /[؀-ۿ]/.test(t) && t !== locales.en.app.switchLanguage
      && t !== locales.en.actions.showArabic);
    for (const t of arabic) record(where, 'arabic_in_english_ui', t);
  }
  for (const key of emptyKeys) {
    const text = get(locales[lang], key);
    if (text && info.texts.some((t) => t.includes(text.slice(0, 40)))) record(where, 'empty_state_with_data', key);
  }
  return info;
}

async function setLanguage(page, lang) {
  const current = await page.eval('document.documentElement.lang');
  if (current === lang) return;
  // The header's language button is labelled with the other language's name (app.switchLanguage).
  const label = JSON.stringify(get(locales[current === 'ar' ? 'ar' : 'en'], 'app.switchLanguage'));
  const clicked = await page.clickWhere(`[...document.querySelectorAll('header button')].find(b => b.textContent.trim() === ${label})`);
  if (!clicked) throw new Error('language toggle not found');
  await sleep(400);
}

async function visit(page, name, lang, theme, [w, h]) {
  const where = { page: name, lang, theme, size: `${w}x${h}` };
  page.clearEvents();
  await page.goto(`${BASE}/${name}`);
  await setLanguage(page, lang);
  await page.idle();
  await sleep(300);
  analyseEvents(page, where);
  await domChecks(page, where, lang, EMPTY[name] || []);
  const shots = [];
  if (w === 1366 || name === 'incidents' || name === 'devices') shots.push(['list', await page.screenshot()]);
  if (DETAIL[name]) {
    page.clearEvents();
    const opened = await page.clickWhere(DETAIL[name], { settle: 800 });
    const detailWhere = { ...where, view: 'detail' };
    if (!opened) record(detailWhere, 'detail_not_found', 'no row or item to open although the demo has data');
    else {
      analyseEvents(page, detailWhere);
      await domChecks(page, detailWhere, lang, EMPTY_DETAIL[name] || []);
      shots.push(['detail', await page.screenshot()]);
    }
  }
  if (name === 'indicators') {
    page.clearEvents();
    await lookupIndicator(page);
    const detailWhere = { ...where, view: 'lookup' };
    analyseEvents(page, detailWhere);
    const found = await page.eval(`document.querySelector('main').innerText`);
    if (!/wallet-refund\[\.\]test/.test(found)) record(detailWhere, 'lookup_no_result', 'de-fanged demo URL not shown');
    await domChecks(page, detailWhere, lang, []);
    shots.push(['lookup', await page.screenshot()]);
  }
  for (const [view, png] of shots) writeFileSync(join(OUT, `${name}-${view}-${lang}-${theme}-${w}.png`), png);
}

async function lookupIndicator(page) {
  // Indicator lookup accepts the de-fanged form (core-v2 §4.3); the invented URL is in the demo feed.
  const field = `[...document.querySelectorAll('main form input:not([type=hidden])')].find(i => !i.closest('[role=combobox]') && i.getAttribute('aria-hidden') !== 'true' && i.type !== 'hidden' && !i.readOnly && i.className.includes('MuiInputBase-input') && !i.closest('.MuiSelect-root'))`;
  await page.clickWhere(field, { settle: 100 });
  await page.type('hxxps://wallet-refund[.]test/claim');
  await page.clickWhere(`document.querySelector('main form button[type=submit]')`, { settle: 1200 });
}

async function liveScan(page, lang, kind) {
  const where = { page: 'scan', lang, theme: 'light', size: '1366x768', view: `live_${kind}` };
  page.clearEvents();
  await page.goto(`${BASE}/scan`);
  await setLanguage(page, lang);
  if (kind === 'arabic_sms') {
    await page.clickWhere(`document.querySelector('main textarea:not([aria-hidden])')`, { settle: 100 });
    await page.type('تنبيه: تم تعليق بطاقتك. أرسل رمز التحقق الآن لإعادة التفعيل: https://card-unlock.test/verify');
  } else {
    await page.clickWhere(`document.querySelector('main input[dir=ltr]')`, { settle: 100 });
    await page.type('https://wallet-refund.test/claim');
  }
  await page.clickWhere(`document.querySelector('main button[type=submit]')`, { settle: 300 });
  for (let i = 0; i < 40; i++) {
    const done = await page.eval(`!!document.querySelector('main [class*=MuiChip]') && !document.querySelector('main button[type=submit][disabled]')`);
    if (done) break;
    await sleep(250);
  }
  await page.idle();
  analyseEvents(page, where);
  await domChecks(page, where, lang, []);
  const analyze = page.events.find((e) => e.method === 'Network.responseReceived' && e.params.response.url.endsWith('/api/analyze'));
  if (!analyze) record(where, 'live_scan_no_request', 'no /api/analyze response');
  const text = await page.eval(`document.querySelector('main').innerText`);
  const verdict = ['HIGH', 'MEDIUM', 'LOW'].find((v) => text.includes(get(locales[lang], `verdict.${v}`) || v)) || 'unknown';
  writeFileSync(join(OUT, `live-${kind}-${lang}.png`), await page.screenshot());
  return verdict;
}

async function main() {
  mkdirSync(OUT, { recursive: true });
  const started = Date.now();
  const browser = await launch({ headless: !HEADED });
  const summary = { base: BASE, visits: 0, live: {}, external_requests_blocked: 0 };
  try {
    for (const theme of THEMES) {
      for (const size of SIZES) {
        const page = await browser.newPage({ width: size[0], height: size[1] });
        await page.addInitScript(`try { localStorage.setItem('etis-console-theme', '${theme}'); } catch {}`);
        await page.colorScheme(theme);
        for (const lang of LANGS) {
          for (const name of PAGES) {
            if (ONLY && name !== ONLY) continue;
            await visit(page, name, lang, theme, size);
            summary.visits++;
            summary.external_requests_blocked += page.blocked.length;
          }
        }
        await page.send('Target.closeTarget', { targetId: page.targetId }).catch(() => {});
      }
    }
    const page = await browser.newPage({ width: 1366, height: 768 });
    await page.addInitScript(`try { localStorage.setItem('etis-console-theme', 'light'); } catch {}`);
    summary.live.arabic_sms = await liveScan(page, 'ar', 'arabic_sms');
    summary.live.english_url = await liveScan(page, 'en', 'english_url');
  } finally {
    await browser.close();
  }
  summary.seconds = Math.round((Date.now() - started) / 1000);
  summary.problems = problems.length;
  if (BACKEND_NOT_8000) summary.tolerated_extension_status_403 = toleratedExtension403;
  const byKind = {};
  for (const p of problems) byKind[p.kind] = (byKind[p.kind] || 0) + 1;
  summary.by_kind = byKind;
  writeFileSync(join(OUT, 'smoke-report.json'), JSON.stringify({ summary, problems }, null, 2));
  console.log(JSON.stringify(summary, null, 2));
  const unique = new Map();
  for (const p of problems) {
    const key = `${p.kind}|${p.page}|${p.view || 'list'}|${p.detail.slice(0, 120)}`;
    if (!unique.has(key)) unique.set(key, { ...p, count: 0 });
    unique.get(key).count++;
  }
  for (const p of unique.values()) {
    console.log(`- ${p.kind} on ${p.page}/${p.view || 'list'} (${p.count}x, e.g. ${p.lang} ${p.theme} ${p.size}): ${p.detail}`);
  }
  process.exit(problems.length ? 1 : 0);
}

main().catch((error) => { console.error(error); process.exit(2); });
