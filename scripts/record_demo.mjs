// Record the five-minute ETIS walkthrough (docs/demo/DEMO-SCRIPT.md) against the running ETIS DEMO, as video.
//
//   node scripts/record_demo.mjs [--lang en|ar|both] [--base http://127.0.0.1:5180] [--fps 8]
//
// Output: demo-output/etis-demo-<lang>.avi (Motion-JPEG, 1366x768) and a matching .srt, in the ignored
// demo-output/ folder. The caption bar and the "DEMO DATA — INVENTED" badge are drawn by this script only
// (an overlay injected into the page, pointer-events: none); the console itself is unchanged.
// Everything shown is the invented demo database; requests to hosts other than 127.0.0.1 are blocked.
// Before recording, the STIX scene runs data/scripts/export_stix.py against the demo database only, writing
// var/demo/demo-bundle.json.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from './lib/edge-cdp.mjs';
import { MjpegAvi } from './lib/mjpeg-avi.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const arg = (name, fallback) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : fallback; };
const BASE = arg('--base', 'http://127.0.0.1:5180');
const FPS = Number(arg('--fps', '8'));
const LANGS = arg('--lang', 'both') === 'both' ? ['en', 'ar'] : [arg('--lang')];
const OUT = join(ROOT, 'demo-output');
const W = 1366, H = 768;
const locales = Object.fromEntries(['en', 'ar'].map((l) => [l, JSON.parse(readFileSync(
  join(ROOT, `etis-frontend/src/i18n/locales/${l}.json`), 'utf8'))]));
const BADGE = { en: 'DEMO DATA — INVENTED', ar: 'DEMO DATA — INVENTED · بيانات تجريبية مختلَقة' };

// ---------------------------------------------------------------- overlay (caption bar + badge)

const OVERLAY = `(() => {
  const make = () => {
    if (document.getElementById('etis-demo-overlay')) return;
    const root = document.createElement('div');
    root.id = 'etis-demo-overlay';
    root.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;font-family:Segoe UI,Tahoma,Arial,sans-serif';
    root.innerHTML = '<div id="etis-demo-badge" style="position:absolute;top:8px;left:50%;transform:translateX(-50%);background:#b42318;color:#fff;font-weight:700;font-size:14px;letter-spacing:.06em;padding:4px 14px;border-radius:999px;box-shadow:0 2px 8px rgba(0,0,0,.35)"></div>'
      + '<div id="etis-demo-panel" style="display:none;position:absolute;top:130px;left:50%;transform:translateX(-50%);width:min(760px,92vw);background:rgba(10,22,44,.95);color:#fff;border-radius:14px;padding:20px 26px;font-size:17px;line-height:1.5;box-shadow:0 8px 30px rgba(0,0,0,.45)"></div>'
      + '<div id="etis-demo-caption" style="display:none;position:absolute;left:0;right:0;bottom:0;background:rgba(10,22,44,.92);color:#fff;font-size:22px;line-height:1.45;padding:14px 48px 16px;text-align:center"></div>';
    document.documentElement.appendChild(root);
    const s = window.__etisDemoState || {};
    if (s.badge) window.__etisDemo.badge(s.badge);
    if (s.caption) window.__etisDemo.caption(s.caption, s.dir);
  };
  window.__etisDemo = {
    badge(text) { (window.__etisDemoState ||= {}).badge = text; const b = document.getElementById('etis-demo-badge'); if (b) b.textContent = text; },
    caption(text, dir) { Object.assign(window.__etisDemoState ||= {}, { caption: text, dir });
      const c = document.getElementById('etis-demo-caption'); if (!c) return;
      c.textContent = text; c.dir = dir || 'ltr'; c.style.display = text ? 'block' : 'none'; },
    panel(html, dir) { const p = document.getElementById('etis-demo-panel'); if (!p) return;
      p.innerHTML = html || ''; p.dir = dir || 'ltr'; p.style.display = html ? 'block' : 'none'; },
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', make); else make();
})();`;

// ---------------------------------------------------------------- recorder

class Recorder {
  constructor(page, path) { this.page = page; this.path = path; this.cues = []; this.latest = null; }
  async start() {
    this.avi = new MjpegAvi(this.path, { width: W, height: H, fps: FPS });
    this.page.on('Page.screencastFrame', (p) => {
      this.latest = Buffer.from(p.data, 'base64');
      this.page.send('Page.screencastFrameAck', { sessionId: p.sessionId }).catch(() => {});
    });
    await this.page.send('Page.startScreencast', { format: 'jpeg', quality: 72, maxWidth: W, maxHeight: H, everyNthFrame: 1 });
    while (!this.latest) await sleep(50);
    this.t0 = Date.now();
    this.frames = 0;
    this.timer = setInterval(() => {
      const due = Math.floor(((Date.now() - this.t0) / 1000) * FPS);
      while (this.frames < due) { this.avi.addFrame(this.latest); this.frames++; }
    }, 1000 / FPS / 2);
  }
  now() { return (Date.now() - this.t0) / 1000; }
  async stop() {
    clearInterval(this.timer);
    await this.page.send('Page.stopScreencast').catch(() => {});
    const result = this.avi.close();
    this.closeCue();
    const ts = (s) => { const ms = Math.round(s * 1000); const p = (n, l = 2) => String(n).padStart(l, '0');
      return `${p(Math.floor(ms / 3600000))}:${p(Math.floor(ms / 60000) % 60)}:${p(Math.floor(ms / 1000) % 60)},${p(ms % 1000, 3)}`; };
    writeFileSync(this.path.replace(/\.avi$/, '.srt'), this.cues.map((c, i) =>
      `${i + 1}\n${ts(c.start)} --> ${ts(c.end)}\n${c.text}\n`).join('\n'), 'utf8');
    return result;
  }
  closeCue() { const last = this.cues.at(-1); if (last && last.end === null) last.end = this.now(); }
  cue(text) { this.closeCue(); if (text) this.cues.push({ start: this.now(), end: null, text }); }
}

// ---------------------------------------------------------------- walkthrough

const T = (en, ar) => ({ en, ar });
// Spoken pace (~80 words a minute, about five minutes in all) so the captions match the five-minute script in docs/demo/DEMO-SCRIPT.md.
const readSeconds = (text) => Math.max(12, Math.min(22, text.split(/\s+/).length / 1.3));

function stixPanel(lang) {
  const path = join(ROOT, 'var/demo/demo-bundle.json');
  if (!existsSync(path)) return '';
  const bundle = JSON.parse(readFileSync(path, 'utf8'));
  const counts = {};
  for (const o of bundle.objects) counts[o.type] = (counts[o.type] || 0) + 1;
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<tr><td style="padding:2px 18px 2px 0;font-family:Consolas,monospace">${k}</td><td>${v}</td></tr>`).join('');
  const title = lang === 'ar' ? 'حزمة STIX 2.1 من قاعدة البيانات التجريبية' : 'STIX 2.1 bundle from the demo database';
  const note = lang === 'ar'
    ? 'تُكتب القيم القابلة لإعادة النشر فقط. قيم الفحص المجزّأة والقوائم المقيّدة تُعدّ ولا تُكتب. العلامة: TLP:AMBER.'
    : 'Only redistributable values are written. Scan-derived hash-only values and restricted feeds are counted, not exported. Marking: TLP:AMBER.';
  return `<div style="font-size:20px;font-weight:700;margin-bottom:6px">${title}</div>`
    + `<div dir="ltr" style="font-family:Consolas,monospace;font-size:14px;opacity:.85;margin-bottom:10px">python data/scripts/export_stix.py --open --out demo-bundle.json</div>`
    + `<table dir="ltr" style="font-size:16px;margin-bottom:10px">${rows}</table><div style="font-size:15px;opacity:.9">${note}</div>`;
}

function steps(lang) {
  const sms = lang === 'ar'
    ? 'تنبيه من البنك: تم تعليق بطاقتك. أكّد بياناتك الآن عبر الرابط: https://secure-login.bank-alerts.test/account/verify'
    : 'URGENT: your parcel is held. Pay the customs fee now or it will be returned: https://parcel-fees.test/customs/pay';
  return [
    { page: 'scan', say: T('ETIS — a local, defensive system for SMS and URL phishing in Egypt. Every record in this demo is invented.',
      'ETIS نظام دفاعي محلي لكشف التصيّد عبر الرسائل والروابط في مصر. كل البيانات في هذا العرض مختلَقة.') },
    { say: T('The problem: fake bank, parcel and prize messages in Arabic and English push people to type passwords and codes into lookalike links.',
      'المشكلة: رسائل مزيفة باسم البنوك والطرود والجوائز، بالعربية والإنجليزية، تدفع الناس لإدخال كلمات السر والرموز في روابط مقلِّدة.') },
    { say: T('Live scan: paste a message. The link is treated as an inert string — ETIS never opens it.',
      'فحص مباشر: نلصق الرسالة. يُعامَل الرابط كنص خامل، ولا يفتحه ETIS أبدًا.'),
      run: async (page) => {
        await page.clickWhere(`document.querySelector('main textarea:not([aria-hidden])')`, { settle: 200 });
        await page.type(sms, { delay: 28 });
      } },
    { say: T('The verdict comes with its reasons: the link is on the analyst feed, and the text model agrees.',
      'يظهر الحكم مع أسبابه: الرابط موجود في قائمة المحلل، ونموذج النص يؤيد ذلك.'),
      run: async (page) => {
        await page.clickWhere(`document.querySelector('main button[type=submit]')`, { settle: 1500 });
        await smoothScroll(page, 200);
      } },
    { say: T('A bare link works too. This one uses an IP address and an unusual port — a pattern warning, not a list hit.',
      'ويمكن فحص رابط وحده. هذا الرابط يستخدم عنوان IP ومنفذًا غير معتاد: تحذير من النمط، لا من القائمة.'),
      run: async (page) => {
        await smoothScroll(page, -2000);
        await page.clickWhere(`document.querySelector('main textarea:not([aria-hidden])')`, { settle: 100 });
        await page.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
        await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
        await page.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Delete', code: 'Delete', windowsVirtualKeyCode: 46 });
        await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Delete', code: 'Delete', windowsVirtualKeyCode: 46 });
        await page.clickWhere(`document.querySelector('main input[dir=ltr]')`, { settle: 100 });
        await page.type('http://192.0.2.45:8080/login/verify', { delay: 35 });
        await page.clickWhere(`document.querySelector('main button[type=submit]')`, { settle: 1500 });
        await smoothScroll(page, 200);
      } },
    { page: 'incidents', say: T('Findings from every engine are correlated into incidents through shared indicators — never through device names.',
      'تُربط النتائج من كل المحركات في حوادث عبر مؤشرات مشتركة، وليس عبر أسماء الأجهزة.') },
    { say: T('This host incident joins a file-scan hit, an Office-spawned PowerShell and a known-bad address seen from two PCs.',
      'هذه الحادثة تجمع نتيجة فحص ملف، وبرنامج Office شغّل PowerShell، وعنوانًا ضارًا معروفًا ظهر من جهازين.'),
      run: async (page) => {
        await page.clickWhere(`[...document.querySelectorAll('main tbody tr')].find(r => /investigating|قيد التحقيق|التحقيق/.test(r.textContent)) || document.querySelector('main tbody tr')`, { settle: 1200 });
        await smoothScroll(page, 700);
      } },
    { say: T('Each finding keeps its evidence, ATT&CK techniques and a recommended action — still labelled Draft until the team reviews it.',
      'تحتفظ كل نتيجة بأدلتها وتقنيات ATT&CK وإجراء موصى به، يبقى موسومًا «مسودة» حتى يراجعه الفريق.'),
      run: async (page) => { await smoothScroll(page, 700); } },
    { page: 'attack', say: T('MITRE ATT&CK coverage: which techniques the evidence supports, from the pinned local catalogue.',
      'تغطية MITRE ATT&CK: التقنيات التي تدعمها الأدلة، من نسخة محلية مثبّتة من الكتالوج.') },
    { say: T('Open a technique to see the incidents behind it.', 'نفتح تقنية لنرى الحوادث المرتبطة بها.'),
      run: async (page) => {
        await page.clickWhere(`[...document.querySelectorAll('main [aria-pressed]')].find(b => /\\d/.test(b.textContent))`, { settle: 1200 });
        await smoothScroll(page, 600);
      } },
    { page: 'devices', say: T('Devices appear only as server-side pseudonyms. The risk score is a fixed, explainable count — one demo PC per band.',
      'تظهر الأجهزة بأسماء مستعارة من الخادم فقط. درجة المخاطر عدّ ثابت قابل للشرح، وفي العرض جهاز لكل مستوى.') },
    { say: T('Every point is traceable to a finding, its age and the cross-engine bonus. It never changes a verdict.',
      'كل نقطة مرتبطة بنتيجة وعمرها ومكافأة تعدد المحركات. ولا تغيّر الدرجة أي حكم.'),
      run: async (page) => {
        await page.clickWhere(`document.querySelector('main tbody tr')`, { settle: 1200 });
        await smoothScroll(page, 650);
      } },
    { page: 'files', say: T('The file engine reads files in place: hash lists, pinned YARA rules and an optional model. No path or file name is stored.',
      'محرك الملفات يقرأ الملفات في مكانها: قوائم البصمات وقواعد YARA المثبتة ونموذج اختياري. لا يُخزَّن مسار أو اسم ملف.'),
      run: async (page) => {
        await page.clickWhere(`document.querySelector('main tbody tr')`, { settle: 1200 });
        await smoothScroll(page, 650);
      } },
    { page: 'network', say: T('The network engine imports exported Windows logs: blocklisted addresses, beaconing, unusual ports and DNS tunnelling signs.',
      'محرك الشبكة يستورد سجلات ويندوز المصدَّرة: عناوين محظورة، اتصالات دورية، منافذ غير معتادة، وعلامات أنفاق DNS.'),
      run: async (page) => {
        await page.clickWhere(`document.querySelector('main tbody tr')`, { settle: 1200 });
        await smoothScroll(page, 650);
      } },
    { page: 'host', say: T('The host engine reads exported Windows event logs with 14 rules, and says which rules could not run.',
      'محرك الجهاز المضيف يقرأ سجلات أحداث ويندوز المصدَّرة بـ14 قاعدة، ويوضح القواعد التي تعذّر تشغيلها.'),
      run: async (page) => {
        await page.clickWhere(`document.querySelector('main tbody tr')`, { settle: 1200 });
        await smoothScroll(page, 650);
      } },
    { page: 'indicators', say: T('Indicators are always shown de-fanged, and the lookup accepts the de-fanged form.',
      'تُعرض المؤشرات دائمًا بصيغة معطّلة، ويقبل البحث هذه الصيغة.'),
      run: async (page) => {
        const field = `[...document.querySelectorAll('main form input')].find(i => i.type !== 'hidden' && i.getAttribute('aria-hidden') !== 'true' && !i.closest('.MuiSelect-root'))`;
        await page.clickWhere(field, { settle: 100 });
        await page.type('hxxps://parcel-fees[.]test/customs/pay', { delay: 30 });
        await page.clickWhere(`document.querySelector('main form button[type=submit]')`, { settle: 1200 });
        await smoothScroll(page, 300);
      } },
    { say: T('Sharing: one command writes a STIX 2.1 bundle. Only values we may redistribute are exported; the rest are counted.',
      'المشاركة: أمر واحد يكتب حزمة STIX 2.1. تُصدَّر فقط القيم المسموح بإعادة نشرها، ويُعدّ الباقي دون تصديره.'),
      run: async (page) => { await page.eval(`window.__etisDemo.panel(${JSON.stringify(stixPanel(lang))}, '${lang === 'ar' ? 'rtl' : 'ltr'}')`); },
      after: async (page) => { await page.eval(`window.__etisDemo.panel('')`); } },
    { page: 'stats', say: T('Privacy: message text is never stored — only hashes and reason codes. Device and account names become keyed pseudonyms.',
      'الخصوصية: لا يُخزَّن نص الرسائل، بل البصمات ورموز الأسباب فقط. وتتحول أسماء الأجهزة والحسابات إلى أسماء مستعارة بمفتاح.') },
    { say: T('Everything runs on this PC: no link is visited and nothing is sent to an outside analysis service.',
      'كل شيء يعمل على هذا الجهاز: لا يُزار أي رابط ولا يُرسل شيء إلى خدمة تحليل خارجية.') },
    { say: T('Next steps: review the Arabic and English action texts, collect consented real Egyptian SMS for a final test, and pilot the Windows agent.',
      'الخطوات التالية: مراجعة نصوص الإجراءات بالعربية والإنجليزية، وجمع رسائل مصرية حقيقية بموافقة أصحابها لاختبار نهائي، وتجربة وكيل ويندوز.') },
    { say: T('Thank you. ETIS — Egypt-Specific Threat Intelligence System.', 'شكرًا لكم. ETIS — نظام استخبارات التهديدات الخاص بمصر.'), hold: 4 },
  ];
}

async function smoothScroll(page, dy) {
  await page.eval(`window.scrollBy({top: ${dy}, behavior: 'smooth'})`);
  await sleep(900);
}

async function navigate(page, key, lang) {
  const label = locales[lang].nav[key];
  const ok = await page.clickWhere(`[...document.querySelectorAll('header [role=tab]')].find(t => t.textContent.trim() === ${JSON.stringify(label)})`, { settle: 600 });
  if (!ok) await page.goto(`${BASE}/${key}`);
  await page.eval('window.scrollTo(0, 0)');
  await page.idle();
  await sleep(500);
}

function exportBundle() {
  const python = join(ROOT, '.venv/Scripts/python.exe');
  const keys = join(ROOT, 'var/demo/demo.env');
  if (!existsSync(python) || !existsSync(keys)) return;
  const env = { ...process.env, PYTHONUTF8: '1', DATABASE_URL: `sqlite:///${join(ROOT, 'var/demo/etis-demo.db').replaceAll('\\', '/')}` };
  for (const line of readFileSync(keys, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^(ETIS_[A-Z_]+)=(.+)$/);
    if (m) env[m[1]] = m[2];
  }
  // export_stix.py never overwrites; this file is the recorder's own previous output.
  rmSync(join(ROOT, 'var/demo/demo-bundle.json'), { force: true });
  const run = spawnSync(python, ['data/scripts/export_stix.py', '--open', '--out', 'var/demo/demo-bundle.json'],
    { cwd: ROOT, env, encoding: 'utf8' });
  if (run.status !== 0) console.error('STIX export for the demo failed; the STIX scene shows no table.');
}

async function record(lang) {
  const browser = await launch();
  const path = join(OUT, `etis-demo-${lang}.avi`);
  try {
    const page = await browser.newPage({ width: W, height: H });
    await page.addInitScript(`try { localStorage.setItem('etis-console-theme', 'light'); } catch {}`);
    await page.addInitScript(OVERLAY);
    await page.colorScheme('light');
    await page.goto(`${BASE}/scan`);
    if (lang === 'en') {
      await page.clickWhere(`[...document.querySelectorAll('header button')].find(b => b.textContent.trim() === ${JSON.stringify(locales.ar.app.switchLanguage)})`);
    }
    await page.eval(`window.__etisDemo.badge(${JSON.stringify(BADGE[lang])})`);
    const rec = new Recorder(page, path);
    await rec.start();
    for (const step of steps(lang)) {
      if (step.page) await navigate(page, step.page, lang);
      const text = step.say[lang];
      await page.eval(`window.__etisDemo.caption(${JSON.stringify(text)}, '${lang === 'ar' ? 'rtl' : 'ltr'}')`);
      rec.cue(text);
      const began = Date.now();
      if (step.run) await step.run(page);
      const hold = (step.hold ?? readSeconds(text)) * 1000 - (Date.now() - began);
      if (hold > 0) await sleep(hold);
      if (step.after) await step.after(page);
    }
    await page.eval(`window.__etisDemo.caption('')`);
    rec.cue('');
    await sleep(1000);
    const result = await rec.stop();
    return { lang, path, ...result };
  } finally {
    await browser.close();
  }
}

async function main() {
  mkdirSync(OUT, { recursive: true });
  exportBundle();
  const results = [];
  for (const lang of LANGS) results.push(await record(lang));
  for (const r of results) console.log(`${r.lang}: ${r.path} — ${Math.floor(r.seconds / 60)}m ${Math.round(r.seconds % 60)}s, ${r.frames} frames at ${FPS} fps`);
}

main().catch((error) => { console.error(error); process.exit(1); });
