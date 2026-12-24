// Real-browser check of the four-step protection: npm run test:extension  (needs Edge or Chrome, port 8000 free)
// Every page is invented and served from this file; no request leaves this PC. The browser's own permission
// question cannot be clicked by a script, so a temporary copy of the extension has the access already granted.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const SHOTS = process.env.ETIS_SHOTS || null;
const work = await mkdtemp(join(tmpdir(), 'etis-ext-'));
const ext = join(work, 'extension');
await cp(fileURLToPath(new URL('../../../browser-extension', import.meta.url)), ext, { recursive: true });
const manifest = JSON.parse(await readFile(join(ext, 'manifest.json'), 'utf8'));
manifest.host_permissions.push(...manifest.optional_host_permissions);
delete manifest.optional_host_permissions;
await writeFile(join(ext, 'manifest.json'), JSON.stringify(manifest));

const DEBUG_PORT = 9333;
const MARK = 'SecretMarker808';
const seen = [];
let delay = 0;
const server = createServer((req, res) => {
  let body = '';
  req.on('data', (part) => { body += part; });
  req.on('end', async () => {
    seen.push(body);
    if (delay) await new Promise((r) => setTimeout(r, delay));
    const ask = JSON.parse(body || '{}');
    const host = new URL(ask.url).hostname.split('.')[0];
    const verdict = { high: 'HIGH', medium: 'MEDIUM', partial: 'INCOMPLETE' }[host] || 'LOW';
    res.writeHead(host === 'broken' ? 503 : 200, { 'content-type': 'application/json', 'access-control-allow-origin': req.headers.origin || '*' });
    res.end(JSON.stringify(host === 'broken' ? { detail: 'service_unavailable' } : {
      schema_version: 'extension-check-v2', request_ref: ask.request_ref, server_instance_id: 'srv_instance_invented_0001',
      verdict, decisive_reason: 'no_warning_signs', supporting_signals: [], unavailable_components: [],
      policy_version: 'decision-v2', url_model_version: null, official_host: host === 'official',
    }));
  });
});
await new Promise((ok, bad) => server.once('error', bad).listen(8000, '127.0.0.1', ok));

const field = (label, attrs) => `<p><label>${label} ${MARK}<br><input ${attrs}></label></p>`;
const PASSWORD = field('Password', 'type=password name=password');
const CARD = field('Card number', 'name=cardNumber inputmode=numeric');
const PIN = field('Card PIN', 'type=password name=pin');
const PAGES = {
  '/login': PASSWORD, '/card': CARD + field('CVV', 'name=cvv'), '/pin': CARD + PIN,
  '/plain': field('Search', 'type=search name=q') + field('Order number', 'name=order'),
  '/hidden': `<div style="display:none">${PASSWORD}</div>`,
  '/late': '<div id=app></div><button id=go>Next</button>',
  '/shadow': '<div id=host></div>',
  '/dialog': `<dialog id=d>${PASSWORD}</dialog>`,
};
const browser = await chromium.launchPersistentContext(join(work, 'profile'), {
  channel: process.env.ETIS_BROWSER || 'msedge', headless: true, viewport: { width: 1000, height: 640 },
  ignoreDefaultArgs: ['--disable-extensions'],
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, `--remote-debugging-port=${DEBUG_PORT}`],
});
let failed = 0;
const step = async (name, run) => {
  try { await run(); console.log('ok   ', name); } catch (error) { failed += 1; console.log('FAIL ', name, '\n', error.message); }
};
try {
  await browser.route(/^https:\/\/[a-z]+\.invented\.example\//, (route) => {
    const { pathname } = new URL(route.request().url());
    return route.fulfill({ contentType: 'text/html; charset=utf-8', body: `<!doctype html><title>${MARK}</title><h1 style="margin-top:220px">Invented page</h1>${PAGES[pathname] || ''}` });
  });
  const worker = browser.serviceWorkers()[0] || await browser.waitForEvent('serviceworker', { timeout: 15000 });
  const storage = () => worker.evaluate(async () => JSON.stringify([await chrome.storage.local.get(null), await chrome.storage.session.get(null)]));
  await worker.evaluate(() => chrome.storage.local.set({
    pairingToken: 'invented_bearer_token_00000001', serverInstanceId: 'srv_instance_invented_0001', language: 'en' }));

  /** The card lives in a closed shadow root, so it is read through the browser's debugger, not the page. */
  async function card(page) {
    const cdp = await browser.newCDPSession(page);
    const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true });
    await cdp.detach();
    const text = (node) => (node.nodeName === 'STYLE' ? '' : (node.nodeValue || '') + [...(node.shadowRoots || []), ...(node.children || [])].map(text).join('|'));
    const find = (node) => (node.attributes?.includes('etis-local-warning-banner-root') ? node
      : [...(node.shadowRoots || []), ...(node.children || [])].map(find).find(Boolean));
    const host = find(root);
    return host ? text(host) : null;
  }
  async function visit(where, { focus = 'input', wait = 700 } = {}) {
    const [host, path] = where.split('/');
    const page = await browser.newPage();
    await page.goto(`https://${host}.invented.example/${path}?a=1#${MARK}`);
    await page.waitForTimeout(400);
    if (focus) await page.focus(focus);
    await page.waitForTimeout(wait);
    return page;
  }
  const expectCard = async (where, pattern, options) => {
    const page = await visit(where, options);
    const text = await card(page);
    if (SHOTS && pattern) await page.screenshot({ path: join(SHOTS, `${where.replace('/', '-')}.png`) });
    await page.close();
    if (pattern) assert.match(text || '', pattern); else assert.equal(text, null);
  };

  await step('nothing runs while the mode is off', async () => {
    await expectCard('high/login', null);
    assert.equal(seen.length, 0);
  });

  // The real popup, opened by the browser and driven through its debugger (as a tab it is refused by design).
  async function openPopup() {
    await worker.evaluate(() => chrome.action.openPopup());
    let target;
    for (let i = 0; i < 40 && !target; i += 1) {
      await new Promise((ok) => setTimeout(ok, 100));
      target = (await (await fetch(`http://127.0.0.1:${DEBUG_PORT}/json`)).json()).find((t) => t.url.endsWith('/popup.html'));
    }
    assert.ok(target, 'popup did not open');
    const socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((ok) => { socket.onopen = ok; });
    let last = 0;
    const send = (method, params = {}) => new Promise((ok, bad) => {
      const id = (last += 1);
      const listen = ({ data }) => {
        const reply = JSON.parse(data);
        if (reply.id !== id) return;
        socket.removeEventListener('message', listen);
        if (reply.result?.exceptionDetails) bad(new Error(JSON.stringify(reply.result.exceptionDetails))); else ok(reply.result);
      };
      socket.addEventListener('message', listen);
      socket.send(JSON.stringify({ id, method, params }));
    });
    const run = async (expression) => (await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true })).result?.value;
    const popup = {
      text: (id) => run(`document.getElementById('${id}').textContent`),
      click: (id) => run(`document.getElementById('${id}').click()`),
      until: async (id, pattern) => {
        for (let i = 0; i < 40; i += 1) {
          if (pattern.test(await popup.text(id) || '')) return;
          await new Promise((ok) => setTimeout(ok, 100));
        }
        assert.match(await popup.text(id), pattern);
      },
      shot: async (name) => {
        if (SHOTS) await writeFile(join(SHOTS, name), Buffer.from((await send('Page.captureScreenshot')).data, 'base64'));
      },
      close: async () => { await run('window.close()').catch(() => {}); socket.close(); },
    };
    await popup.until('auto-status', /./);
    return popup;
  }
  await step('click mode: popup check lists the four steps and arms the page', async () => {
    const page = await visit('low/pin', { focus: null });
    await page.bringToFront();
    const popup = await openPopup();
    assert.match(await popup.text('auto-status'), /^Off/);
    await popup.click('check-btn');
    await popup.until('steps-list', /Before you type/);
    const steps = await popup.text('steps-list');
    assert.match(steps, /Paste the message into ETIS/);
    assert.match(steps, /It asks for: card number, card or wallet PIN/);
    assert.match(steps, /ETIS will warn you when you enter/);
    await popup.shot('popup.png');
    assert.equal(await card(page), null);
    await popup.close();
    await page.focus('input');
    await page.waitForTimeout(200);
    assert.match(await card(page) || '', /asks for your card PIN/);
    await page.close();
  });
  await step('the switch in the popup turns automatic protection on', async () => {
    const page = await visit('low/plain', { focus: null });
    await page.bringToFront();
    const popup = await openPopup();
    await popup.click('auto-btn');
    await popup.until('auto-status', /^On/);
    await popup.shot('popup-automatic.png');
    await popup.close();
    await page.close();
  });

  const before = seen.length;
  await step('pages without a sensitive field send nothing', async () => {
    await expectCard('high/plain', null);
    await expectCard('high/hidden', null, { focus: null });
    assert.equal(seen.length, before);
  });
  await step('HIGH: strong warning', () => expectCard('high/login', /Do not enter your details/));
  await step('MEDIUM: caution', () => expectCard('medium/login', /Check the address before you enter/));
  await step('LOW with card PIN and number: caution', () => expectCard('low/pin', /asks for your card PIN/));
  await step('LOW with card: note', () => expectCard('low/card', /does not know this site/));
  await step('LOW with only a password: popup only', () => expectCard('low/login', null));
  await step('official domain: popup only', () => expectCard('official/pin', null));
  await step('INCOMPLETE: could not check', () => expectCard('partial/login', /could not check this page/));
  await step('server error: could not check', () => expectCard('broken/login', /could not check this page/));
  await step('no warning before the field is entered', () => expectCard('high/login', null, { focus: null }));
  await step('slow answer: "still checking", then the result', async () => {
    delay = 2500;
    const page = await visit('high/login', { wait: 1300 });
    delay = 0;
    assert.match(await card(page) || '', /still checking/);
    await page.waitForTimeout(1800);
    assert.match(await card(page) || '', /Do not enter your details/);
    await page.close();
  });
  await step('a field added later is found', async () => {
    const page = await visit('high/late', { focus: null });
    await page.evaluate((html) => { document.getElementById('app').innerHTML = html; }, PASSWORD);
    await page.waitForTimeout(900);
    await page.focus('input');
    await page.waitForTimeout(200);
    assert.match(await card(page) || '', /Do not enter/);
    await page.close();
  });
  await step('a field inside an open shadow root is found', async () => {
    const page = await visit('high/shadow', { focus: null });
    await page.evaluate((html) => { document.getElementById('host').attachShadow({ mode: 'open' }).innerHTML = html; }, PASSWORD);
    await page.locator('input').focus();
    await page.waitForTimeout(500);
    assert.match(await card(page) || '', /Do not enter/);
    await page.close();
  });
  await step('a changed page address is checked again', async () => {
    const page = await visit('high/login');
    const count = seen.length;
    await page.evaluate(() => { document.activeElement.blur(); history.pushState({}, '', '/next-step'); });
    await page.focus('input');
    await page.waitForTimeout(600);
    assert.equal(seen.length, count + 1);
    assert.match(seen.at(-1), /next-step/);
    assert.match(await card(page) || '', /Do not enter/);
    await page.close();
  });
  await step('the close button removes the warning and it stays away', async () => {
    const page = await visit('high/login');
    const box = await page.evaluate(() => { const r = document.getElementById('etis-local-warning-banner-root').getBoundingClientRect(); return { right: r.right, top: r.top }; });
    await page.mouse.click(box.right - 35, box.top + 28);
    await page.waitForTimeout(100);
    assert.equal(await card(page), null);
    await page.evaluate(() => document.activeElement.blur());
    await page.focus('input');
    await page.waitForTimeout(300);
    assert.equal(await card(page), null);
    await page.close();
  });
  await step('a page script cannot read the pairing token', async () => {
    const page = await visit('low/plain', { focus: null });
    await page.bringToFront();
    const answer = await worker.evaluate(async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const [{ result }] = await chrome.scripting.executeScript({ target: { tabId: tab.id },
        func: () => chrome.storage.local.get(null).then((all) => `read ${Object.keys(all)}`, () => 'refused') });
      return result;
    });
    assert.equal(answer, 'refused');
    await page.close();
  });
  await step('Arabic warning', async () => {
    await worker.evaluate(() => chrome.storage.local.set({ language: 'ar' }));
    await expectCard('high/card', /لا تُدخل بياناتك/);
    await worker.evaluate(() => chrome.storage.local.set({ language: 'en' }));
  });
  await step('typed text, labels, title and fragment never leave the page', async () => {
    const page = await visit('high/login');
    await page.keyboard.type(`typed-${MARK}`);
    await page.waitForTimeout(700);
    await page.close();
    assert.equal(seen.join('').includes(MARK), false);
    const kept = await storage();
    assert.equal(kept.includes(MARK) || kept.includes('invented.example') || kept.includes('HIGH'), false, kept);
  });
  await step('turning it off stops the checks', async () => {
    const page = await visit('low/plain', { focus: null });
    await page.bringToFront();
    const popup = await openPopup();
    await popup.click('auto-btn');
    await new Promise((ok) => setTimeout(ok, 600));
    await popup.close();
    await page.close();
    const count = seen.length;
    await expectCard('high/login', null);
    assert.equal(seen.length, count);
  });
} finally {
  await browser.close();
  server.close();
  await rm(work, { recursive: true, force: true, maxRetries: 5 }).catch(() => {});
}
console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
