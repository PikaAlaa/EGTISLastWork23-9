// Minimal Chrome DevTools Protocol driver for the installed Microsoft Edge (or Chrome), with no npm packages.
// Used by scripts/demo_smoke.mjs and scripts/record_demo.mjs because Playwright is not installed and the
// demo machine is offline. Node 22's built-in WebSocket and fetch are enough.
//
// Network rule: every request to a host other than 127.0.0.1/localhost is failed by the driver before it
// leaves the browser (Fetch domain), and counted, so a demo run never contacts anything outside this PC.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const CANDIDATES = [
  process.env.ETIS_DEMO_BROWSER,
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
].filter(Boolean);

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

export function findBrowser() {
  const found = CANDIDATES.find((p) => existsSync(p));
  if (!found) throw new Error('No Edge or Chrome found; set ETIS_DEMO_BROWSER to its executable.');
  return found;
}

export async function launch({ headless = true } = {}) {
  const profile = mkdtempSync(join(tmpdir(), 'etis-demo-browser-'));
  const args = [
    `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check',
    '--disable-extensions', '--disable-sync', '--disable-background-networking', '--disable-component-update',
    '--disable-default-apps', '--disable-features=msEdgeSidebarV2,EdgeCollections,msShopping,Translate',
    '--force-device-scale-factor=1', '--hide-scrollbars', '--mute-audio', '--lang=en-US', 'about:blank',
  ];
  if (headless) args.unshift('--headless=new');
  const child = spawn(findBrowser(), args, { stdio: 'ignore' });
  const portFile = join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 200 && !existsSync(portFile); i++) await sleep(100);
  if (!existsSync(portFile)) throw new Error('Browser did not open its DevTools port.');
  let port;
  for (let i = 0; i < 50; i++) {
    port = readFileSync(portFile, 'utf8').split(/\r?\n/)[0];
    if (port) break;
    await sleep(100);
  }
  const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  const browser = new Connection(version.webSocketDebuggerUrl);
  await browser.open();
  return {
    browser, child, pid: child.pid,
    async newPage(opts) { return Page.create(browser, opts); },
    async close() {
      try { await browser.send('Browser.close'); } catch { /* already closed */ }
      await sleep(500);
      try { child.kill(); } catch { /* exited */ }
      for (let i = 0; i < 10; i++) {
        try { rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(300); }
      }
    },
  };
}

class Connection {
  constructor(url) { this.url = url; this.id = 0; this.pending = new Map(); this.listeners = new Set(); }
  open() {
    this.ws = new WebSocket(this.url);
    this.ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message)); else resolve(msg.result);
      } else if (msg.method) {
        for (const fn of this.listeners) fn(msg);
      }
    };
    return new Promise((resolve, reject) => { this.ws.onopen = resolve; this.ws.onerror = reject; });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
}

export class Page {
  static async create(conn, { width = 1366, height = 768 } = {}) {
    const { targetId } = await conn.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await conn.send('Target.attachToTarget', { targetId, flatten: true });
    const page = new Page(conn, sessionId, targetId);
    await page.init(width, height);
    return page;
  }
  constructor(conn, sessionId, targetId) {
    Object.assign(this, { conn, sessionId, targetId });
    this.events = [];
    this.handlers = new Map();
    this.blocked = [];
    conn.on((msg) => {
      if (msg.sessionId !== this.sessionId) return;
      if (msg.method === 'Fetch.requestPaused') return this.onPaused(msg.params);
      this.events.push(msg);
      for (const fn of this.handlers.get(msg.method) || []) fn(msg.params);
    });
  }
  send(method, params) { return this.conn.send(method, params, this.sessionId); }
  on(method, fn) { if (!this.handlers.has(method)) this.handlers.set(method, []); this.handlers.get(method).push(fn); }
  async init(width, height) {
    await this.send('Page.enable');
    await this.send('Runtime.enable');
    await this.send('Log.enable');
    await this.send('Network.enable');
    await this.send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
    await this.viewport(width, height);
  }
  async onPaused({ requestId, request }) {
    let host = '';
    try { host = new URL(request.url).hostname; } catch { /* data: or similar */ }
    const local = request.url.startsWith('data:') || request.url.startsWith('blob:') || LOCAL_HOSTS.has(host)
      || LOCAL_HOSTS.has(`[${host}]`);
    if (local) return this.send('Fetch.continueRequest', { requestId }).catch(() => {});
    this.blocked.push(host);
    return this.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
  }
  async viewport(width, height) {
    this.width = width; this.height = height;
    await this.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  }
  async colorScheme(mode) {
    await this.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: mode }] });
  }
  async addInitScript(source) { await this.send('Page.addScriptToEvaluateOnNewDocument', { source }); }
  async goto(url, { settle = 800 } = {}) {
    const loaded = new Promise((resolve) => this.on('Page.loadEventFired', resolve));
    await this.send('Page.navigate', { url });
    await Promise.race([loaded, sleep(15000)]);
    await this.idle();
    await sleep(settle);
  }
  /** Wait until no request has been in flight for `quiet` ms (or `timeout`). */
  async idle({ quiet = 500, timeout = 15000 } = {}) {
    const inflight = new Set();
    const start = Date.now();
    let last = Date.now();
    const off = [
      ['Network.requestWillBeSent', (p) => { inflight.add(p.requestId); last = Date.now(); }],
      ['Network.loadingFinished', (p) => { inflight.delete(p.requestId); last = Date.now(); }],
      ['Network.loadingFailed', (p) => { inflight.delete(p.requestId); last = Date.now(); }],
    ];
    for (const [m, fn] of off) this.on(m, fn);
    while (Date.now() - start < timeout) {
      if (inflight.size === 0 && Date.now() - last >= quiet) break;
      await sleep(100);
    }
    for (const [m, fn] of off) this.handlers.set(m, (this.handlers.get(m) || []).filter((f) => f !== fn));
  }
  async eval(expression) {
    const result = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(`eval failed: ${result.exceptionDetails.exception?.description || result.exceptionDetails.text}`);
    return result.result.value;
  }
  /** Click the centre of the first element matching a JS expression returning an Element. */
  async clickWhere(elementExpression, { settle = 600 } = {}) {
    const box = await this.eval(`(() => { const el = (${elementExpression}); if (!el) return null;
      el.scrollIntoView({block: 'center', inline: 'center'}); const r = el.getBoundingClientRect();
      return {x: r.left + r.width / 2, y: r.top + r.height / 2}; })()`);
    if (!box) return false;
    await this.mouseClick(box.x, box.y);
    await this.idle({ quiet: 300 });
    await sleep(settle);
    return true;
  }
  async mouseClick(x, y) {
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) {
      await this.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: type === 'mouseMoved' ? 0 : 1 });
    }
  }
  async type(text, { delay = 0 } = {}) {
    if (!delay) return this.send('Input.insertText', { text });
    for (const ch of text) { await this.send('Input.insertText', { text: ch }); await sleep(delay); }
  }
  async screenshot() {
    const { data } = await this.send('Page.captureScreenshot', { format: 'png' });
    return Buffer.from(data, 'base64');
  }
  clearEvents() { this.events = []; this.blocked = []; }
}
