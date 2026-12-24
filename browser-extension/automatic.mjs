/**
 * Automatic protection (docs/design/phishing-four-steps-v1.md, sections 2, 6 and 7).
 * Off by default. Active only while the user's switch is on AND the browser still grants site access.
 */
import { CHECK_ENDPOINT, CHECK_SCHEMA_VERSION, prepareTabUrlForCheck, sendLocalRequest, validateCheckResponse } from './protocol.mjs';

export const SITE_ACCESS = Object.freeze({ origins: Object.freeze(['http://*/*', 'https://*/*']) });
export const SCRIPT_ID = 'etis-automatic-protection';
export const MAX_WAITING = 20;

/** Local names and private addresses are never checked automatically (section 6). */
export function isLocalAddress(url) {
  let host;
  try {
    host = new URL(url).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return true;
  }
  if (host.startsWith('[')) return /^\[(::1?\]|::ffff:|f[cd]|fe[89ab])/.test(host);
  const v4 = host.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168);
  }
  return !host.includes('.') || /\.(localhost|local|internal|home\.arpa)$/.test(host);
}

/** Only the top page of an ordinary tab may ask, and only with this one fixed message. */
export function isTrustedPageSender(message, sender, runtimeId) {
  return Boolean(message) && Object.keys(message).length === 1 && message.action === 'PAGE_HAS_SENSITIVE_FIELD'
    && Boolean(sender) && sender.id === runtimeId && sender.frameId === 0
    && Boolean(sender.tab) && Number.isInteger(sender.tab.id) && sender.tab.incognito !== true
    && (sender.documentLifecycle === undefined || sender.documentLifecycle === 'active');
}

/** Keeps the switch, the browser's permission and the registered page script in step. */
export class AutomaticProtection {
  constructor({ settingsStore, permissions, scripting, session }) {
    this._store = settingsStore;
    this._permissions = permissions;
    this._scripting = scripting;
    this._session = session;
    this._queue = Promise.resolve();
  }

  _serial(task) {
    const run = this._queue.then(task);
    this._queue = run.catch(() => {});
    return run;
  }

  async _paused() {
    return (await this._session.get('automaticPaused')).automaticPaused === true;
  }

  async state() {
    const wanted = (await this._store.readSettings()).automaticProtection === true;
    const enabled = wanted && await this._permissions.contains({ origins: [...SITE_ACCESS.origins] });
    return { enabled, paused: enabled && await this._paused() };
  }

  sync() {
    return this._serial(async () => {
      const state = await this.state();
      const registered = (await this._scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] })).length > 0;
      const needed = state.enabled && !state.paused;
      if (needed && !registered) {
        await this._scripting.registerContentScripts([{
          id: SCRIPT_ID,
          matches: [...SITE_ACCESS.origins],
          excludeMatches: ['*://localhost/*', '*://127.0.0.1/*'],
          js: ['page_guard.js', 'page_guard_auto.js'],
          runAt: 'document_idle',
          allFrames: false,
          persistAcrossSessions: true,
        }]);
      } else if (!needed && registered) {
        await this._scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
      }
      return state;
    });
  }

  async setEnabled(enabled) {
    await this._store.writeSettings({ automaticProtection: enabled === true });
    await this._session.remove('automaticPaused');
    const state = await this.sync();
    if (enabled !== true) {
      // Give the site access back; the required 127.0.0.1 access is separate and stays.
      await this._permissions.remove({ origins: [...SITE_ACCESS.origins] }).catch(() => false);
    }
    return state;
  }

  async setPaused(paused) {
    if (paused === true) await this._session.set({ automaticPaused: true });
    else await this._session.remove('automaticPaused');
    return this.sync();
  }

  /** The user took site access back in the browser's own settings. */
  async accessRemoved() {
    if (!await this._permissions.contains({ origins: [...SITE_ACCESS.origins] })) {
      await this._store.writeSettings({ automaticProtection: false });
    }
    return this.sync();
  }
}

/** One check at a time, so the popup always keeps a free place on the local server. */
export class CheckQueue {
  constructor() {
    this._last = Promise.resolve();
    this._waiting = 0;
  }

  run(task) {
    if (this._waiting >= MAX_WAITING) return Promise.resolve(null);
    this._waiting += 1;
    const run = this._last.then(task).finally(() => { this._waiting -= 1; });
    this._last = run.catch(() => {});
    return run;
  }
}

/** Answers a page script. Returns only a state, the verdict, whether the domain is official, and the language. */
export async function handlePageMessage(message, sender, { runtimeId, settingsStore, automatic, queue, fetchImpl, nonceFn }) {
  if (!isTrustedPageSender(message, sender, runtimeId)) return { state: 'off' };
  const mode = await automatic.state();
  if (!mode.enabled || mode.paused) return { state: 'off' };
  // The address comes from the browser, never from the message.
  const prepared = prepareTabUrlForCheck(sender.tab.url || sender.url);
  if (prepared.ok && isLocalAddress(prepared.cleanUrl)) return { state: 'off' };
  const { language } = await settingsStore.readSettings();
  const unavailable = { state: 'unavailable', language };
  if (!prepared.ok) return unavailable;
  const reply = await queue.run(async () => {
    const settings = await settingsStore.readSettings();
    if (!settings.pairingToken || !settings.serverInstanceId) return null;
    const nonce = nonceFn();
    const response = await sendLocalRequest(
      CHECK_ENDPOINT,
      { schema_version: CHECK_SCHEMA_VERSION, url: prepared.cleanUrl, request_ref: nonce },
      { token: settings.pairingToken, fetchImpl },
    );
    const checked = response.ok
      ? validateCheckResponse(response.payload, nonce, settings.serverInstanceId)
      : { ok: false, error: response.error };
    if (['pairing_invalid', 'pairing_required', 'server_instance_mismatch'].includes(checked.error)) {
      await settingsStore.clearPairing();
    }
    return checked.ok ? checked.result : null;
  }).catch(() => null);
  if (!reply) return unavailable;
  return { state: 'result', verdict: reply.verdict, official: reply.officialHost, language };
}
