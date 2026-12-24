/**
 * Trusted popup UI controller for ETIS browser extension v1
 * (design docs/design/browser-extension-v1.md §2, §2.2, §2.4, §6, §7, §9 steps 4 & 6).
 *
 * Retains only the currently displayed check result in memory while open, then clears
 * all state on close. Never reads clipboard programmatically, never reads page content itself,
 * never schedules background polling, and never persists URLs, hashes or verdicts.
 */
import { SITE_ACCESS } from './automatic.mjs';
import { POPUP_I18N, buildPopupViewModel } from './i18n.mjs';

let currentLang = 'ar';
let currentTransientResult = null;
let automatic = { enabled: false, paused: false };
let automaticNote = null;

function clearTransientState() {
  currentTransientResult = null;
  const secretInput = document.getElementById('pair-secret-input');
  if (secretInput) secretInput.value = '';
  const resultPanel = document.getElementById('result-panel');
  if (resultPanel) resultPanel.hidden = true;
}

function applyLanguage(lang) {
  currentLang = POPUP_I18N[lang] ? lang : 'ar';
  const copy = POPUP_I18N[currentLang];
  document.documentElement.lang = currentLang;
  document.documentElement.dir = copy.dir;
  document.getElementById('app-title').textContent = copy.appTitle;
  document.getElementById('lang-toggle').textContent = copy.toggleBtn;
  document.getElementById('pair-notice').textContent = copy.pairNotice;
  document.getElementById('ext-id-label').textContent = copy.extIdLabel;
  document.getElementById('pair-secret-label').textContent = copy.pairSecretLabel;
  document.getElementById('pair-btn').textContent = copy.pairBtn;
  document.getElementById('check-btn').textContent = copy.checkBtn;
  document.getElementById('retry-btn').textContent = copy.retryBtn;
  document.getElementById('unpair-btn').textContent = copy.unpairBtn;
  document.getElementById('unavailable-heading').textContent = copy.unavailableHeading;
  document.getElementById('trusted-ui-note').textContent = copy.trustedNote;
  renderAutomatic();
  if (currentTransientResult) {
    renderTransientResult(currentTransientResult);
  }
}

function renderAutomatic() {
  const copy = POPUP_I18N[currentLang];
  const { enabled, paused } = automatic;
  const status = enabled ? (paused ? copy.autoPaused : copy.autoOn) : copy.autoOff;
  document.getElementById('auto-heading').textContent = copy.autoHeading;
  document.getElementById('auto-status').textContent = automaticNote ? `${status} ${copy[automaticNote]}` : status;
  const explain = document.getElementById('auto-explain');
  explain.textContent = copy.autoExplain;
  explain.hidden = enabled;
  document.getElementById('auto-btn').textContent = enabled ? copy.autoTurnOff : copy.autoTurnOn;
  const pause = document.getElementById('auto-pause-btn');
  pause.hidden = !enabled;
  pause.textContent = paused ? copy.autoResume : copy.autoPause;
}

async function changeAutomatic(action, value, note = null) {
  const resp = await globalThis.chrome.runtime.sendMessage({ action, value });
  if (resp?.automatic) automatic = resp.automatic;
  automaticNote = note;
  renderAutomatic();
}

async function toggleAutomatic() {
  if (automatic.enabled) {
    await changeAutomatic('SET_AUTOMATIC', false, 'autoReload');
    return;
  }
  // Ask first, while the click still counts. The browser may close this popup for its question, so the
  // background is told now and turns the mode on by itself once access is allowed.
  const answer = globalThis.chrome.permissions.request({ origins: [...SITE_ACCESS.origins] });
  const told = globalThis.chrome.runtime.sendMessage({ action: 'SET_AUTOMATIC', value: true });
  const granted = await answer.catch(() => false);
  await told;
  await changeAutomatic('SET_AUTOMATIC', granted, granted ? 'autoReload' : 'autoDenied');
}

function renderTransientResult(state) {
  currentTransientResult = state;
  const vm = buildPopupViewModel(state, currentLang);
  const panel = document.getElementById('result-panel');
  const badge = document.getElementById('verdict-badge');
  const summary = document.getElementById('verdict-summary');
  const list = document.getElementById('reasons-list');
  const unavailSection = document.getElementById('unavailable-section');
  const unavailList = document.getElementById('unavailable-list');
  const retryBtn = document.getElementById('retry-btn');
  const coverage = document.getElementById('coverage-note');

  panel.hidden = false;
  badge.className = `verdict-badge verdict-${vm.displayState}`;
  badge.textContent = vm.badgeText;
  summary.textContent = vm.summaryText;

  list.replaceChildren();
  for (const text of vm.detailItems) {
    const li = document.createElement('li');
    li.textContent = text;
    list.appendChild(li);
  }

  document.getElementById('steps-heading').textContent = vm.stepsHeading;
  document.getElementById('steps-list').replaceChildren(...vm.stepRows.flatMap((row) => {
    const label = document.createElement('dt');
    label.textContent = row.label;
    const value = document.createElement('dd');
    value.textContent = row.value;
    return [label, value];
  }));

  unavailList.replaceChildren();
  if (vm.unavailableItems.length > 0) {
    unavailSection.hidden = false;
    for (const text of vm.unavailableItems) {
      const li = document.createElement('li');
      li.textContent = text;
      unavailList.appendChild(li);
    }
  } else {
    unavailSection.hidden = true;
  }

  retryBtn.hidden = !vm.showRetry;

  if (vm.bannerUnavailableNote) {
    coverage.hidden = false;
    coverage.textContent = vm.bannerUnavailableNote;
  } else {
    coverage.hidden = true;
    coverage.textContent = '';
  }
}

async function refreshPopupState() {
  const extIdInput = document.getElementById('ext-id-display');
  if (extIdInput && globalThis.chrome?.runtime?.id) {
    extIdInput.value = globalThis.chrome.runtime.id;
  }
  const resp = await globalThis.chrome.runtime.sendMessage({ action: 'GET_STATE' });
  automatic = resp?.automatic || automatic;
  applyLanguage(resp?.language || 'ar');
  const paired = Boolean(resp?.paired);
  document.getElementById('unpaired-panel').hidden = paired;
  document.getElementById('paired-panel').hidden = !paired;
  // Stays visible while on, so it can always be turned off.
  document.getElementById('auto-panel').hidden = !paired && !automatic.enabled;
}

async function runUserTriggeredCheck() {
  const resp = await globalThis.chrome.runtime.sendMessage({ action: 'CHECK_ACTIVE_TAB' });
  renderTransientResult(resp || { ok: false, error: 'service_unavailable' });
  if (resp && (resp.error === 'pairing_required' || resp.error === 'pairing_invalid' || resp.error === 'server_instance_mismatch')) {
    await refreshPopupState();
  }
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', () => {
    refreshPopupState().catch(() => {
      renderTransientResult({ ok: false, error: 'service_unavailable' });
    });

    document.getElementById('lang-toggle').addEventListener('click', async () => {
      const nextLang = currentLang === 'ar' ? 'en' : 'ar';
      await globalThis.chrome.runtime.sendMessage({ action: 'SET_LANGUAGE', language: nextLang });
      applyLanguage(nextLang);
    });

    document.getElementById('pair-btn').addEventListener('click', async () => {
      const secretInput = document.getElementById('pair-secret-input');
      const secret = (secretInput.value || '').trim();
      secretInput.value = '';
      if (!secret) {
        renderTransientResult({ ok: false, error: 'pairing_invalid' });
        return;
      }
      const resp = await globalThis.chrome.runtime.sendMessage({ action: 'PAIR', pairingSecret: secret });
      if (resp?.ok) {
        clearTransientState();
        await refreshPopupState();
      } else {
        renderTransientResult({ ok: false, error: resp?.error || 'pairing_invalid' });
      }
    });

    document.getElementById('check-btn').addEventListener('click', () => {
      void runUserTriggeredCheck();
    });

    document.getElementById('retry-btn').addEventListener('click', () => {
      void runUserTriggeredCheck();
    });

    document.getElementById('auto-btn').addEventListener('click', () => { void toggleAutomatic(); });
    document.getElementById('auto-pause-btn').addEventListener('click', () => {
      void changeAutomatic('PAUSE_AUTOMATIC', !automatic.paused, 'autoReload');
    });

    document.getElementById('unpair-btn').addEventListener('click', async () => {
      await globalThis.chrome.runtime.sendMessage({ action: 'UNPAIR' });
      clearTransientState();
      await refreshPopupState();
    });
  });

  globalThis.addEventListener('pagehide', clearTransientState);
  globalThis.addEventListener('unload', clearTransientState);
}
