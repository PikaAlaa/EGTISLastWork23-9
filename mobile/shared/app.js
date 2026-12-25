/* ETIS phone interface, shared by the Android and iPhone apps (docs/design/apps-v1.md).
   It has no network access of its own. The native part talks to the paired PC only. */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const waiting = new Map();
  let next = 1, language = 'ar', last = null, problem = null, paired = false, busy = false;
  const t = key => window.ETIS_STRINGS[language].app[key];

  // Called by the native part with the answer to one request.
  window.etisReply = (id, answer) => { const done = waiting.get(id); waiting.delete(id); if (done) done(answer); };
  function native(method, args) {
    return new Promise(resolve => {
      const id = next++;
      waiting.set(id, resolve);
      const message = JSON.stringify({ id, method, args: args || {} });
      if (window.EtisAndroid) window.EtisAndroid.call(message);
      else if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.etis) window.webkit.messageHandlers.etis.postMessage(message);
      else if (window.etisTestBridge) window.etisTestBridge(message);
      else window.etisReply(id, { ok: false, error: 'offline' });
    });
  }

  // Text only. Nothing from a message or a server is ever read as HTML.
  function add(parent, tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    parent.appendChild(element);
    return element;
  }

  function showResult(result) {
    const box = $('result'), words = window.ETIS_STRINGS[language];
    box.replaceChildren();
    if (!result) { box.hidden = true; return; }
    const verdict = Object.hasOwn(words.verdict, result.verdict) ? result.verdict : 'INCOMPLETE';
    box.style.background = `var(--${verdict})`;
    box.dataset.verdict = verdict;
    add(box, 'span', words.verdict[verdict], 'chip');
    add(box, 'h2', words.reason[result.decisive_reason] || words.reason.supporting_evidence);
    if (!result.analysis_complete) {
      add(box, 'p', words.incomplete);
      const list = add(box, 'ul');
      (result.checks_unavailable || []).forEach(code => add(list, 'li', words.reason[code] || words.reason.supporting_evidence));
    }
    if ((result.sender_checks || []).length) {
      add(box, 'h3', words.sender.heading); add(box, 'p', words.sender.note, 'quiet');
      const list = add(box, 'ul');
      result.sender_checks.forEach(check => {
        const brands = (check.brands || []).join(language === 'ar' ? '، ' : ', ');
        const text = check.code === 'links_match_official_domain' && !brands ? words.sender.links_match_official_domain_nobrand : words.sender[check.code];
        if (text) add(list, 'li', text.replace('{{brands}}', brands));
      });
    }
    if ((result.egypt_threats || []).length) {
      add(box, 'h3', words.egypt.heading); add(box, 'p', words.egypt.note, 'quiet');
      result.egypt_threats.forEach(match => {
        const name = add(box, 'p'); add(name, 'strong', match['name_' + language]);
        add(box, 'p', match['do_' + language]);
      });
    }
    add(box, 'h3', words.advice.heading);
    const list = add(box, 'ul');
    words.advice[verdict].forEach(item => add(list, 'li', item));
    box.hidden = false;
  }

  function showProblem(code) {
    problem = code || null;
    $('problem').hidden = !problem;
    $('problem').textContent = problem ? (t('errors')[problem] || t('errors').service_unavailable) : '';
  }

  function render() {
    document.documentElement.lang = language;
    document.documentElement.dir = language === 'ar' ? 'rtl' : 'ltr';
    const words = window.ETIS_STRINGS[language];
    for (const [id, key] of [['language', 'otherLanguage'], ['pair-title', 'pairTitle'], ['pair-help', 'pairHelp'], ['address-label', 'address'],
      ['code-label', 'code'], ['check-title', 'checkTitle'], ['check-help', 'checkHelp'], ['text-label', 'text'], ['url-label', 'url'],
      ['settings-title', 'settings'], ['new-address-label', 'newAddress'], ['address-button', 'saveAddress'], ['forget', 'forget']]) $(id).textContent = t(key);
    $('pair-button').textContent = t(busy ? 'connecting' : 'connect');
    $('check-button').textContent = t(busy ? 'checking' : 'check');
    for (const id of ['pair-button', 'check-button', 'address-button', 'forget']) $(id).disabled = busy;
    $('sender-label').textContent = words.senderLabel;
    const chosen = $('sender').value || 'unknown';
    $('sender').replaceChildren();
    for (const [value, text] of Object.entries(words.senderTypes)) add($('sender'), 'option', text).value = value;
    $('sender').value = chosen;
    $('pairing').hidden = paired; $('checking').hidden = !paired;
    showResult(last); showProblem(problem);
  }

  async function work(action) {
    if (busy) return;
    busy = true; showProblem(null); render();
    try { await action(); } finally { busy = false; render(); }
  }

  function failed(answer) {
    // The PC no longer knows this phone: show the pairing form again.
    if (answer.error === 'not_paired') { paired = false; last = null; }
    problem = answer.error || 'service_unavailable';
  }

  // Sharing only fills the form. Nothing is sent before the user presses Check.
  window.etisShared = async () => {
    const answer = await native('shared');
    if (!answer.ok || !answer.value) return;
    $('text').value = String(answer.value).slice(0, 5000); $('url').value = ''; last = null; render();
  };

  $('language').addEventListener('click', () => { language = language === 'ar' ? 'en' : 'ar'; native('language', { language }); render(); });
  $('pair-form').addEventListener('submit', event => {
    event.preventDefault();
    work(async () => {
      const answer = await native('pair', { address: $('address').value.trim(), code: $('code').value.toUpperCase().replace(/[^A-Z0-9]/g, '') });
      if (!answer.ok) return failed(answer);
      paired = true; $('new-address').value = $('address').value.trim(); $('code').value = '';
    });
  });
  $('check-form').addEventListener('submit', event => {
    event.preventDefault();
    const text = $('text').value.trim(), url = $('url').value.trim();
    last = null;
    if (!text && !url) { showResult(null); return showProblem('empty'); }
    work(async () => {
      const answer = await native('check', { text, url, sender_type: $('sender').value });
      if (!answer.ok) return failed(answer);
      last = answer.value;
    }).then(() => { if (last) $('result').scrollIntoView({ block: 'start' }); });
  });
  $('address-form').addEventListener('submit', event => {
    event.preventDefault();
    work(async () => { const answer = await native('address', { address: $('new-address').value.trim() }); if (!answer.ok) failed(answer); });
  });
  $('forget').addEventListener('click', () => work(async () => { await native('forget'); paired = false; last = null; $('text').value = $('url').value = ''; }));

  native('state').then(answer => {
    const state = answer.ok ? answer.value : {};
    language = state.language === 'en' ? 'en' : 'ar'; paired = !!state.paired; $('new-address').value = state.address || ''; $('address').value = state.address || '';
    render(); window.etisShared(); document.body.dataset.ready = 'true';
  });
})();
