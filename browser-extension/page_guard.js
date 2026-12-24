/**
 * ETIS page guard: steps 3 and 4 of docs/design/phishing-four-steps-v1.md.
 *
 * Runs in the browser's isolated world, in the top page only. It reads the type, names and labels of input
 * fields to tell which details a page asks for, and shows a warning when the user enters such a field.
 * It never reads what is typed and never listens to key, input, paste or submit events. In automatic mode it
 * tells the background only that such a field exists; no category, label or address is sent.
 */
(() => {
  if (globalThis.__etisPageGuard) return;

  const CATEGORIES = ['password', 'card_number', 'card_cvv', 'card_pin', 'one_time_code', 'national_id'];
  const READABLE_TYPES = new Set(['', 'text', 'password', 'tel', 'number']);
  const MAX_LABEL = 120;
  const MAX_FIELDS = 300;
  const MAX_ELEMENTS = 10000;
  const RESCAN_MS = 500;
  const PENDING_NOTE_MS = 1000;
  const ROOT_ID = 'etis-local-warning-banner-root';

  const TOKEN_CATEGORY = {
    'cc-number': 'card_number', 'cc-csc': 'card_cvv', 'one-time-code': 'one_time_code',
    'current-password': 'password', 'new-password': 'password',
  };
  const TOKEN_ORDINARY = /^(cc-(name|given-name|family-name|additional-name|exp.*|type)|postal-code)$/;

  // Words that make a "code", "number" or "card" an ordinary one. Not used for password-type fields.
  const ORDINARY = new RegExp([
    '\\b(search|query|coupon|promo|voucher|gift ?card|gift|discount|referral|order|tracking|invoice|booking|postal|post code|zip|',
    'country code|area code|language|lang ?code|colou?r|product code|captcha|student|employee|member(ship)?|tax|passport|seat|flight)\\b',
    '|بحث|كوبون|(كود|رمز) الخصم|هدايا|الهديه|رقم (ال)?(طلب|شحنه|فاتوره|رحله|جلوس|موظف|عماره|شقه)|بريدي|محافظه|سجل التجاري',
  ].join(''));

  // First match wins, so the specific kinds come before "card number" and "password".
  const RULES = [
    ['national_id', /\bnational (id|number|identity)\b|\bnid\b|\bidentity (number|no)\b|رقم القومي|رقم (ال)?هويه|(ال)?بطاقه (ال)?شخصيه/],
    ['card_cvv', /\b(cvv2?|cvc2?|cvn2?|csc)\b|\bsecurity code\b|\bcard (verification|security)\b|\bon the back\b|رمز (ال)?امان|(خلف|ظهر) (ال)?(بطاقه|كارت|فيزا)|رمز التحقق من (ال)?بطاقه/],
    ['one_time_code', /\b(otp|totp|2fa|mfa)\b|\bone time (code|password|passcode|pin)\b|\b(verification|sms|activation|confirmation|authenticator|two factor|login|access) code\b|\b\d digits? code\b|(كود|رمز) (ال)?(تحقق|تاكيد|تفعيل|دخول|مرسل|مكون)/],
    ['card_pin', /\b(m?pin|atm pin)\b|رقم (ال)?سري (لل|ل|بال|ال)?\s?(بطاقه|بطاقتك|كارت|محفظه|محفظتك|فيزا|ماكينه|صراف)/],
    ['card_number', /\b(card|cc) ?(number|num|no|nr)\b|\b(credit|debit) card\b|\bpan\b|\b(\d{4}[ -]){2,3}\d{4}\b|\b(x{4}[ -]){2,3}x{4}\b|رقم (ال)?(بطاقه|بطاقتك|كارت|كارد|فيزا|ماستر)/],
    ['password', /\b(password|passwd|pwd|passphrase|passcode)\b|كلمه (ال)?(مرور|سر)|باسوورد|باسورد|رقم (ال)?سري/],
  ];

  function fold(value) {
    return String(value || '')
      .normalize('NFKC')
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .toLowerCase()
      .replace(/[\u064b-\u065f\u0640]/g, '')
      .replace(/[أإآ]/g, 'ا')
      .replace(/ة/g, 'ه')
      .replace(/[_\-./:()[\]*]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  /** One field's category from its description, or null. A description never contains a value. */
  function classifyField(field) {
    const type = String(field.type || '').toLowerCase();
    if (!READABLE_TYPES.has(type)) return null;
    const secret = type === 'password';
    for (const token of String(field.autocomplete || '').toLowerCase().split(/\s+/)) {
      if (TOKEN_CATEGORY[token] && TOKEN_CATEGORY[token] !== 'password') return TOKEN_CATEGORY[token];
      if (!secret && TOKEN_ORDINARY.test(token)) return null;
    }
    const digits = /^[\sx\d-]+$/i.test(String(field.placeholder || '')) ? String(field.placeholder).toLowerCase() : '';
    const texts = [field.label, field.aria_label, field.placeholder, field.name, field.id].map(fold).filter(Boolean);
    if (digits) texts.push(digits);
    // What the person reads decides first; the page's own names decide only when that says nothing.
    if (!secret && texts.some((text) => ORDINARY.test(text))) return null;
    for (const text of texts) {
      for (const [category, pattern] of RULES) {
        if (category !== 'password' && pattern.test(text)) return category;
      }
    }
    if (secret || texts.some((text) => RULES[RULES.length - 1][1].test(text))) return 'password';
    return /\b(current|new)-password\b/i.test(field.autocomplete || '') ? 'password' : null;
  }

  /** Categories for a list of fields, including a code split over four or more one-character boxes. */
  function classifyFields(fields) {
    const result = fields.map(classifyField);
    const boxes = new Map();
    fields.forEach((field, index) => {
      const numeric = field.inputmode === 'numeric' || field.type === 'tel' || field.type === 'number';
      if (Number(field.maxlength) === 1 && field.group != null && numeric && result[index] === null) {
        boxes.set(field.group, [...(boxes.get(field.group) || []), index]);
      }
    });
    for (const members of boxes.values()) {
      if (members.length >= 4) members.forEach((index) => { result[index] = 'one_time_code'; });
    }
    return result;
  }

  /**
   * The warning table of section 4. `state` is 'result', 'pending' or 'unavailable'.
   * Returns { level: 'strong' | 'caution' | 'note', key } or null when only the popup reports the result.
   */
  function chooseWarning({ state, verdict = null, official = false, categories = [] }) {
    const found = new Set(categories.filter((c) => CATEGORIES.includes(c)));
    if (!found.size) return null;
    if (state === 'pending') return { level: 'note', key: 'pending' };
    if (state !== 'result') return { level: 'note', key: 'unavailable' };
    if (verdict === 'HIGH') return { level: 'strong', key: 'high' };
    if (verdict === 'MEDIUM') return { level: 'caution', key: 'medium' };
    if (verdict !== 'LOW') return { level: 'note', key: 'unavailable' };
    if (official) return null;
    if (found.has('card_pin') && found.has('card_number')) return { level: 'caution', key: 'cardPin' };
    if (found.size === 1 && found.has('password')) return null;
    return { level: 'note', key: 'unknownSite' };
  }

  const COPY = {
    ar: {
      dir: 'rtl', close: 'إغلاق', source: 'تنبيه من إضافة ETIS. افتح نافذة الإضافة لرؤية النتيجة الموثوقة.',
      high: ['لا تُدخل بياناتك', 'في هذا الرابط علامات تصيّد قوية.'],
      medium: ['تحقّق من العنوان قبل إدخال بياناتك', 'في هذا الرابط علامات تحذير.'],
      cardPin: ['هذه الصفحة تطلب الرقم السري لبطاقتك', 'لا ينبغي للبنوك أو المتاجر أن تطلبه عبر الإنترنت.'],
      unknownSite: ['لا يعرف ETIS هذا الموقع', 'تحقّق من العنوان قبل أن تكمل.'],
      unavailable: ['لم يتمكن ETIS من فحص هذه الصفحة', 'افتح نافذة الإضافة لمعرفة السبب، وتحقّق من العنوان بنفسك.'],
      pending: ['ما زال ETIS يفحص هذه الصفحة', 'انتظر قليلاً قبل إدخال بياناتك.'],
    },
    en: {
      dir: 'ltr', close: 'Close', source: 'Warning from the ETIS extension. Open its popup to see the trusted result.',
      high: ['Do not enter your details', 'This link has strong signs of phishing.'],
      medium: ['Check the address before you enter your details', 'This link has warning signs.'],
      cardPin: ['This page asks for your card PIN', 'Banks and shops should not ask for it online.'],
      unknownSite: ['ETIS does not know this site', 'Check the address before you continue.'],
      unavailable: ['ETIS could not check this page', 'Open the extension popup to see why, and check the address yourself.'],
      pending: ['ETIS is still checking this page', 'Wait a moment before you enter your details.'],
    },
  };
  const RANK = { pending: 0, note: 1, caution: 2, strong: 3 };

  const current = { mode: 'idle', state: 'idle', verdict: null, official: false, language: 'ar', page: null, shown: -1 };
  let watching = false;
  let rescanTimer = null;
  let pendingTimer = null;

  const pageKey = () => String(globalThis.location.href).split('#')[0];

  function isVisible(element) {
    if (typeof element.checkVisibility === 'function' && !element.checkVisibility({ visibilityProperty: true })) return false;
    const box = element.getBoundingClientRect();
    return box.width > 1 && box.height > 1;
  }

  /** Ordinary and open shadow roots of this page; frames are separate pages and are not entered. */
  function roots() {
    const list = [document];
    let seen = 0;
    for (let i = 0; i < list.length; i += 1) {
      for (const element of list[i].querySelectorAll('*')) {
        seen += 1;
        if (seen > MAX_ELEMENTS) return list;
        if (element.shadowRoot) list.push(element.shadowRoot);
      }
    }
    return list;
  }

  function labelText(element) {
    const parts = Array.from(element.labels || [], (label) => label.textContent);
    const root = element.getRootNode();
    for (const id of String(element.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean).slice(0, 3)) {
      parts.push(root.getElementById?.(id)?.textContent || '');
    }
    return parts.map((part) => String(part || '').slice(0, MAX_LABEL)).join(' ');
  }

  function groupOf(element, groups) {
    if (element.maxLength !== 1) return null;
    let parent = element.parentElement;
    for (let i = 0; i < 3 && parent && parent.querySelectorAll('input').length < 4; i += 1) parent = parent.parentElement;
    if (!parent) return null;
    if (!groups.has(parent)) groups.set(parent, groups.size);
    return groups.get(parent);
  }

  function describe(element, groups) {
    const attribute = (name) => String(element.getAttribute(name) || '').slice(0, MAX_LABEL);
    return {
      type: element.type, autocomplete: attribute('autocomplete'), name: attribute('name'), id: attribute('id'),
      inputmode: attribute('inputmode'), maxlength: element.maxLength, placeholder: attribute('placeholder'),
      aria_label: attribute('aria-label'), label: labelText(element), group: groupOf(element, groups),
    };
  }

  function scan() {
    const inputs = [];
    let partial = false;
    for (const root of roots()) {
      for (const element of root.querySelectorAll('input')) {
        if (inputs.length >= MAX_FIELDS) { partial = true; break; }
        if (READABLE_TYPES.has(String(element.type)) && !element.disabled && isVisible(element)) inputs.push(element);
      }
      for (const frame of root.querySelectorAll('iframe, frame')) {
        const box = frame.getBoundingClientRect();
        if (box.width >= 40 && box.height >= 16) partial = true;
      }
    }
    const groups = new Map();
    const kinds = classifyFields(inputs.map((element) => describe(element, groups)));
    const sensitive = new Set(inputs.filter((_, index) => kinds[index]));
    return { categories: CATEGORIES.filter((c) => kinds.includes(c)), partial, sensitive };
  }

  function removeCard() {
    document.getElementById(ROOT_ID)?.remove();
  }

  function show(choice, field) {
    const copy = COPY[current.language] || COPY.ar;
    // The language arrives with the answer, so the note shown before it is in both languages.
    const [title, detail] = choice.key === 'pending' && current.mode === 'automatic'
      ? [COPY.ar.pending.join('. '), COPY.en.pending.join('. ')] : copy[choice.key];
    removeCard();
    const host = document.createElement('div');
    host.id = ROOT_ID;
    host.setAttribute('dir', copy.dir);
    host.setAttribute('lang', current.language);
    const atBottom = Boolean(field) && field.getBoundingClientRect().top < 170;
    host.style.cssText = `all: initial !important; position: fixed !important; z-index: 2147483647 !important;
      inset: ${atBottom ? 'auto 16px 16px 16px' : '16px 16px auto 16px'} !important; margin: 0 auto !important;
      width: auto !important; max-width: 520px !important; display: block !important;`;
    const shadow = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = `
      .card { box-sizing: border-box; display: flex; gap: 12px; align-items: flex-start; padding: 12px 14px;
        border: 2px solid; border-radius: 10px; font: 14px/1.5 system-ui, "Segoe UI", sans-serif;
        box-shadow: 0 6px 24px rgba(15, 23, 42, .3); }
      .strong { background: #fef2f2; color: #7f1d1d; border-color: #dc2626; }
      .caution { background: #fffbeb; color: #78350f; border-color: #d97706; }
      .note { background: #f8fafc; color: #1e293b; border-color: #64748b; }
      .text { flex: 1; } .title { font-weight: 700; font-size: 15px; } .source { font-size: 12px; margin-top: 4px; }
      button { font: 600 13px system-ui, "Segoe UI", sans-serif; color: inherit; background: transparent;
        border: 1px solid currentColor; border-radius: 6px; padding: 4px 10px; cursor: pointer; }`;
    const card = document.createElement('section');
    card.className = `card ${choice.level}`;
    card.setAttribute('role', choice.level === 'note' ? 'status' : 'alert');
    const text = document.createElement('div');
    text.className = 'text';
    for (const [name, value] of [['title', title], ['detail', detail], ['source', copy.source]]) {
      const line = document.createElement('div');
      line.className = name;
      line.dir = 'auto';
      line.textContent = value;
      text.append(line);
    }
    const close = document.createElement('button');
    close.type = 'button';
    close.textContent = copy.close;
    close.addEventListener('click', () => host.remove());
    card.append(text, close);
    shadow.append(style, card);
    document.documentElement.append(host);
  }

  function warnFor(field, categories) {
    const choice = chooseWarning({ ...current, categories });
    if (!choice) {
      if (current.shown === RANK.pending) removeCard();
      return;
    }
    const rank = choice.key === 'pending' ? RANK.pending : RANK[choice.level];
    if (rank <= current.shown) return;
    current.shown = rank;
    show(choice, field);
  }

  function focusedField(sensitive) {
    let element = document.activeElement;
    while (element?.shadowRoot?.activeElement) element = element.shadowRoot.activeElement;
    return sensitive.has(element) ? element : null;
  }

  function handleFocused(report) {
    const field = focusedField(report.sensitive);
    if (!field) return;
    if (current.state === 'pending') {
      clearTimeout(pendingTimer);
      pendingTimer = setTimeout(() => {
        const now = scan();
        const still = focusedField(now.sensitive);
        if (still && current.state === 'pending') warnFor(still, now.categories);
      }, PENDING_NOTE_MS);
    } else if (current.state !== 'idle') {
      warnFor(field, report.categories);
    }
  }

  async function requestCheck() {
    current.page = pageKey();
    current.state = 'pending';
    const asked = current.page;
    let reply = null;
    try {
      reply = await globalThis.chrome.runtime.sendMessage({ action: 'PAGE_HAS_SENSITIVE_FIELD' });
    } catch {
      reply = null;
    }
    if (current.mode !== 'automatic' || current.page !== asked) return;
    if (reply?.state === 'off') {
      stop();
      return;
    }
    current.language = reply?.language === 'en' ? 'en' : 'ar';
    current.state = reply?.state === 'result' ? 'result' : 'unavailable';
    current.verdict = reply?.verdict ?? null;
    current.official = reply?.official === true;
    clearTimeout(pendingTimer);
    evaluate();
  }

  function evaluate() {
    if (current.mode === 'idle') return;
    if (current.page !== null && current.page !== pageKey()) {
      // The page changed its address without loading again: the old result does not belong to it.
      removeCard();
      current.shown = -1;
      current.page = current.mode === 'automatic' ? null : pageKey();
      current.state = current.mode === 'automatic' ? 'idle' : 'unavailable';
    }
    const report = scan();
    if (!report.categories.length) return;
    if (current.mode === 'automatic' && current.state === 'idle') void requestCheck();
    handleFocused(report);
  }

  function onFocus(event) {
    if (event.composedPath()[0] instanceof HTMLInputElement) evaluate();
  }

  const observer = typeof MutationObserver === 'function' ? new MutationObserver(() => {
    if (rescanTimer === null) {
      rescanTimer = setTimeout(() => { rescanTimer = null; evaluate(); }, RESCAN_MS);
    }
  }) : null;

  function watch() {
    if (watching) return;
    watching = true;
    document.addEventListener('focusin', onFocus, true);
    observer?.observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['type'] });
  }

  function stop() {
    current.mode = 'idle';
    current.state = 'idle';
    watching = false;
    document.removeEventListener('focusin', onFocus, true);
    observer?.disconnect();
    clearTimeout(rescanTimer);
    clearTimeout(pendingTimer);
    rescanTimer = null;
  }

  /** Click mode: the background gives the result of the check the user asked for. */
  function arm(payload) {
    Object.assign(current, {
      mode: current.mode === 'automatic' ? 'automatic' : 'click', state: payload.state, verdict: payload.verdict ?? null,
      official: payload.official === true, language: payload.language === 'en' ? 'en' : 'ar', page: pageKey(), shown: -1,
    });
    watch();
    const report = scan();
    const choice = chooseWarning({ ...current, categories: report.categories });
    handleFocused(report);
    return { categories: report.categories, partial: report.partial, warning: choice ? choice.level : null };
  }

  function startAutomatic() {
    if (current.mode !== 'idle') return;
    current.mode = 'automatic';
    watch();
    evaluate();
  }

  globalThis.__etisPageGuard = Object.freeze({ CATEGORIES, COPY, classifyFields, chooseWarning, arm, startAutomatic });
})();
