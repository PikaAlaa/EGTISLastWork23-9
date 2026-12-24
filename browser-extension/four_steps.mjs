/** The four-step summary in the popup (docs/design/phishing-four-steps-v1.md, section 4). */
export const STEP_COPY = Object.freeze({
  ar: Object.freeze({
    heading: 'الخطوات الأربع لهجوم التصيّد',
    steps: Object.freeze(['1. الرسالة', '2. الرابط', '3. الصفحة تطلب بياناتك', '4. قبل أن تكتب']),
    messageElsewhere: 'لم تُفحص هنا. الصق الرسالة في ETIS لفحصها.',
    linkWarning: 'تحذير: في الرابط علامات خطر', linkClear: 'لم يُرصد شيء', notChecked: 'لم يُفحص',
    official: 'العنوان تابع لنطاق رسمي معروف.', asks: 'تطلب: ', nothing: 'لم يُرصد شيء',
    partial: 'تعذّر فحص جزء من هذه الصفحة.',
    ready: 'سيحذّرك ETIS عند دخول أحد هذه الحقول في هذه الصفحة.', noWarning: 'لا يلزم تحذير إضافي. تحقّق من العنوان دائماً.',
    noField: 'لا يوجد حقل حسّاس الآن. إن ظهر حقل فسيفحصه ETIS.', separator: '، ',
    categories: Object.freeze({ password: 'كلمة المرور', card_number: 'رقم البطاقة', card_cvv: 'رمز أمان البطاقة (CVV)', card_pin: 'الرقم السري للبطاقة أو المحفظة', one_time_code: 'كود التحقق', national_id: 'الرقم القومي' }),
  }),
  en: Object.freeze({
    heading: 'The 4 steps of a phishing attack',
    steps: Object.freeze(['1. The message', '2. The link', '3. The page asks for your details', '4. Before you type']),
    messageElsewhere: 'Not checked here. Paste the message into ETIS to check it.',
    linkWarning: 'Warning: the link has warning signs', linkClear: 'Nothing found', notChecked: 'Not checked',
    official: 'The address belongs to a known official domain.', asks: 'It asks for: ', nothing: 'Nothing found',
    partial: 'Part of this page could not be checked.',
    ready: 'ETIS will warn you when you enter one of these fields on this page.', noWarning: 'No extra warning needed. Always check the address.',
    noField: 'No sensitive field right now. If one appears, ETIS will check it.', separator: ', ',
    categories: Object.freeze({ password: 'password', card_number: 'card number', card_cvv: 'card security code (CVV)', card_pin: 'card or wallet PIN', one_time_code: 'verification code', national_id: 'national ID number' }),
  }),
});

export function buildStepRows(state, language = 'ar') {
  const copy = STEP_COPY[language] || STEP_COPY.ar;
  const report = state?.page && Array.isArray(state.page.categories) ? state.page : null;
  const checked = state?.ok === true;
  const link = !checked || state.verdict === 'INCOMPLETE' ? copy.notChecked
    : state.verdict === 'LOW' ? [copy.linkClear, state.officialHost ? copy.official : ''].filter(Boolean).join('. ').replace('..', '.')
      : copy.linkWarning;
  const names = report ? report.categories.filter((c) => Object.hasOwn(copy.categories, c)).map((c) => copy.categories[c]) : [];
  const page = !report ? copy.notChecked
    : [names.length ? copy.asks + names.join(copy.separator) : report.partial ? '' : copy.nothing, report.partial ? copy.partial : '']
      .filter(Boolean).join('. ');
  const typing = !report ? copy.notChecked : !names.length ? copy.noField : report.warning ? copy.ready : copy.noWarning;
  const values = [copy.messageElsewhere, link, page, typing];
  return copy.steps.map((label, index) => Object.freeze({ label, value: values[index] }));
}
