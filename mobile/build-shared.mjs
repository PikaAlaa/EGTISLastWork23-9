// Copies the shared interface into both apps. Result wording comes from the console's own translations,
// so the phone and the console always say the same thing. Run: node mobile/build-shared.mjs
import { cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = dirname(fileURLToPath(import.meta.url));
const app = {
  en: {
    otherLanguage: 'العربية', pairTitle: 'Connect to ETIS on your PC',
    pairHelp: 'Open ETIS on your PC and choose "Connect a phone". Both devices must be on the same Wi-Fi. Type the address and code shown on the PC.',
    address: 'Address', code: 'Code', connect: 'Connect', connecting: 'Connecting', checkTitle: 'Check a message or link',
    checkHelp: 'The message goes to ETIS on your PC only. Links are never opened.', text: 'Message', url: 'Link (optional)', check: 'Check', checking: 'Checking',
    settings: 'Connection', newAddress: 'Address of your PC', saveAddress: 'Save and test', forget: 'Disconnect this phone',
    errors: {
      empty: 'Type or paste a message or a link first.', bad_address: 'This address is not valid. Copy it exactly as the PC shows it, for example 192.168.1.20:8443.',
      bad_code: 'The code has 20 letters and numbers. Check it and try again.', wrong_certificate: 'This is not the PC you paired with, so nothing was sent. Check the address and the code.',
      wrong_code: 'The code is wrong or was already used. Show a new code on the PC.', pairing_closed: 'The code has expired. Show a new code on the PC.',
      too_many_phones: 'The PC already has 10 phones. Use "Disconnect all phones" on the PC first.', not_paired: 'This phone is not connected to the PC. Connect it again.',
      offline: 'The PC could not be reached. Check that ETIS is open, phone access is on, and both devices are on the same Wi-Fi.',
      too_many_requests: 'Too many checks. Wait a minute and try again.', invalid_input: 'The message or link is not valid or is too long.',
      service_unavailable: 'ETIS on the PC could not finish the check. Try again.' } },
  ar: {
    otherLanguage: 'English', pairTitle: 'وصّل التطبيق بـ ETIS على جهازك',
    pairHelp: 'افتح ETIS على الكمبيوتر واختار «وصّل موبايل». لازم الجهازين على نفس الواي فاي. اكتب العنوان والكود الظاهرين على الكمبيوتر.',
    address: 'العنوان', code: 'الكود', connect: 'توصيل', connecting: 'جارٍ التوصيل', checkTitle: 'افحص رسالة أو رابط',
    checkHelp: 'الرسالة تروح لـ ETIS على جهازك فقط. الروابط لا تُفتح أبدًا.', text: 'الرسالة', url: 'الرابط (اختياري)', check: 'افحص', checking: 'جارٍ الفحص',
    settings: 'الاتصال', newAddress: 'عنوان جهازك', saveAddress: 'احفظ وجرّب', forget: 'افصل الموبايل ده',
    errors: {
      empty: 'اكتب أو الصق رسالة أو رابط الأول.', bad_address: 'العنوان غير صحيح. انقله زي ما هو ظاهر على الكمبيوتر، مثلًا 192.168.1.20:8443.',
      bad_code: 'الكود 20 حرف ورقم. راجعه وحاول تاني.', wrong_certificate: 'ده مش الجهاز اللي وصّلته، فلم يُرسل أي شيء. راجع العنوان والكود.',
      wrong_code: 'الكود غلط أو اتستخدم قبل كده. اعرض كود جديد على الكمبيوتر.', pairing_closed: 'الكود انتهى. اعرض كود جديد على الكمبيوتر.',
      too_many_phones: 'الكمبيوتر متوصل بـ 10 موبايلات. استخدم «افصل كل الموبايلات» عليه الأول.', not_paired: 'الموبايل ده غير متصل بالكمبيوتر. وصّله تاني.',
      offline: 'تعذّر الوصول للكمبيوتر. تأكد إن ETIS مفتوح واتصال الموبايل شغّال والجهازين على نفس الواي فاي.',
      too_many_requests: 'عدد الفحوصات كبير. استنى دقيقة وحاول تاني.', invalid_input: 'الرسالة أو الرابط غير صالح أو أطول من المسموح.',
      service_unavailable: 'ETIS على الكمبيوتر لم يكمل الفحص. حاول تاني.' } },
};
const strings = {};
for (const language of ['en', 'ar']) {
  const w = JSON.parse(readFileSync(join(here, `../etis-frontend/src/i18n/locales/${language}.json`), 'utf8'));
  const { senderType: _unused, ...advice } = w.advice;
  strings[language] = { app: app[language], verdict: w.verdict, reason: w.reason, advice, sender: w.senderChecks, incomplete: w.scan.incompleteDetail,
    egypt: { heading: w.egyptThreats.heading, note: w.egyptThreats.note }, senderLabel: w.scan.senderLabel, senderTypes: w.scan.senderTypes };
}
export const script = `window.ETIS_STRINGS = ${JSON.stringify(strings, null, 1)};\n`;
writeFileSync(join(here, 'shared/strings.js'), script);
for (const target of ['android/app/src/main/assets', 'ios/Web']) {
  mkdirSync(join(here, target), { recursive: true });
  for (const file of ['index.html', 'app.css', 'app.js', 'strings.js']) cpSync(join(here, 'shared', file), join(here, target, file));
}
console.log('shared interface copied');
