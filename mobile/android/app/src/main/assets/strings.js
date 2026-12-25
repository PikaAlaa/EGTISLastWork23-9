window.ETIS_STRINGS = {
 "en": {
  "app": {
   "otherLanguage": "العربية",
   "pairTitle": "Connect to ETIS on your PC",
   "pairHelp": "Open ETIS on your PC and choose \"Connect a phone\". Both devices must be on the same Wi-Fi. Type the address and code shown on the PC.",
   "address": "Address",
   "code": "Code",
   "connect": "Connect",
   "connecting": "Connecting",
   "checkTitle": "Check a message or link",
   "checkHelp": "The message goes to ETIS on your PC only. Links are never opened.",
   "text": "Message",
   "url": "Link (optional)",
   "check": "Check",
   "checking": "Checking",
   "settings": "Connection",
   "newAddress": "Address of your PC",
   "saveAddress": "Save and test",
   "forget": "Disconnect this phone",
   "errors": {
    "empty": "Type or paste a message or a link first.",
    "bad_address": "This address is not valid. Copy it exactly as the PC shows it, for example 192.168.1.20:8443.",
    "bad_code": "The code has 20 letters and numbers. Check it and try again.",
    "wrong_certificate": "This is not the PC you paired with, so nothing was sent. Check the address and the code.",
    "wrong_code": "The code is wrong or was already used. Show a new code on the PC.",
    "pairing_closed": "The code has expired. Show a new code on the PC.",
    "too_many_phones": "The PC already has 10 phones. Use \"Disconnect all phones\" on the PC first.",
    "not_paired": "This phone is not connected to the PC. Connect it again.",
    "offline": "The PC could not be reached. Check that ETIS is open, phone access is on, and both devices are on the same Wi-Fi.",
    "too_many_requests": "Too many checks. Wait a minute and try again.",
    "invalid_input": "The message or link is not valid or is too long.",
    "service_unavailable": "ETIS on the PC could not finish the check. Try again."
   }
  },
  "verdict": {
   "LOW": "No known warning signs",
   "MEDIUM": "Needs verification",
   "HIGH": "Strong phishing warning",
   "INCOMPLETE": "Could not check fully"
  },
  "reason": {
   "no_warning_signs": "Completed checks found no known warning signs.",
   "blacklist_exact": "A checked link matches a reported phishing URL.",
   "userinfo_brand": "The link disguises a brand before its real destination.",
   "domain_embedding": "The destination embeds an official domain inside another domain.",
   "brand_label_reuse": "The destination combines a brand name with an account-related action.",
   "homoglyph_confusable": "The destination uses lookalike letters to impersonate an official domain.",
   "text_high": "The message contains a strong phishing signal.",
   "blacklist_domain": "The destination domain has previous phishing reports.",
   "brand_resemblance": "The destination resembles a known brand.",
   "url_patterns": "The link has patterns that deserve verification.",
   "text_medium": "The message needs independent verification.",
   "text_keywords": "The message contains suspicious phrases.",
   "database_unavailable": "The threat database could not be checked.",
   "blacklist_empty": "The threat database has no usable entries.",
   "blacklist_stale": "The threat database needs a fresh update.",
   "text_model_unavailable": "The language model could not check the message.",
   "links_truncated": "There were more links than could be checked.",
   "invalid_embedded_url": "A link inside the message could not be validated.",
   "supporting_evidence": "The content needs independent verification.",
   "blacklist_missing_source": "A required threat feed has not been loaded.",
   "brand_claim_from_mobile_number": "The message claims to be from a financial or telecom brand but the sender is shown as a mobile number.",
   "text_high_corroborated": "The message contains a strong phishing signal, confirmed by independent evidence.",
   "text_model_high_uncorroborated": "The message contains a strong phishing signal, but no independent evidence confirms it. Verify it.",
   "url_model": "The link model rates this link as suspicious. Verify it.",
   "url_model_corroborated": "The link model rates this link as suspicious, confirmed by brand impersonation or a request for secrets.",
   "text_high_job_scam_pattern": "The message has a strong phishing signal and a job or easy-money offer that sends you to a shortened link or a foreign WhatsApp number."
  },
  "advice": {
   "heading": "What to do next",
   "LOW": [
    "No known warning signs were found. This does not guarantee the content is safe.",
    "Never share passwords, card details or verification codes."
   ],
   "MEDIUM": [
    "Verify the message through the official app or a contact number you already trust.",
    "Avoid using the link or phone number in the message."
   ],
   "HIGH": [
    "Do not open the link, reply or share any verification codes.",
    "Contact the organization through its official app or website.",
    "If you already shared details, contact your bank immediately and change affected passwords."
   ],
   "INCOMPLETE": [
    "Some required checks were unavailable. Treat the message with caution.",
    "Verify through the official app or a trusted number, or try again later."
   ]
  },
  "sender": {
   "heading": "Sender checks",
   "note": "Extra evidence only. These checks do not change the verdict, and a sender name can be faked.",
   "links_match_official_domain": "Every link goes to the official website of {{brands}}.",
   "links_match_official_domain_nobrand": "Every link goes to a verified official website.",
   "whatsapp_foreign_number": "A WhatsApp link leads to a phone number outside Egypt.",
   "shortened_link": "A shortened link hides where it really goes.",
   "job_or_easy_money_offer": "It offers a job or easy money with a fixed amount.",
   "personal_number_sender": "It was sent from a personal mobile number, not a company name.",
   "job_scam_pattern": "Personal number + easy-money job offer + hidden or foreign link is a common job-scam pattern."
  },
  "incomplete": "Some checks did not finish. A strong warning can still apply to the evidence found.",
  "egypt": {
   "heading": "Known scams in Egypt this resembles",
   "note": "Extra context only. This does not change the verdict. It compares the message with scam methods that Egyptian authorities and researchers have documented."
  },
  "senderLabel": "Sender shown as (optional)",
  "senderTypes": {
   "company_name": "Company name",
   "short_code": "Short code",
   "mobile_number": "Mobile number",
   "unknown": "Unknown / not sure"
  }
 },
 "ar": {
  "app": {
   "otherLanguage": "English",
   "pairTitle": "وصّل التطبيق بـ ETIS على جهازك",
   "pairHelp": "افتح ETIS على الكمبيوتر واختار «وصّل موبايل». لازم الجهازين على نفس الواي فاي. اكتب العنوان والكود الظاهرين على الكمبيوتر.",
   "address": "العنوان",
   "code": "الكود",
   "connect": "توصيل",
   "connecting": "جارٍ التوصيل",
   "checkTitle": "افحص رسالة أو رابط",
   "checkHelp": "الرسالة تروح لـ ETIS على جهازك فقط. الروابط لا تُفتح أبدًا.",
   "text": "الرسالة",
   "url": "الرابط (اختياري)",
   "check": "افحص",
   "checking": "جارٍ الفحص",
   "settings": "الاتصال",
   "newAddress": "عنوان جهازك",
   "saveAddress": "احفظ وجرّب",
   "forget": "افصل الموبايل ده",
   "errors": {
    "empty": "اكتب أو الصق رسالة أو رابط الأول.",
    "bad_address": "العنوان غير صحيح. انقله زي ما هو ظاهر على الكمبيوتر، مثلًا 192.168.1.20:8443.",
    "bad_code": "الكود 20 حرف ورقم. راجعه وحاول تاني.",
    "wrong_certificate": "ده مش الجهاز اللي وصّلته، فلم يُرسل أي شيء. راجع العنوان والكود.",
    "wrong_code": "الكود غلط أو اتستخدم قبل كده. اعرض كود جديد على الكمبيوتر.",
    "pairing_closed": "الكود انتهى. اعرض كود جديد على الكمبيوتر.",
    "too_many_phones": "الكمبيوتر متوصل بـ 10 موبايلات. استخدم «افصل كل الموبايلات» عليه الأول.",
    "not_paired": "الموبايل ده غير متصل بالكمبيوتر. وصّله تاني.",
    "offline": "تعذّر الوصول للكمبيوتر. تأكد إن ETIS مفتوح واتصال الموبايل شغّال والجهازين على نفس الواي فاي.",
    "too_many_requests": "عدد الفحوصات كبير. استنى دقيقة وحاول تاني.",
    "invalid_input": "الرسالة أو الرابط غير صالح أو أطول من المسموح.",
    "service_unavailable": "ETIS على الكمبيوتر لم يكمل الفحص. حاول تاني."
   }
  },
  "verdict": {
   "LOW": "لا توجد علامات تحذير معروفة",
   "MEDIUM": "يحتاج إلى تحقق",
   "HIGH": "تحذير قوي من التصيد",
   "INCOMPLETE": "تعذر الفحص الكامل"
  },
  "reason": {
   "no_warning_signs": "لم تجد الفحوص المكتملة علامات تحذير معروفة.",
   "blacklist_exact": "أحد الروابط يطابق رابط تصيد مُبلغاً عنه.",
   "userinfo_brand": "الرابط يخفي وجهته الحقيقية خلف اسم جهة معروفة.",
   "domain_embedding": "الوجهة تضع نطاقاً رسمياً داخل نطاق مختلف.",
   "brand_label_reuse": "الوجهة تجمع اسم جهة مع طلب متعلق بالحساب.",
   "homoglyph_confusable": "الوجهة تستخدم حروفاً متشابهة لانتحال نطاق رسمي.",
   "text_high": "الرسالة تحتوي على إشارة قوية للتصيد.",
   "blacklist_domain": "سبق الإبلاغ عن تصيد على نطاق الوجهة.",
   "brand_resemblance": "الوجهة تشبه اسم جهة معروفة.",
   "url_patterns": "الرابط يحتوي على أنماط تحتاج إلى تحقق.",
   "text_medium": "الرسالة تحتاج إلى تحقق مستقل.",
   "text_keywords": "الرسالة تحتوي على عبارات مريبة.",
   "database_unavailable": "تعذر فحص قاعدة بيانات التهديدات.",
   "blacklist_empty": "قاعدة التهديدات لا تحتوي على بيانات صالحة للفحص.",
   "blacklist_stale": "قاعدة التهديدات تحتاج إلى تحديث.",
   "text_model_unavailable": "تعذر فحص الرسالة بنموذج اللغة.",
   "links_truncated": "عدد الروابط يتجاوز الحد المتاح للفحص.",
   "invalid_embedded_url": "تعذر التحقق من رابط داخل الرسالة.",
   "supporting_evidence": "المحتوى يحتاج إلى تحقق مستقل.",
   "blacklist_missing_source": "لم يتم تحميل أحد مصادر التهديدات المطلوبة.",
   "brand_claim_from_mobile_number": "الرسالة تدّعي أنها من جهة مالية أو شركة اتصالات، لكن المرسل ظاهر برقم موبايل.",
   "text_high_corroborated": "الرسالة تحمل إشارة تصيد قوية، وأكدها دليل مستقل.",
   "text_model_high_uncorroborated": "الرسالة تحمل إشارة تصيد قوية، لكن لا يوجد دليل مستقل يؤكدها؛ تحقق منها.",
   "url_model": "نموذج الروابط يرى أن هذا الرابط مشبوه؛ تحقق منه.",
   "url_model_corroborated": "نموذج الروابط يرى أن هذا الرابط مشبوه، وأكد ذلك انتحال علامة تجارية أو طلب بيانات سرية.",
   "text_high_job_scam_pattern": "الرسالة فيها إشارة تصيد قوية مع عرض وظيفة أو مكسب سهل يوجّهك إلى رابط مختصر أو رقم واتساب أجنبي."
  },
  "advice": {
   "heading": "ماذا تفعل الآن؟",
   "LOW": [
    "لم تظهر علامات تحذير معروفة، وهذا لا يضمن سلامة المحتوى.",
    "لا تشارك كلمة المرور أو بيانات البطاقة أو أكواد التحقق."
   ],
   "MEDIUM": [
    "تحقق من الرسالة عبر التطبيق الرسمي أو رقم موثوق تعرفه مسبقاً.",
    "تجنب استخدام الرابط أو رقم الهاتف الموجود في الرسالة."
   ],
   "HIGH": [
    "لا تفتح الرابط ولا ترد ولا تشارك أي كود تحقق.",
    "تواصل مع الجهة عبر تطبيقها أو موقعها الرسمي.",
    "إذا شاركت بياناتك بالفعل، اتصل بالبنك فوراً وغيّر كلمات المرور المتأثرة."
   ],
   "INCOMPLETE": [
    "بعض الفحوص المطلوبة غير متاحة. تعامل مع الرسالة بحذر.",
    "تحقق عبر التطبيق الرسمي أو رقم موثوق، أو حاول لاحقاً."
   ]
  },
  "sender": {
   "heading": "فحص المُرسِل",
   "note": "دليل إضافي فقط. هذه الفحوص لا تغيّر النتيجة، واسم المُرسِل يمكن تزويره.",
   "links_match_official_domain": "كل الروابط تؤدي إلى الموقع الرسمي لـ {{brands}}.",
   "links_match_official_domain_nobrand": "كل الروابط تؤدي إلى موقع رسمي موثّق.",
   "whatsapp_foreign_number": "رابط واتساب يؤدي إلى رقم هاتف خارج مصر.",
   "shortened_link": "رابط مختصر يُخفي وجهته الحقيقية.",
   "job_or_easy_money_offer": "الرسالة تعرض وظيفة أو مكسبًا سهلًا بمبلغ محدد.",
   "personal_number_sender": "أُرسلت من رقم موبايل شخصي، وليس من اسم شركة.",
   "job_scam_pattern": "رقم شخصي + عرض وظيفة بمكسب سهل + رابط مخفي أو أجنبي = نمط شائع لنصب الوظائف."
  },
  "incomplete": "بعض الفحوص لم تكتمل. قد يستمر التحذير القوي اعتماداً على الأدلة المتاحة.",
  "egypt": {
   "heading": "نصب معروف في مصر تشبهه الرسالة",
   "note": "سياق إضافي فقط. ده مش بيغيّر النتيجة. بيقارن الرسالة بطرق نصب وثّقتها الجهات الرسمية والباحثين في مصر."
  },
  "senderLabel": "المرسل ظاهر باسم إيه؟ (اختياري)",
  "senderTypes": {
   "company_name": "اسم شركة",
   "short_code": "رقم مختصر",
   "mobile_number": "رقم موبايل",
   "unknown": "مش متأكد / غير معروف"
  }
 }
};
