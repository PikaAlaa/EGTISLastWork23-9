# Live Local `/analyze` Scan Examples (12 `INVENTED` Payloads)

All 12 examples below are **explicitly `INVENTED`** for review and testing. All URLs and IP
addresses use only RFC 2606 / RFC 6761 reserved domains (`example.com`, `.test`) and
RFC 5737 `TEST-NET-1` (`192.0.2.0/24`). No destination URL was fetched or resolved over the
network (`calculate_final_risk_score` and `score_url` treat URL strings strictly as inert
lexical data).

Brand names inside example texts (`البنك الأهلي` in example 4, `فودافون كاش` in example 6) appear
only inside `INVENTED` messages written to exercise ETIS's brand-claim and wallet signals. They are
not messages from, or about real events at, those organisations. The phone number `01000000000`
in example 6 is an `INVENTED` all-zeros placeholder in Egyptian mobile format (see that example).

Every verdict, score, model probability, decisive reason, supporting signal list, and finding
confidence below was recorded directly from a live local FastAPI/Uvicorn backend listening on
`http://127.0.0.1` (`POST /analyze`) backed by an isolated temporary SQLite test database
seeded with:
- the project's brand registry (`populate_registry(db)`),
- the correlation stoplist (`seed_correlation_stoplist(db)`),
- fresh accepted `FeedSnapshot` rows for `phishtank` and `openphish` plus one active
  `INVENTED` `BlacklistEntry` for `https://known-phish.example.com/login` (`source="openphish"`,
  `reputation_score=95.0`) so `blacklist_health(db)` reports `available=true`,
- the packaged character text model (`ml/models/deployed_char.joblib`, `tfidf_lightgbm`
  version `023808d71047b76b`, `low_threshold=0.2`, `high_threshold=0.10124534067817578`), and
- the packaged v4 lexical URL model (`ml/models/url_host_v3.joblib`, candidate
  `ee0ba9f0077c1fd140aa`, `host_path` representation, `threshold=0.9870690448552604`).

Reproducibility is enforced by `backend/tests/test_live_scan_examples_doc.py` and by
`backend/tests/test_live_scan_examples_http.py`, which posts every request below to the app's real
`POST /analyze` route and checks every response field, FindingRecord and summary row stated here.

---

## Summary Table of All 12 `INVENTED` Examples

| # | Class | Category | `verdict` | `final_score` | `decisive_reason` | `supporting_signals` | Finding `confidence` (`severity`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Benign (`INVENTED`) | Arabic SMS (branch appointment confirmation) | `MEDIUM` | `20.0` | `text_model_high_uncorroborated` | `["text_model_high_uncorroborated"]` | `single_signal` (`medium`) |
| 2 | Benign (`INVENTED`) | English SMS (monthly statement notification) | `LOW` | `9.27` | `no_warning_signs` | `[]` | *(no finding emitted for `LOW`)* |
| 3 | Benign (`INVENTED`) | English email text + documentation URL on `example.com` | `LOW` | `1.02` | `no_warning_signs` | `[]` | *(no finding emitted for `LOW`)* |
| 4 | Phishing (`INVENTED`) | Arabic banking credential & OTP phishing SMS + `example.com` link | `HIGH` | `100.0` | `text_high_corroborated` | `["brand_claim_from_mobile_number", "text_high_corroborated", "text_keywords"]` | `corroborated` (`high`) |
| 5 | Phishing (`INVENTED`) | English card suspension & OTP/PIN/CVV phishing SMS + `.test` link | `HIGH` | `93.43` | `text_high_corroborated` | `["text_high_corroborated"]` | `corroborated` (`high`) |
| 6 | Phishing (`INVENTED`) | Arabic mobile-wallet prize & PIN/OTP phishing SMS + urgent phone callback | `HIGH` | `90.0` | `text_high_corroborated` | `["text_high_corroborated"]` | `corroborated` (`high`) |
| 7 | Phishing (`INVENTED`) | English payroll credential phishing email + `userinfo_in_url` on `.test` | `HIGH` | `90.0` | `text_high_corroborated` | `["text_high_corroborated", "url_patterns"]` | `corroborated` (`high`) |
| 8 | Phishing (`INVENTED`) | Arabic parcel customs fee & card CVV/OTP phishing email on `example.com` | `MEDIUM` | `79.0` | `text_model_high_uncorroborated` | `["text_model_high_uncorroborated"]` | `single_signal` (`medium`) |
| 9 | Phishing (`INVENTED`) | URL-only exact blacklist match on reserved `example.com` | `HIGH` | `95.0` | `blacklist_exact` | `["blacklist_exact"]` | `confirmed` (`high`) |
| 10 | Phishing (`INVENTED`) | URL-only RFC 5737 `TEST-NET-1` IPv4 literal host & non-standard port | `MEDIUM` | `30.0` | `url_patterns` | `["url_patterns"]` | `single_signal` (`medium`) |
| 11 | Phishing (`INVENTED`) | URL-only Punycode IDN host on reserved `.test` TLD | `MEDIUM` | `20.0` | `url_patterns` | `["url_patterns"]` | `single_signal` (`medium`) |
| 12 | Phishing (`INVENTED`) | English corporate banking token & wire phishing email + `TEST-NET-1` IP URL | `HIGH` | `90.0` | `text_high_corroborated` | `["text_high_corroborated", "url_patterns"]` | `corroborated` (`high`) |

---

## Detailed Requests and Exact `/analyze` Outputs

### Example 1 — Benign Arabic SMS (branch appointment confirmation, `INVENTED`)

- **Intended class:** Benign (`1 of 3 benign`)
- **Note on real output:** The character model scores this routine Arabic appointment SMS at
  `probability = 0.14439404883634874` (above `high_threshold = 0.10124534067817578`). Under
  `decision-v2`, an uncorroborated text-model alert cannot produce `HIGH` on its own; it is
  capped at `verdict = "MEDIUM"` (`decisive_reason = "text_model_high_uncorroborated"`,
  finding `confidence = "single_signal"`), reflecting the known limitation noted in `SETUP.md`
  that routine Arabic bank/branch messages can still trigger uncorroborated text false alarms.
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: أهلاً بك، تم تأكيد موعد زيارة الفرع يوم الثلاثاء الساعة ١١ صباحاً. شكراً لتواصلك معنا.",
    "url": null,
    "sender_type": "company_name"
  }
  ```
- **Exact `/analyze` response fields (excluding variable `timing_ms`):**
  - `verdict`: `"MEDIUM"`
  - `final_score`: `20.0`
  - `decisive_reason`: `"text_model_high_uncorroborated"`
  - `supporting_signals`: `["text_model_high_uncorroborated"]`
  - `text_finding.probability`: `0.14439404883634874` (`score`: `14.44`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="sms_phishing"`, `severity="medium"`, `confidence="single_signal"`

---

### Example 2 — Benign English SMS (monthly statement notification, `INVENTED`)

- **Intended class:** Benign (`2 of 3 benign`)
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: Reminder: Your monthly statement for October is ready to view in the mobile app. Have a great day.",
    "url": null,
    "sender_type": "company_name"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"LOW"`
  - `final_score`: `9.27`
  - `decisive_reason`: `"no_warning_signs"`
  - `supporting_signals`: `[]`
  - `text_finding.probability`: `0.09268221457560284` (`score`: `9.27`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `[]` (no finding row is persisted for `LOW` verdicts)

---

### Example 3 — Benign English email text with documentation URL on `example.com` (`INVENTED`)

- **Intended class:** Benign (`3 of 3 benign`)
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: Please find the agenda for tomorrow's graduation project team meeting on our documentation page.",
    "url": "https://docs.example.com/agenda/meeting-notes",
    "sender_type": "unknown"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"LOW"`
  - `final_score`: `1.02`
  - `decisive_reason`: `"no_warning_signs"`
  - `supporting_signals`: `[]`
  - `checked_links[0].url`: `"https://docs.example.com/agenda/meeting-notes"`
  - `checked_links[0].patterns`: `[]`
  - `checked_links[0].url_model_probability`: `0.029786948652925145` (`url_model_threshold`: `0.9870690448552604`, `url_model_above_threshold`: `false`)
  - `text_finding.probability`: `0.010166020817408708` (`score`: `1.02`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `[]` (no finding row is persisted for `LOW` verdicts)

---

### Example 4 — Arabic banking credential & OTP phishing SMS with `example.com` link (`INVENTED`)

- **Intended class:** Phishing
- **INVENTED values:** the bank name `البنك الأهلي` appears only inside this `INVENTED` message.
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: عاجل من البنك الأهلي: تم إيقاف حسابك البنكي مؤقتاً. يرجى إدخال الرقم السري وكود التفعيل OTP فوراً لتحديث بياناتك عبر الرابط https://verify-account.example.com/auth",
    "url": null,
    "sender_type": "mobile_number"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"HIGH"`
  - `final_score`: `100.0`
  - `decisive_reason`: `"text_high_corroborated"`
  - `supporting_signals`: `["brand_claim_from_mobile_number", "text_high_corroborated", "text_keywords"]`
  - `checked_links[0].url`: `"https://verify-account.example.com/auth"`
  - `checked_links[0].url_model_probability`: `0.40064730644881846` (`url_model_above_threshold`: `false`)
  - `text_finding.probability`: `0.9999761494773918` (`score`: `100.0`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="sms_phishing"`, `severity="high"`, `confidence="corroborated"`

---

### Example 5 — English card suspension & OTP/PIN/CVV phishing SMS with `.test` link (`INVENTED`)

- **Intended class:** Phishing
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: Urgent security alert: Your bank card has been suspended due to unusual activity. Enter your OTP, PIN and CVV immediately at https://card-verify.example.test/restore",
    "url": null,
    "sender_type": "mobile_number"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"HIGH"`
  - `final_score`: `93.43`
  - `decisive_reason`: `"text_high_corroborated"`
  - `supporting_signals`: `["text_high_corroborated"]`
  - `checked_links[0].url`: `"https://card-verify.example.test/restore"`
  - `checked_links[0].url_model_probability`: `0.49133209542613504` (`url_model_above_threshold`: `false`)
  - `text_finding.probability`: `0.934337773383218` (`score`: `93.43`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="sms_phishing"`, `severity="high"`, `confidence="corroborated"`

---

### Example 6 — Arabic mobile-wallet prize & PIN/OTP phishing SMS with urgent callback (`INVENTED`)

- **Intended class:** Phishing
- **INVENTED values:** the brand name `فودافون كاش` and the phone number `01000000000` are
  `INVENTED` (all zeros, not a subscriber number). The number keeps the Egyptian mobile format
  because the urgent-callback signal (`has_phone_or_short_link_with_urgent_action`) only recognises
  that format: with a non-numeric placeholder the same request returns `LOW` instead of `HIGH`.
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: مبروك فودافون كاش! ربحت جائزة نقدية 10000 جنيه. أرسل الرقم السري وكود التأكيد OTP فوراً أو اتصل الآن 01000000000 قبل إيقاف المحفظة",
    "url": null,
    "sender_type": "mobile_number"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"HIGH"`
  - `final_score`: `90.0`
  - `decisive_reason`: `"text_high_corroborated"`
  - `supporting_signals`: `["text_high_corroborated"]`
  - `checked_links`: `[]`
  - `text_finding.probability`: `0.16259178837601462` (`score`: `16.26`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="sms_phishing"`, `severity="high"`, `confidence="corroborated"`

---

### Example 7 — English payroll credential phishing email with `userinfo` URL on `.test` (`INVENTED`)

- **Intended class:** Phishing
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: Subject: Final Warning — Payroll & Direct Deposit Verification. Dear employee, your corporate mailbox and payroll account will be locked in 2 hours. Confirm your password and one-time passcode at https://portal.example.test@login.verify.test/payroll",
    "url": "https://portal.example.test@login.verify.test/payroll",
    "sender_type": "unknown"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"HIGH"`
  - `final_score`: `90.0`
  - `decisive_reason`: `"text_high_corroborated"`
  - `supporting_signals`: `["text_high_corroborated", "url_patterns"]`
  - `checked_links[0].url`: `"https://login.verify.test/payroll"`
  - `checked_links[0].patterns`: `[["userinfo_in_url", 20, null]]`
  - `checked_links[0].url_model_probability`: `0.8656818155570113` (`url_model_above_threshold`: `false`)
  - `text_finding.probability`: `0.4571798746681206` (`score`: `45.72`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="sms_phishing"`, `severity="high"`, `confidence="corroborated"`

---

### Example 8 — Arabic parcel customs fee & card CVV/OTP phishing email on `example.com` (`INVENTED`)

- **Intended class:** Phishing
- **Note on real output:** The text model scores the Arabic customs-fee message at
  `probability = 0.9958633520144434` (`score = 99.59`), while `https://parcel-pay.example.com/checkout`
  has no structural pattern flag, brand match, or blacklist entry and scores below the v4 URL
  model threshold (`0.0991775689905284 < 0.9870690448552604`), and the phrasing does not trigger
  the strict `has_secret_request` regex. Consequently `/analyze` returns `verdict = "MEDIUM"`
  (`final_score = 79.0`, `decisive_reason = "text_model_high_uncorroborated"`,
  `confidence = "single_signal"`).
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: الموضوع: إشعار شحنة معلقة — البريد المصري. عزيزي العميل، لتسليم الطرد الخاص بك يرجى سداد رسوم الجمارك وإدخال رقم البطاقة والرقم السري CVV وكود OTP عبر https://parcel-pay.example.com/checkout",
    "url": "https://parcel-pay.example.com/checkout",
    "sender_type": "unknown"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"MEDIUM"`
  - `final_score`: `79.0`
  - `decisive_reason`: `"text_model_high_uncorroborated"`
  - `supporting_signals`: `["text_model_high_uncorroborated"]`
  - `checked_links[0].url`: `"https://parcel-pay.example.com/checkout"`
  - `checked_links[0].patterns`: `[]`
  - `checked_links[0].url_model_probability`: `0.0991775689905284` (`url_model_above_threshold`: `false`)
  - `text_finding.probability`: `0.9958633520144434` (`score`: `99.59`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="sms_phishing"`, `severity="medium"`, `confidence="single_signal"`

---

### Example 9 — URL-only exact blacklist match on reserved `example.com` (`INVENTED`)

- **Intended class:** Phishing
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": null,
    "url": "https://known-phish.example.com/login",
    "sender_type": null
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"HIGH"`
  - `final_score`: `95.0`
  - `decisive_reason`: `"blacklist_exact"`
  - `supporting_signals`: `["blacklist_exact"]`
  - `checked_links[0].url`: `"https://known-phish.example.com/login"`
  - `checked_links[0].blacklist.match_type`: `"exact"` (`score`: `95.0`, `matched_entry.source`: `"openphish"`)
  - `checked_links[0].patterns`: `[]` (`pattern_observations`: `[["suspicious_path_keyword", 8, null]]`)
  - `checked_links[0].url_model_probability`: `0.15051973905345822` (`url_model_above_threshold`: `false`)
  - `text_finding`: `null`
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="url_phishing"`, `severity="high"`, `confidence="confirmed"`

---

### Example 10 — URL-only RFC 5737 `TEST-NET-1` literal IPv4 host and non-standard port (`INVENTED`)

- **Intended class:** Phishing / Suspicious URL
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": null,
    "url": "http://192.0.2.44:8443/webmail/login",
    "sender_type": null
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"MEDIUM"`
  - `final_score`: `30.0`
  - `decisive_reason`: `"url_patterns"`
  - `supporting_signals`: `["url_patterns"]`
  - `checked_links[0].url`: `"http://192.0.2.44:8443/webmail/login"`
  - `checked_links[0].patterns`: `[["ip_address_host", 20, null], ["non_standard_port", 10, null]]`
  - `checked_links[0].pattern_observations`: `[["ip_address_host", 20, null], ["non_standard_port", 10, null], ["no_https", 8, null], ["suspicious_path_keyword", 8, null]]`
  - `checked_links[0].url_model_probability`: `0.9622416927285581` (`url_model_above_threshold`: `false`)
  - `text_finding`: `null`
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="url_phishing"`, `severity="medium"`, `confidence="single_signal"`

---

### Example 11 — URL-only Punycode IDN host on reserved `.test` TLD (`INVENTED`)

- **Intended class:** Phishing / Suspicious URL
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": null,
    "url": "https://xn--e1awd7f.example.test/account/verify",
    "sender_type": null
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"MEDIUM"`
  - `final_score`: `20.0`
  - `decisive_reason`: `"url_patterns"`
  - `supporting_signals`: `["url_patterns"]`
  - `checked_links[0].url`: `"https://xn--e1awd7f.example.test/account/verify"`
  - `checked_links[0].patterns`: `[["punycode_domain", 8, null]]`
  - `checked_links[0].pattern_observations`: `[["punycode_domain", 8, null], ["suspicious_path_keyword", 8, null]]`
  - `checked_links[0].url_model_probability`: `0.5971119792717183` (`url_model_above_threshold`: `false`)
  - `text_finding`: `null`
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="url_phishing"`, `severity="medium"`, `confidence="single_signal"`

---

### Example 12 — English corporate banking token & wire phishing email with `TEST-NET-1` IP URL (`INVENTED`)

- **Intended class:** Phishing
- **Request (`POST http://127.0.0.1/analyze`):**
  ```json
  {
    "text": "INVENTED: Urgent wire transfer & credential re-authentication required today. Your corporate banking token expired; verify your password, PIN and OTP code now at http://192.0.2.99:8080/token-sync to release the supplier payment.",
    "url": null,
    "sender_type": "unknown"
  }
  ```
- **Exact `/analyze` response fields:**
  - `verdict`: `"HIGH"`
  - `final_score`: `90.0`
  - `decisive_reason`: `"text_high_corroborated"`
  - `supporting_signals`: `["text_high_corroborated", "url_patterns"]`
  - `checked_links[0].url`: `"http://192.0.2.99:8080/token-sync"`
  - `checked_links[0].patterns`: `[["ip_address_host", 20, null], ["non_standard_port", 10, null]]`
  - `checked_links[0].url_model_probability`: `0.9767611362425688` (`url_model_above_threshold`: `false`)
  - `text_finding.probability`: `0.8881563692672867` (`score`: `88.82`, `model`: `"tfidf_lightgbm"`, `version`: `"023808d71047b76b"`)
  - `analysis_complete`: `true`
  - `checks_unavailable`: `[]`
  - `policy_version`: `"decision-v2"`
  - Recorded `FindingRecord`: `engine_name="phishing.analyze"`, `kind="sms_phishing"`, `severity="high"`, `confidence="corroborated"`
