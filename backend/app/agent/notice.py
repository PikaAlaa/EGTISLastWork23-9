"""The bilingual employee notice shown at pairing (design windows-agent-lan-v1 §7.4, version `pdpl-notice-v1`).

The text is the team's DRAFT from the design document. It is an engineering transparency notice built around
data minimisation. It has NOT been checked against the official text of Egyptian Law No. 151 of 2020 or by legal
counsel (design §12 L1-L4), and the Arabic text still needs a review by an Arabic speaker. The organisation and
data-protection-contact placeholders in square brackets must be filled in by the operator before real use.

Pairing refuses to continue unless the user types `yes` or `موافق` exactly (case and spaces ignored for `yes`).
"""
from __future__ import annotations

from app.services.agent_schemas import NOTICE_VERSION

ACCEPT_WORDS = ('yes', 'موافق')

NOTICE_EN = """\
Employee Privacy and Data Processing Notice — ETIS Endpoint Agent (v1)

1. Controller and Purpose: [Organization Name / DPO Contact Placeholder] operates
the Egyptian Threat Intelligence System (ETIS) on the internal company LAN solely for
defensive cybersecurity monitoring (detecting malware, command-and-control traffic and
host compromise indicators). ETIS is not used for employee productivity tracking,
attendance monitoring or automated disciplinary decisions.

2. What Runs on Your PC: The ETIS agent runs under your standard Windows user account
without administrator privileges. When invoked, it reads locally available Windows event
exports (host.windows), executable (PE) files in configured folders (malware.files),
and local connection snapshots or exported DNS/firewall logs (network.windows).

3. What Is Sent to the Company LAN Server (Findings Only):
Only when a detection rule or model flags a security event does the agent send a structured
finding-v1 record over encrypted LAN HTTPS to the internal ETIS server. Each record
contains:
- Detection rule ID, severity, categorical confidence, reason codes and timestamps;
- Keyed HMAC-SHA-256 pseudonyms for the device (device_ref), account (account_ref) and
  flagged file path (path_ref), plus general file location class (e.g. downloads,
  program_files); the server re-wraps device and account pseudonyms with a server-only
  key (srv:) before storage;
- SHA-256 hashes (value=null) of alerted remote IP addresses, alerted domains and
  alerted executable files;
- Coverage counts (how many records were checked and which log sources were visible).

4. What Never Leaves Your PC:
The agent never transmits or stores on the server:
- Raw event logs, firewall logs or connection tables;
- Your non-alerting browsing or DNS history;
- File contents, document text, email bodies or script text;
- Your plaintext Windows username, computer name, full file paths or command lines.

5. No Remote Control or Deletion: The ETIS server cannot run commands on your PC,
read files remotely, block connections, or quarantine/delete your files.

6. Retention and Your Controls: Agent Findings are deleted from the LAN server
according to the per-engine retention settings (ETIS_HOST_RETENTION_DAYS,
ETIS_MALWARE_RETENTION_DAYS, ETIS_NETWORK_RETENTION_DAYS, each defaulting to 30 days).
On your PC, you can view this notice (python -m etis_agent notice), inspect the local
offline queue (python -m etis_agent status), disable optional user scheduling
(python -m etis_agent schedule --disable), or uninstall the agent and wipe its local
data at any time without administrator rights (python -m etis_agent uninstall). For
privacy inquiries or requests under Egyptian Law No. 151 of 2020 (Personal Data Protection
Law), contact [DPO / Security Contact Placeholder].
"""

NOTICE_AR = """\
إشعار خصوصية الموظفين ومعالجة البيانات — وكيل نظام ETIS على أجهزة Windows (الإصدار الأول v1)

١. جهة التحكم والغرض من المعالجة: تشغّل [اسم المؤسسة / بيانات التواصل مع مسؤول حماية البيانات]
نظام معلومات التهديدات المصري (ETIS) داخل الشبكة المحلية للمؤسسة (LAN) حصرياً لأغراض الأمن
السيبراني الدفاعي (رصد البرمجيات الخبيثة، واتصالات التحكم والسيطرة، ومؤشرات اختراق الأجهزة).
لا يُستخدم النظام لمراقبة إنتاجية الموظفين أو الحضور أو اتخاذ قرارات تأديبية آلية.

٢. ما الذي يعمل على جهازك محلياً: يعمل وكيل ETIS بصلاحيات حساب المستخدم العادي دون صلاحيات
المسؤول (Administrator). عند تشغيله، يفحص محلياً ملفات سجلات أحداث Windows المتاحة
(host.windows)، والملفات التنفيذية (PE) في المجلدات المحددة (malware.files)، ولقطات
الاتصالات أو سجلات DNS وجدار الحماية المصدّرة (network.windows).

٣. ما الذي يُرسل إلى خادم الشبكة المحلية (النتائج Findings فقط):
فقط عند تطابق قاعدة كشف أمنية، يرسل الوكيل سجل نتيجة مهيكل (finding-v1) عبر اتصال HTTPS
مشفر ومثبّت الشهادة إلى خادم ETIS الداخلي. يتضمن السجل فقط:
- معرّف قاعدة الكشف، ومستوى الخطورة، ومستوى الثقة الفئوي، وأكواد الأسباب، والتوقيت؛
- معرّفات مستعارة مشفرة بمفتاح (HMAC-SHA-256) للجهاز (device_ref) والحساب (account_ref)
  ومسار الملف المرصود (path_ref)، مع فئة موقع الملف العامة (مثل downloads أو program_files)،
  ويعيد الخادم تغليف معرّفات الجهاز والحساب بمفتاح خاص بالخادم (srv:) قبل أي تخزين؛
- بصمات SHA-256 فقط (value=null) لعناوين IP الخارجية أو النطاقات أو الملفات التنفيذية التي
  أطلقت تنبيهاً؛
- إحصاءات التغطية (عدد السجلات المفحوصة والمصادر المرئية أو غير المرئية).

٤. ما الذي لا يغادر جهازك أبداً:
لا يرسل الوكيل ولا يخزن الخادم إطلاقاً:
- ملفات السجلات الخام أو جداول الاتصالات؛
- سجل التصفح أو استعلامات DNS التي لم تطلق تنبيهاً؛
- محتويات الملفات أو النصوص أو رسائل البريد أو نصوص البرمجيات النصية؛
- اسم المستخدم أو اسم الجهاز أو المسارات الكاملة للملفات أو أسطر الأوامر بصورتها النصية.

٥. عدم وجود تحكم عن بُعد أو حذف: لا يملك خادم ETIS أي قدرة على تنفيذ أوامر على جهازك، أو
قراءة ملفاتك عن بُعد، أو حظر الاتصالات، أو حجز أو حذف أي ملف.

٦. مدة الاحتفاظ وحقوقك: تُحذف نتائج الوكيل من خادم الشبكة المحلية وفق إعدادات الاحتفاظ الخاصة
بكل محرك (ETIS_HOST_RETENTION_DAYS وETIS_MALWARE_RETENTION_DAYS
وETIS_NETWORK_RETENTION_DAYS، وافتراضياً ٣٠ يوماً لكل منها). يمكنك في أي وقت دون صلاحيات
المسؤول عرض هذا الإشعار (python -m etis_agent notice)، أو فحص طابور الانتظار المحلي
(python -m etis_agent status)، أو إيقاف الجدولة الاختيارية
(python -m etis_agent schedule --disable)، أو إزالة الوكيل ومسح بياناته المحلية بالكامل
(python -m etis_agent uninstall). للاستفسارات المتعلقة بالخصوصية وفقاً لقانون حماية البيانات
الشخصية المصري رقم ١٥١ لسنة ٢٠٢٠، يُرجى التواصل مع [بيانات مسؤول حماية البيانات DPO].
"""


def notice_text() -> str:
    """Both languages, English first, as printed by `pair` and `notice`."""
    return f'{NOTICE_EN}\n\n{"-" * 60}\n\n{NOTICE_AR}\n'


def is_acknowledgement(answer: str | None) -> bool:
    """True only for an explicit `yes` or `موافق`. Anything else, including an empty answer, is a refusal."""
    if not isinstance(answer, str):
        return False
    return answer.strip().casefold() in ACCEPT_WORDS


__all__ = ['ACCEPT_WORDS', 'NOTICE_AR', 'NOTICE_EN', 'NOTICE_VERSION', 'is_acknowledgement', 'notice_text']