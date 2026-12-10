# HAX_RESELLER

نظام مستقل لإدارة الموزعين والأرصدة ومفاتيح الوصول، بواجهة عربية RTL وتصميم أسود وأحمر.

## الوظائف
- دخول المدير ودخول الموزع بصلاحيات منفصلة.
- إنشاء موزعين وتوليد رمز دخول عشوائي يظهر مرة واحدة.
- إضافة رصيد أو خصمه مع منع الرصيد السالب.
- إنشاء مفاتيح بمدد مختلفة وعدد أجهزة محدد.
- عرض المفاتيح وحذف مفتاح محدد أو جميع مفاتيح الموزع.
- لوحة إحصائيات للمدير.

## التشغيل
يتطلب Node.js 20 أو أحدث.

```bash
npm install
cp .env.example .env
```

عدّل ملف `.env` على الخادم فقط:
- `JWT_SECRET`: سلسلة عشوائية لا تقل عن 48 حرفاً.
- `ADMIN_USERNAME`: اسم المدير.
- `ADMIN_PASSWORD`: كلمة مرور طويلة وفريدة لا تقل عن 14 حرفاً.
- `ALLOWED_ORIGINS`: اتركه فارغاً عند تقديم الواجهة والخادم من النطاق نفسه. عند فصل الواجهة، أضف أصلها الدقيق.

ثم شغّل:

```bash
npm start
```

افتح عنوان الخدمة في المتصفح. فحص الحالة متاح في `/health`.

## حفظ البيانات
يخزن الخادم البيانات في `data/store.json` خارج مجلد الواجهة. استخدم مساحة تخزين دائمة على منصة الاستضافة، واضبط `DATA_FILE` عند الحاجة. لا ترفع مجلد `data` أو ملف `.env` إلى GitHub.

## واجهات API
- `POST /api/auth/admin/login`
- `POST /api/auth/reseller/login`
- `GET /api/admin/overview`
- `GET/POST /api/admin/resellers`
- `PATCH /api/admin/resellers/:id/balance`
- `DELETE /api/admin/resellers/:id`
- `DELETE /api/admin/keys`
- `GET /api/reseller/me`
- `GET/POST /api/reseller/keys`
- `DELETE /api/reseller/keys/:id`

جميع عمليات الإدارة تتطلب Bearer token وصلاحية مناسبة.

## التحقق من Offerwall.me
ملف إثبات الملكية محفوظ داخل `public/6b07676202e2d8f6a3d4295f.html`، ويُقدَّم من المسار `/6b07676202e2d8f6a3d4295f.html` بعد نشر آخر نسخة من المستودع.

## بوابة مكافأة الرابط المختصر
- ابدأ جلسة مطالبة عبر `POST /api/public/claim/start`؛ لا يلزم Cloudflare Turnstile.
- يستدعي الخادم Offerwall.me Shortlinks API بهوية مستخدم موقعة HMAC-SHA256.
- لا يُصدر المفتاح إلا بعد Postback من Offerwall.me بحالة `status=1` ونوع `offer_type=shortlink` وتوقيع MD5 صحيح.
- كل معرّف معاملة يُعالج مرة واحدة؛ وتُعالج عمليات العكس `status=2` على المفتاح المرتبط بالمعاملة نفسها فقط.
- حد بدء الجلسات خمس محاولات لكل IP في الساعة، وحالة الجلسة تُفحص عبر `POST /api/public/claim/status`.

إعدادات Railway المطلوبة: `OFFERWALLME_PUBLIC_API_KEY` و`OFFERWALLME_PRIVATE_SECRET` و`OFFERWALLME_BEARER_TOKEN`. اضبط Postback الخاص بـ Shortlinks في إعدادات الـ Placement على `https://haxreseller-production.up.railway.app/api/public/offerwallme/postback`. لا توجد حاجة إلى متغيرات Turnstile.

## التكامل الخارجي
هذا النظام ينشئ ويدير مفاتيحه داخل مخزن بياناته المستقل. لم يتم ربطه بعد بخادم التحقق الخارجي أو نظام اشتراكات Happ؛ تتم إضافة ذلك بعد تحديد واجهات API وروابطك المعتمدة.

**لا توجد كلمات مرور أو رموز API افتراضية داخل الكود.**


## مركز الأمان والنسخ الاحتياطي

أُضيفت واجهات إدارة أمنية إلى لوحة المدير الحالية، من دون تغيير مسارات API القديمة أو قاعدة ربط المفتاح بجهاز واحد.

### متغيرات Railway الإضافية

أضف هذه المتغيرات إلى خدمة `HAX_RESELLER` في Railway:

| المتغير | القيمة |
|---|---|
| `BACKUP_ENCRYPTION_KEY` | مفتاح عشوائي مكوّن من 64 خانة hex بالضبط (32 بايت) |
| `TELEGRAM_BOT_TOKEN` | مرجع Railway إلى `HAX_BOT.BOT_TOKEN` |
| `TELEGRAM_CHAT_IDS` | مرجع Railway إلى `HAX_BOT.ADMIN_IDS` |

استخدم مراجع Railway بهذا الشكل، ولا تنسخ الأسرار إلى GitHub:

```text
TELEGRAM_BOT_TOKEN=${{HAX_BOT.BOT_TOKEN}}
TELEGRAM_CHAT_IDS=${{HAX_BOT.ADMIN_IDS}}
```

يمكن توليد مفتاح النسخ الاحتياطي محلياً بأمر `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`. احفظ القيمة في مدير كلمات مرور آمن؛ فقدانها يعني عدم القدرة على فك النسخ القديمة. لا تضعها في ملف عام أو ترسلها في Telegram.

إذا لم يتم ضبط `BACKUP_ENCRYPTION_KEY` أو كانت صيغته خاطئة، تتعطل النسخ الاحتياطية عمداً ولا ينشئ الخادم نسخاً غير مشفرة.

### مواقع النسخ الاحتياطي

- المسار: بجانب ملف البيانات داخل وحدة التخزين الدائمة، عادةً `/app/data/backups`.
- النسخ اليومية تلقائية، ويجري فحصها كل ساعة.
- الحد الأقصى: آخر 30 نسخة.
- النسخ مضغوطة بـ GZIP ومشفرة بـ AES-256-GCM؛ يتضمن الملف ترويسة `HAXBK1` ثم IV عشوائياً بطول 12 بايت، ثم وسم المصادقة بطول 16 بايت، ثم النص المشفر.
- النسخ لا تُرسل إلى Telegram.

### واجهات مركز الأمان

كل هذه المسارات تتطلب Bearer token للمدير:

- `GET /api/admin/security/overview` ملخص الحالة والإحصائيات.
- `GET /api/admin/security/events?limit=50` سجل الأحداث، والحد الأعلى للدفعة 200.
- `GET /api/admin/security/devices` حالة ربط كل مفتاح بجهاز Happ؛ لا يعرض HWID أو رابط الاشتراك أو المفتاح الكامل.
- `POST /api/admin/security/keys/:id/unlink` إلغاء ربط جهاز المفتاح وإبطال رابط Happ القديم.
- `POST /api/admin/security/backup` إنشاء نسخة مشفرة يدوياً.
- `GET /api/admin/security/backup/list` قائمة النسخ.
- `GET /api/admin/security/backup/:id/download` تنزيل نسخة مشفرة.
- `POST /api/admin/security/backup/:id/restore` استعادة نسخة بعد إرسال JSON body: `{"confirm":"RESTORE"}`. ينشئ الخادم نسخة أمان قبل الاستعادة.
- `GET /api/admin/security/health` اختبار واجهة الخادم ووحدة التخزين وإعدادات التنبيه والنسخ.

### تنبيهات Telegram

تستخدم التنبيهات البوت الحالي. ترسل تفاصيل محدودة: نوع الحدث، آخر أربعة أحرف من المفتاح، والوقت. يوجد حد تهدئة لكل حدث/مفتاح لتقليل الرسائل المتكررة. لا تُرسل كلمات المرور أو رموز الوصول أو عناوين الاشتراك أو HWID إلى Telegram.

### اختبار الأدوات

شغّل `npm test` لتشغيل اختبارات التنقية وسعة سجل التدقيق والتشفير وفك التشفير وإلغاء ربط الجهاز. كما يمكن التحقق من بناء ملف الخادم عبر `node --check server.js`.

**استعادة يدوية:** استخدم نقطة Restore من لوحة الإدارة بعد تنزيل النسخة المطلوبة. احتفظ دائماً بنسخة من `BACKUP_ENCRYPTION_KEY خارج Railway قبل الاعتماد على النسخ المشفرة.

## تكامل Cloudflare Pages دون سرّ يدوي

يدعم إصدار Cloudflare الخاص بـ HAX_NON_ROOT مسارات الواجهة العامة التالية دون ضبط `HAX_SITE_PROXY_SECRET` في Cloudflare:
- `GET /api/public/site/visit` تسجيل الزيارة ومعرّف الزائر.
- `GET /api/public/site/access-check` فحص الحظر وحالة VPN.
- `GET /api/public/maintenance` فحص وضع الصيانة.
- `POST /api/check` و`POST /api/verify` التحقق من المفاتيح.

يجب أن يرسل Cloudflare Worker ترويسات `X-Hax-Client-IP` و`X-Hax-Visitor-ID`. يعرض `GET /health` خصائص `siteProxyAuth` و`publicSiteTracking` و`publicSiteAccessCheck` حتى يستطيع Worker تشخيص توافق إصدار الخادم.

**حدود وضع عدم وجود السر:** ترويسات IP والزائر في هذا الوضع ليست توقيعاً تشفيرياً؛ يمكن نظرياً تزويرها عند الاتصال المباشر بعنوان Railway. لذلك تبقى واجهات إدارة المدير والموزع محمية برمز Bearer، وتظل مسارات إدارة مركز الأمان الداخلية محمية بالبوابة الخاصة. لا تكشف تلك المسارات عبر Worker عام.

إذا كان `HAX_SITE_PROXY_SECRET` مستخدماً بالفعل بين خدمتي `HAX_PASSWORD` و`HAX_RESELLER`، اتركه في Railway حتى لا تتعطل أدوات الإدارة الداخلية. لا تحتاج إلى نسخ هذا السر إلى Cloudflare Pages.



## مفاتيح HAPP REDLINE الخاصة بالموقع

يوفر هذا الإصدار مساحة مفاتيح منفصلة لموقع HAPP REDLINE بصيغة `HAX-XXXX-XXXX`، ولا يضيف هذه المفاتيح إلى `store.keys`. لذلك:
- لا تظهر في واجهات `/api/admin/keys` أو `/api/reseller/keys`.
- لا يستطيع الموزعون إنشاءها أو رؤيتها أو استخدامها لتطبيق HAX_NON_ROOT.
- تنشئها لوحة المدير فقط، أو بوت Telegram من زر **مفاتيح موقع HAPP REDLINE** المخصص للمديرين.
- مدة الصلاحية تبدأ من أول تفعيل، ويرتبط المفتاح بأول جهاز يستخدمه.
- يخزن الخادم بصمة SHA-256 للرمز ولا يخزن الرمز الخام؛ يظهر الرمز الكامل مرة واحدة عند الإنشاء فقط.
- يستطيع المدير عرض حالة المفتاح وإيقافه أو إعادة تفعيله قبل الانتهاء أو حذفه.

### واجهات HAPP

- `POST /api/admin/happ-site/keys` إنشاء 1–50 مفتاحاً (مدير فقط؛ يعيد الأكواد مرة واحدة).
- `GET /api/admin/happ-site/keys` قائمة مختصرة (مدير فقط؛ لا تعيد الأكواد الكاملة).
- `PATCH /api/admin/happ-site/keys/:id` تفعيل/إيقاف مفتاح (مدير فقط).
- `DELETE /api/admin/happ-site/keys/:id` حذف مفتاح (مدير فقط).
- `POST /api/public/happ-site/verify` تحقق الموقع، محمي بسر بوابة مستقل وربط جهاز واحد.

### إعداد بوابة Cloudflare

أضف متغيراً سرياً باسم `HAPP_SITE_GATEWAY_SECRET` إلى خدمة `HAX_RESELLER` في Railway، ثم أضف القيمة نفسها كـ Secret باسم `HAPP_SITE_GATEWAY_SECRET` في إعدادات مشروع Cloudflare Pages الخاص بموقع HAPP REDLINE. يجب أن تكون القيمة عشوائية بطول لا يقل عن 48 حرفاً؛ يمكن توليدها محلياً عبر `openssl rand -hex 32`. لا تضعها في ملفات HTML/JS أو في GitHub. عند غياب هذا السر، يفشل مسار HAPP الجديد مغلقاً ولا يؤثر على مسارات HAX القديمة.
