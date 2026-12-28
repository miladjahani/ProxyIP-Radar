# رادار پروکسی‌آی‌پی (ProxyIP Radar) — اپلیکیشن اندروید با هسته Rust

این پروژه بر اساس تحلیل معماری سرویس **CheckProxyIP** (`check.proxyip.cmliussss.net` / `cmliu/CF-Workers-CheckProxyIP`) طراحی و پیاده‌سازی شده است؛ با این تفاوت کلیدی که به جای محدودیت ۵۰ ساب‌ریکوئست Cloudflare Workers، از **هسته بومی Rust (Tokio + Rustls + DoH + JNI)** روی گوشی اندروید استفاده می‌کند.

## ویژگی‌های کلیدی
- **هسته نیتیو Rust (`rust-core/`)**:
  - پشتیبانی کامل از فرمت‌های `IPv4`, `IPv4:port`, `IPv6`, `[IPv6]:port`, `domain`, `domain:port`، قانون تغییر پورت `.tp<PORT>.` و استخراج خودکار از لینک‌هایی مثل `https://check.proxyip.cmliussss.net/?proxyip=147.45.117.151`.
  - رزولوشن همزمان رکوردهای `TXT`، `A` و `AAAA` از طریق Cloudflare DoH.
  - دو موتور تست قابل انتخاب + حالت ترکیبی (Hybrid):
    1. **بومی Rust Direct TLS**: اتصال مستقیم TCP+TLS به `IP:Port` با SNI جعلی به `ipv4.090227.xyz` و `ipv6.090227.xyz` و تشخیص IPv4 / IPv6 / Dual-Stack، پینگ واقعی، `colo`، کشور و ASN.
    2. **Worker API**: سازگار با `/check` سرویس `check.proxyip.cmliussss.net` یا هر `API_HOST` شخصی.
  - اسکن همزمان تا **۱۲۸ نخ (Concurrency)** با ارسال لحظه‌ای پیشرفت به رابط کاربری از طریق JNI.
- **بانک پیشفرض (422 دامنه پروکسی‌آی‌پی)**:
  - فایل `android-app/app/src/main/assets/default_proxyip_domains.json` شامل دامنه‌های تاییدشده جامعه (CMLiussss، BPB، NiREvil، FXXK، 090227، EdgeTunnel و...) به همراه ماتریس گسترده کشوری، دیتاسنتری (Cloudflare IATA Colo)، ارائه‌دهندگان ابری و پورت‌های `.tp<port>.`.
- **رابط کاربری فارسی راست‌به‌چپ (RTL)** با تم AMOLED نئون سبز (Jetpack Compose Material 3) و خروجی آماده برای VLESS (`&proxyip=` و `&p=`).
- **بیلد خودکار APK در GitHub Actions** (`.github/workflows/build-apk.yml`) بدون نیاز به کامپیوتر؛ قابل اجرا مستقیم از **Termux**.

## ساخت APK از طریق Termux + GitHub Actions
```bash
unzip ProxyIP-Radar-Android-Rust.zip -d ProxyIP-Radar
cd ProxyIP-Radar
bash scripts/termux_push.sh https://github.com/YOUR_USER/ProxyIP-Radar.git
```
