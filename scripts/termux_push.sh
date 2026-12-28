#!/data/data/com.termux/files/usr/bin/bash
set -e
echo "🚀 آماده‌سازی و ارسال پروژه رادار پروکسی‌آی‌پی (Rust + Android) به گیت‌هاب..."
if [ -z "$1" ]; then
  echo "نحوه استفاده: bash scripts/termux_push.sh https://github.com/USERNAME/ProxyIP-Radar.git"
  exit 1
fi
git init
git branch -M main
git add .
git commit -m "feat: initial ProxyIP Radar Android app with Rust core & 350+ default domains"
git remote remove origin 2>/dev/null || true
git remote add origin "$1"
git push -u origin main --force
echo "✅ ارسال شد! وارد تب Actions در گیت‌هاب شوید تا فایل APK به صورت خودکار بیلد شود."
