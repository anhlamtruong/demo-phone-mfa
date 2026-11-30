#!/bin/bash
set -euo pipefail

# ── Colours ──────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

info()  { echo -e "${GREEN}✓${NC} $*"; }
warn()  { echo -e "${YELLOW}⚠${NC} $*"; }
fail()  { echo -e "${RED}✗${NC} $*"; exit 1; }

# ── Pre-flight ───────────────────────────────────────────────────────────
[[ "$(uname)" == "Darwin" ]] || fail "Chỉ chạy được trên macOS."

if ! xcode-select -p &>/dev/null; then
    fail "Cần Command Line Tools. Chạy: xcode-select --install"
fi
info "macOS + Command Line Tools OK"

if ! command -v swiftc &>/dev/null; then
    fail "swiftc không tìm thấy. Cài Command Line Tools."
fi
info "swiftc OK"

# ── uv + phone-harness ──────────────────────────────────────────────────
if ! command -v uv &>/dev/null; then
    warn "Cài uv…"
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
fi
info "uv OK"

if ! command -v phone-harness &>/dev/null; then
    info "Cài phone-harness…"
    uv tool install --python 3.12 phone-harness
fi
phone-harness config set platform ios  2>/dev/null || true
phone-harness config set telemetry false 2>/dev/null || true
info "phone-harness OK"

# ── Directories ──────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_SUPPORT="$HOME/Library/Application Support/MFADemo"
VENV="$APP_SUPPORT/venv"
BUILD_DIR="$SCRIPT_DIR/build"

PHONE_HARNESS_PYTHON="$(uv tool dir)/phone-harness/bin/python"
if [[ -x "$PHONE_HARNESS_PYTHON" ]]; then
    "$PHONE_HARNESS_PYTHON" "$SCRIPT_DIR/scripts/patch_phone_harness_ocr.py"
else
    warn "phone-harness không nằm trong uv tool env; bỏ qua bản vá Vision OCR."
fi

mkdir -p "$APP_SUPPORT"
mkdir -p "$BUILD_DIR"

# ── Python venv ──────────────────────────────────────────────────────────
if [[ ! -d "$VENV" ]]; then
    info "Tạo virtualenv…"
    python3 -m venv "$VENV"
fi

info "Cài Python packages…"
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet playwright openai python-dotenv

info "Cài Playwright Chromium…"
"$VENV/bin/python" -m playwright install chromium 2>/dev/null || warn "Playwright chromium đã cài hoặc lỗi nhẹ, tiếp tục."

info "Python venv OK"

# ── Copy backend + .env ──────────────────────────────────────────────────
cp "$SCRIPT_DIR/backend/demo.py" "$APP_SUPPORT/demo.py"
cp "$SCRIPT_DIR/backend/duo_reader.py" "$APP_SUPPORT/duo_reader.py"
cp "$SCRIPT_DIR/backend/duo_lister.py" "$APP_SUPPORT/duo_lister.py"
cp "$SCRIPT_DIR/backend/migrate.py" "$APP_SUPPORT/migrate.py"
cp "$SCRIPT_DIR/backend/authn8.py" "$APP_SUPPORT/authn8.py"
cp "$SCRIPT_DIR/backend/extract_secrets.py" "$APP_SUPPORT/extract_secrets.py"
cp "$SCRIPT_DIR/backend/qr_bridge.py" "$APP_SUPPORT/qr_bridge.py"
cp "$SCRIPT_DIR/backend/phone_sources.py" "$APP_SUPPORT/phone_sources.py"
cp "$SCRIPT_DIR/backend/phone_connection.py" "$APP_SUPPORT/phone_connection.py"
cp "$SCRIPT_DIR/backend/onboarding.py" "$APP_SUPPORT/onboarding.py"
info "backend → $APP_SUPPORT/"

if [[ -f "$SCRIPT_DIR/.env" ]]; then
    cp "$SCRIPT_DIR/.env" "$APP_SUPPORT/.env"
    info ".env → $APP_SUPPORT/"
elif [[ -f "$APP_SUPPORT/.env" ]]; then
    info ".env đã có trong $APP_SUPPORT/"
else
    warn "Chưa có .env — copy .env.example thành .env và điền thông tin."
    cp "$SCRIPT_DIR/.env.example" "$APP_SUPPORT/.env"
fi

# ── Compile SwiftUI app ──────────────────────────────────────────────────
APP_BUNDLE="$BUILD_DIR/MFA Demo.app"
MACOS_DIR="$APP_BUNDLE/Contents/MacOS"

rm -rf "$APP_BUNDLE"
mkdir -p "$MACOS_DIR"

info "Compile MFADemo…"
swiftc -parse-as-library \
    -o "$MACOS_DIR/MFADemo" \
    -framework SwiftUI \
    -framework AppKit \
    -target "$(uname -m)-apple-macosx13.0" \
    "$SCRIPT_DIR"/app/Sources/*.swift

cp "$SCRIPT_DIR/app/Info.plist" "$APP_BUNDLE/Contents/Info.plist"
info "MFA Demo.app → $BUILD_DIR/"

# ── Verify ───────────────────────────────────────────────────────────────
info "Kiểm tra demo.py…"
"$VENV/bin/python" "$APP_SUPPORT/demo.py" --help >/dev/null
info "demo.py --help OK"

# ── Offer to copy to /Applications ───────────────────────────────────────
echo ""
echo -e "${GREEN}Build thành công!${NC}"
echo ""
read -rp "Copy \"MFA Demo.app\" vào /Applications? [y/N] " yn
if [[ "$yn" =~ ^[Yy]$ ]]; then
    rm -rf "/Applications/MFA Demo.app"
    cp -R "$APP_BUNDLE" "/Applications/MFA Demo.app"
    info "Đã copy vào /Applications."
fi

# ── Manual steps ─────────────────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "${YELLOW}CÒN CẦN LÀM THỦ CÔNG:${NC}"
echo ""
echo "1. 📱 Ghép iPhone Mirroring:"
echo "   System Settings → iPhone Mirroring → thêm iPhone (cần iOS 18+)"
echo ""
echo "2. 🔐 Cấp quyền cho \"MFA Demo\":"
echo "   System Settings → Privacy & Security → Accessibility → bật MFA Demo"
echo "   System Settings → Privacy & Security → Screen Recording → bật MFA Demo"
echo ""
echo "3. 📲 Trên iPhone:"
echo "   • Mở Duo Mobile → Settings → tắt App Lock"
echo "   • Thêm tài khoản Facebook TOTP vào Duo (nếu chưa có)"
echo "   • Thêm tài khoản Google TOTP vào Duo (nếu chưa có)"
echo ""
echo "4. 📝 Điền .env:"
echo "   $APP_SUPPORT/.env"
echo "   (Xem .env.example để biết format)"
echo ""
echo "5. 🧪 Trước demo, chạy thử Facebook 1 lần để warm profile:"
echo "   Mở MFA Demo → bấm Demo Facebook → đăng nhập thủ công 1 lần"
echo "   nếu Facebook hỏi checkpoint / captcha."
echo ""
echo "6. 🔒 Lúc demo: khóa iPhone và đặt trên bàn (không mở khóa)."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
