#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_SHARE_DIR="$HOME/.local/share/ortakag"
BIN_DIR="$HOME/.local/bin"
APPS_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"

SKIP_DEPS=0
for arg in "$@"; do
    case "$arg" in
        --skip-deps) SKIP_DEPS=1 ;;
        -h|--help)
            echo "Kullanım: ./install.sh [--skip-deps]"
            echo "  --skip-deps   pacman paket kurulumunu atlar"
            exit 0
            ;;
    esac
done

echo "==> OrtakAğ (CachyOS / Arch Linux) Kurulumu Başlıyor..."

if [[ "$SKIP_DEPS" -eq 0 ]]; then
    if command -v pacman >/dev/null 2>&1; then
        echo "==> Gerekli paketler pacman ile kontrol ediliyor (python, pyside6, qt6-webengine, networkmanager)..."
        sudo pacman -S --needed python pyside6 qt6-webengine networkmanager
    else
        echo "UYARI: pacman bulunamadı. Python 3, PySide6 ve Qt6 WebEngine paketlerini dağıtımınıza göre manuel kurun."
    fi
fi

echo "==> Uygulama dosyaları kopyalanıyor: $APP_SHARE_DIR"
rm -rf "$APP_SHARE_DIR"
mkdir -p "$APP_SHARE_DIR" "$BIN_DIR" "$APPS_DIR" "$ICON_DIR"
cp -r "$SCRIPT_DIR/ortakag" "$APP_SHARE_DIR/"

echo "==> Çalıştırılabilir başlatıcı oluşturuluyor: $BIN_DIR/ortakag"
cat > "$BIN_DIR/ortakag" <<'EOF'
#!/usr/bin/env bash
export PYTHONPATH="$HOME/.local/share/ortakag${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m ortakag "$@"
EOF
chmod +x "$BIN_DIR/ortakag"

echo "==> KDE Plasma uygulama menüsü ve ikon kuruluyor..."
cp "$SCRIPT_DIR/packaging/ortakag.svg" "$ICON_DIR/ortakag.svg"
sed "s|^Exec=ortakag$|Exec=$BIN_DIR/ortakag|" \
    "$SCRIPT_DIR/packaging/ortakag.desktop" > "$APPS_DIR/ortakag.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo ""
echo "Kurulum tamamlandı!"
echo "  - KDE Uygulama Menüsü'nden 'OrtakAğ' aratarak başlatabilirsiniz."
echo "  - Terminalden çalıştırmak için: $BIN_DIR/ortakag"
echo "  - Hızlı terminal tanılama için: $BIN_DIR/ortakag --check"

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *)
        echo ""
        echo "NOT: $BIN_DIR dizini PATH içinde görünmüyor."
        echo "Kısaca 'ortakag' yazabilmek için ~/.bashrc veya ~/.config/fish/config.fish içine ekleyin."
        ;;
esac
