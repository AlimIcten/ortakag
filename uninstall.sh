#!/usr/bin/env bash
set -euo pipefail

echo "==> OrtakAğ kaldırılıyor..."
rm -rf "$HOME/.local/share/ortakag"
rm -f "$HOME/.local/bin/ortakag"
rm -f "$HOME/.local/share/applications/ortakag.desktop"
rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/ortakag.svg"
rm -f "$HOME/.config/autostart/ortakag.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi

echo "OrtakAğ kullanıcı dizininden kaldırıldı."
echo "Not: Yedek ayarlar ~/.config/ortakag/ altında saklanır; isterseniz elle silebilirsiniz."
