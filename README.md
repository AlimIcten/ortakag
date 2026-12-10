<div align="center">

# OrtakAğ

**Linux / CachyOS için yerel DHCP-DNS proxy ve Qt6 sistem tepsisi destekli halka açık Wi-Fi ve captive portal yardımcısı.**<br>
*Linux / CachyOS public Wi-Fi and captive portal helper with a local DHCP-DNS proxy and Qt6 tray app.*

[![CI](https://github.com/AlimIcten/ortakag/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AlimIcten/ortakag/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Qt6](https://img.shields.io/badge/PySide6-Qt6-41CD52?logo=qt&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Arch%20%C2%B7%20CachyOS%20%C2%B7%20KDE%20Plasma%206-1793D1?logo=archlinux&logoColor=white)

[Türkçe](#türkçe) · [English](#english)

</div>

<!-- Ekran görüntüsü / Screenshot: -->
<!-- ![OrtakAğ](assets/screenshot.png) -->

---

## Türkçe

**OrtakAğ**, CachyOS Linux (ve tüm Arch / NetworkManager tabanlı dağıtımlar + KDE Plasma 6) üzerinde kafe, otel, üniversite, havaalanı ve KYK gibi **captive portal (giriş/onay ekranı)** bulunan halka açık Wi-Fi ağlarına sorunsuz bağlanmak için geliştirilmiş masaüstü ve sistem tepsisi uygulamasıdır.

### Özellikler

- **Root gerektirmeyen yerel DHCP-DNS proxy (`127.0.0.1`)** — Sistem DNS ayarlarınızı bozmadan yalnızca portal tarayıcısının isteklerini doğrudan Wi-Fi ağının DHCP DNS sunucusundan çözümler.
- **Gömülü ephemeral captive portal tarayıcısı (Qt6 WebEngine)** — Oturum sonrası iz bırakmayan, HSTS/DoH engeline takılmayan, `target="_blank"` pencerelerini yakalayan ve internet açıldığında yeşil şeritle bildiren mini tarayıcı.
- **Harici temiz tarayıcı desteği** — `qt6-webengine` yoksa mevcut profilinize dokunmadan DoH ve HTTPS-Only kapalı geçici Chromium/Firefox/Cachy-Browser penceresi açar.
- **KDE Plasma 6 sistem tepsisi ve otomatik tespit** — Çoklu HTTP uç noktaları ve RFC 8908 (DHCP Option 114) desteğiyle arka planda captive portalları algılar.
- **Geri alınabilir tek tıkla CachyOS onarımları** — DNS önbelleği temizleme, geçici DHCP DNS modu, MAC sabitleme, IPv6 geçici kapatma, NM VPN duraklatma, DHCP yenileme; tüm geçici değişiklikler `~/.config/ortakag/backup_state.json` içinde yedeklenir ve tek tıkla geri alınabilir.

### Kurulum (CachyOS / Arch Linux)

```bash
git clone https://github.com/AlimIcten/ortakag.git
cd ortakag
chmod +x install.sh uninstall.sh
./install.sh
```

Paketleri elle kurmayı tercih ederseniz:

```bash
sudo pacman -S --needed python pyside6 qt6-webengine networkmanager
./install.sh --skip-deps
```

### Kullanım

```bash
ortakag                # Normal GUI başlatma
ortakag --tray         # Doğrudan sistem tepsisinde başlat
ortakag --open-portal  # Doğrudan giriş tarayıcısını aç
ortakag --check        # Terminal tanılama modu (GUI açmadan)
./uninstall.sh         # Kaldırma
```

### Geliştirme ve Testler

```bash
python3 -m unittest discover -s tests -v
```

### Proje Yapısı

```text
ortakag/          Çekirdek modüller (portal tespiti, yerel proxy, DNS, ağ onarımı) ve Qt6 arayüz
packaging/        Masaüstü kısayolu (.desktop) ve ikon dosyaları
scripts/          Yardımcı betikler
tests/            62 birim ve simülasyon testi
install.sh        Kurulum betiği
uninstall.sh      Kaldırma betiği
```

### Katkı, Güvenlik ve Lisans

- **Katkı:** [CONTRIBUTING.md](CONTRIBUTING.md) ve [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Güvenlik:** Açıkları herkese açık issue olarak bildirmeyin; [SECURITY.md](SECURITY.md) dosyasına bakın.
- **Lisans:** [GNU General Public License v3.0](LICENSE)
- **İletişim:** [@AlimIcten](https://github.com/AlimIcten)

---

## English

**OrtakAğ** is a desktop and system-tray helper for CachyOS / Arch Linux (NetworkManager + KDE Plasma 6) that makes signing into public Wi-Fi **captive portals** (cafes, hotels, airports, campuses) reliable without breaking your system DNS or browser profile.

### Features

- **Rootless local DHCP-DNS proxy (`127.0.0.1`)** — Resolves portal-browser traffic directly against the Wi-Fi network's DHCP DNS server without touching system DNS.
- **Embedded ephemeral portal browser (Qt6 WebEngine)** — Isolated session unaffected by HSTS/DoH, handles `target="_blank"` popups, and signals when internet access is restored.
- **Clean external browser fallback** — Launches a temporary Chromium/Firefox/Cachy-Browser profile with DoH and HTTPS-Only disabled if `qt6-webengine` is unavailable.
- **KDE Plasma 6 tray & automatic detection** — Multi-endpoint HTTP probes plus RFC 8908 (DHCP Option 114).
- **Reversible one-click network fixes** — DNS cache flush, temporary DHCP DNS, per-network MAC pinning, temporary IPv6 toggle, VPN pause, DHCP renew — backed up in `~/.config/ortakag/backup_state.json`.

### Installation & Usage

```bash
git clone https://github.com/AlimIcten/ortakag.git
cd ortakag
chmod +x install.sh uninstall.sh
./install.sh

ortakag --check        # CLI diagnostics
ortakag --tray         # Start in system tray
ortakag --open-portal  # Open captive portal browser directly
python3 -m unittest discover -s tests -v
```

### Contributing, Security & License

- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security:** See [SECURITY.md](SECURITY.md) (do not report vulnerabilities in public issues).
- **License:** [GNU General Public License v3.0](LICENSE)
- **Contact:** [@AlimIcten](https://github.com/AlimIcten)
