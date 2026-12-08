# OrtakAğ — CachyOS / Linux Halka Açık Wi-Fi ve Captive Portal Yardımcısı

**OrtakAğ**, CachyOS Linux (ve tüm Arch/NetworkManager tabanlı dağıtımlar + KDE Plasma 6) üzerinde kafe, otel, üniversite, havaalanı, KYK vb. **captive portal (giriş/onay ekranı)** bulunan halka açık Wi-Fi ağlarına sorunsuz bağlanmak için geliştirilmiş açık kaynaklı bir masaüstü + sistem tepsisi uygulamasıdır.

## Linux / CachyOS'ta Captive Portal Sayfaları Neden Açılmaz?
1. **Tarayıcı HTTPS-Only / HSTS / DoH (DNS-over-HTTPS):** Modern tarayıcılar HTTP isteklerini otomatik HTTPS'e yükseltir veya yerel yönlendirici DNS'ini atlayarak giriş yönlendirmesini yakalayamaz.
2. **Özel DNS (`1.1.1.1`, `9.9.9.9`) veya `systemd-resolved` DNSSEC / DoT:** Captive portallar geçici olarak sahte DNS yanıtı verir; DNSSEC veya harici DNS bunu engeller.
3. **Aktif VPN / Kill-Switch:** Yerel ağ geçidine erişimi bloke eder.
4. **MAC Rastgeleleştirme:** Oturumu MAC adresine bağlayan otel/kampüs/KYK ağlarında bağlantının sürekli kopmasına yol açar.
5. **Eksik NetworkManager `connectivity` yapılandırması:** KDE Plasma giriş bildirimini tetikleyemez.

## OrtakAğ Nasıl Çözer?
- **Root Gerektirmeyen Yerel DHCP-DNS Proxy (`127.0.0.1`):** Sistem DNS ayarlarınızı bozmadan yalnızca portal tarayıcısının isteklerini doğrudan Wi-Fi ağının DHCP DNS sunucusundan çözümler.
- **Gömülü Ephemeral Captive Portal Tarayıcısı (Qt6 WebEngine):** Oturum sonrası iz bırakmayan, HSTS/DoH engeline takılmayan, `target="_blank"` pencerelerini yakalayan, isteğe bağlı kendinden imzalı portal sertifikalarını kabul eden ve internet açıldığı anda yeşil şeritle haber veren mini tarayıcı.
- **Harici Temiz Tarayıcı Desteği:** `qt6-webengine` yoksa (veya tercih ederseniz) mevcut profilinize dokunmadan DoH ve HTTPS-Only kapalı geçici Chromium/Firefox/Cachy-Browser penceresi açar.
- **KDE Plasma 6 Sistem Tepsisi & Otomatik Tespit:** Çoklu HTTP uç noktaları ve RFC 8908 (DHCP Option 114) desteğiyle arka planda captive portalları algılar ve bildirim gösterir.
- **Geri Alınabilir Tek Tıkla CachyOS Onarımları:** DNS önbelleği temizleme, geçici DHCP DNS modu, bu Wi-Fi ağında MAC sabitleme, IPv6'yı geçici kapatma, NM VPN'leri duraklatma, DHCP yenileme ve NetworkManager portal desteği kurulumu — tüm geçici değişiklikler `~/.config/ortakag/backup_state.json` içinde yedeklenir ve tek tıkla geri alınabilir.

---

## CachyOS Linux Kurulumu

Proje klasörünü CachyOS bilgisayarınıza kopyaladıktan sonra terminalde şu komutları çalıştırın:

```bash
chmod +x install.sh uninstall.sh
./install.sh
```

Kurulum betiği:
1. Gerekli resmi Arch/CachyOS paketlerini kurar: `python`, `pyside6`, `qt6-webengine`, `networkmanager`
2. Uygulamayı `~/.local/share/ortakag` içine ve çalıştırıcıyı `~/.local/bin/ortakag` yoluna yerleştirir
3. KDE Plasma Uygulama Menüsü'ne **OrtakAğ** kısayolunu ve vektörel ikonunu ekler

> **Not:** Paketleri elle kurmayı tercih ederseniz önce `sudo pacman -S --needed python pyside6 qt6-webengine networkmanager` çalıştırıp ardından `./install.sh --skip-deps` kullanabilirsiniz.

---

## Kullanım

- **KDE Uygulama Menüsü:** Başlat menüsünden **OrtakAğ** yazıp açın.
- **Terminalden Normal Başlatma:**
  ```bash
  ortakag
  ```
- **Doğrudan Sistem Tepsisinde Başlatma:**
  ```bash
  ortakag --tray
  ```
- **Doğrudan Giriş Tarayıcısını Açma:**
  ```bash
  ortakag --open-portal
  ```
- **Terminal Tanılama Modu (GUI açmadan):**
  ```bash
  ortakag --check
  ```

### Birim Testlerini Çalıştırma (CachyOS üzerinde)
```bash
python -m unittest discover -s tests -v
```

### Kaldırma
```bash
./uninstall.sh
```

---

## İlk Test İçin Önerilen Akış (CachyOS'ta)
1. `./install.sh` ile kurulumu yapın.
2. Önce `ortakag --check` çalıştırıp ağınızın (Wi-Fi arayüzü, DHCP DNS, `systemd-resolved`, VPN, NetworkManager) doğru okunduğunu görün.
3. `ortakag` ile arayüzü açın; sistem tepsisinde renkli Wi-Fi simgesi görünecektir.
4. Bir ortak Wi-Fi ağına bağlandığınızda **Captive Portal Giriş Sayfasını Aç** düğmesine tıklayın ve giriş yapın; internet açıldığında üst şerit otomatik yeşile dönecektir.
