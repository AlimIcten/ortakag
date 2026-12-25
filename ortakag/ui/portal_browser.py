"""Gömülü Captive Portal Mini Tarayıcısı (Qt6 WebEngine + Harici Tarayıcı Yedeği).

Özellikler:
- Ephemeral (oturum sonrası iz bırakmayan) off-the-record tarayıcı profili.
- Yerel DHCP-DNS proxy üzerinden çözülerek DoH / HSTS / DNSSEC engellerini aşar.
- `target="_blank"` açılır pencereleri aynı pencerede açar (otel/KYK portalları için kritik).
- İsteğe bağlı olarak kendinden imzalı captive portal SSL sertifikalarını kabul eder.
- Arka planda internet bağlantısı sağlandığında kullanıcıyı anında yeşil şeritle bilgilendirir.
"""

from __future__ import annotations

import re
from typing import Callable

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from ortakag.core.browser_launcher import launch_clean_external_browser
from ortakag.core.local_proxy import LocalDhcpDnsProxy
from ortakag.core.url_utils import sanitize_portal_url
from ortakag.ui.icons import make_status_icon

try:
    from PySide6.QtWebEngineCore import (
        QWebEngineCertificateError,
        QWebEnginePage,
        QWebEngineProfile,
        QWebEngineSettings,
    )
    from PySide6.QtWebEngineWidgets import QWebEngineView

    WEBENGINE_AVAILABLE = True
except ImportError:
    WEBENGINE_AVAILABLE = False


if WEBENGINE_AVAILABLE:

    class PortalWebPage(QWebEnginePage):
        """Captive portal oturumları için özelleştirilmiş QWebEnginePage."""

        cert_event = Signal(str)

        def __init__(
            self,
            profile: QWebEngineProfile,
            allow_self_signed_fn: Callable[[], bool],
            parent: QWidget | None = None,
        ) -> None:
            super().__init__(profile, parent)
            self._allow_self_signed_fn = allow_self_signed_fn
            self.certificateError.connect(self._on_certificate_error)

        def _on_certificate_error(self, error: QWebEngineCertificateError) -> None:
            url_str = error.url().toString()
            desc = error.description()
            if self._allow_self_signed_fn() and error.isOverridable():
                error.acceptCertificate()
                self.cert_event.emit(
                    f"Geçici portal SSL sertifikası kabul edildi: {url_str} ({desc})"
                )
            else:
                error.rejectCertificate()
                self.cert_event.emit(
                    f"SSL sertifikası reddedildi: {url_str} ({desc})"
                )

        def createWindow(self, _window_type: QWebEnginePage.WebWindowType) -> QWebEnginePage:
            # Bazı ortak ağ portalları giriş düğmesini yeni sekmede açar; aynı sayfada yakala
            return self


_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?![0-9]+(?:/|$))")


class CaptivePortalWindow(QMainWindow):
    """Captive portal giriş ekranı penceresi."""

    check_connectivity_requested = Signal()
    log_message = Signal(str)
    dhcp_dns_toggled = Signal(bool)

    def __init__(
        self,
        proxy: LocalDhcpDnsProxy,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._proxy = proxy
        self._detected_url = "http://neverssl.com/"
        self._gateway_url = ""

        self.setWindowTitle("OrtakAğ — Captive Portal Giriş Tarayıcısı")
        self.setWindowIcon(make_status_icon("portal", 48))
        self.resize(1020, 740)

        central = QWidget(self)
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Üst araç çubuğu
        self._build_toolbar()

        # Durum şeridi (Portal bekleniyor / İnternet bağlandı)
        self._banner = QWidget(self)
        banner_layout = QHBoxLayout(self._banner)
        banner_layout.setContentsMargins(12, 8, 12, 8)
        self._banner_label = QLabel(
            "Captive portal oturumu: Sistem DNS/DoH atlanarak yerel ağ üzerinden yükleniyor."
        )
        self._banner_label.setWordWrap(True)
        banner_layout.addWidget(self._banner_label, 1)

        self._btn_recheck = QPushButton("Bağlantıyı Doğrula")
        self._btn_recheck.clicked.connect(self.check_connectivity_requested.emit)
        banner_layout.addWidget(self._btn_recheck)

        self._btn_close_done = QPushButton("Pencereyi Kapat")
        self._btn_close_done.setVisible(False)
        self._btn_close_done.clicked.connect(self.close)
        banner_layout.addWidget(self._btn_close_done)
        layout.addWidget(self._banner)
        self._set_banner_mode("portal")

        # Seçenek şeridi
        opts_bar = QWidget(self)
        opts_layout = QHBoxLayout(opts_bar)
        opts_layout.setContentsMargins(10, 6, 10, 6)

        self._chk_dhcp_dns = QCheckBox("Yerel DHCP DNS Proxy Kullan (Önerilen)")
        self._chk_dhcp_dns.setChecked(self._proxy.use_dhcp_dns)
        self._chk_dhcp_dns.toggled.connect(self._on_dhcp_dns_toggled)
        opts_layout.addWidget(self._chk_dhcp_dns)

        self._chk_allow_ssl = QCheckBox("Portal kendinden imzalı SSL sertifikalarına geçici izin ver")
        self._chk_allow_ssl.setChecked(True)
        opts_layout.addWidget(self._chk_allow_ssl)

        opts_layout.addStretch(1)

        btn_neverssl = QPushButton("neverssl.com")
        btn_neverssl.setToolTip("HSTS kullanmayan güvenli tetikleme sayfasını aç")
        btn_neverssl.clicked.connect(lambda: self.open_url("http://neverssl.com/"))
        opts_layout.addWidget(btn_neverssl)

        self._btn_gateway = QPushButton("Ağ Geçidi")
        self._btn_gateway.setToolTip("Modem / yönlendirici giriş adresini aç")
        self._btn_gateway.clicked.connect(self._open_gateway)
        opts_layout.addWidget(self._btn_gateway)

        btn_external = QPushButton("Harici Temiz Tarayıcıda Aç")
        btn_external.clicked.connect(self._launch_external)
        opts_layout.addWidget(btn_external)

        layout.addWidget(opts_bar)

        # Web içeriği veya yedek panel
        self._web_view = None
        self._page = None
        self._profile = None

        if WEBENGINE_AVAILABLE:
            # QWebEngineView ve PortalWebPage, QWebEngineProfile'dan ÖNCE silinmeli (Qt6 uyarısını önler)
            self._web_view = QWebEngineView(self)
            self._profile = QWebEngineProfile(self)  # Storage adı yok -> off-the-record
            self._profile.setHttpUserAgent(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
            self._page = PortalWebPage(
                self._profile,
                allow_self_signed_fn=lambda: self._chk_allow_ssl.isChecked(),
                parent=self._web_view,
            )
            self._page.cert_event.connect(self.log_message.emit)

            settings = self._page.settings()
            settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, True)
            settings.setAttribute(QWebEngineSettings.WebAttribute.LocalStorageEnabled, True)
            settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows, True)

            self._web_view.setPage(self._page)
            self._web_view.urlChanged.connect(self._on_url_changed)
            self._web_view.loadFinished.connect(self._on_load_finished)
            layout.addWidget(self._web_view, 1)
        else:
            fallback = QWidget(self)
            fb_layout = QVBoxLayout(fallback)
            fb_layout.setContentsMargins(32, 32, 32, 32)
            fb_layout.setSpacing(14)
            fb_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

            title = QLabel("Gömülü Tarayıcı (qt6-webengine) Kurulu Değil")
            title.setStyleSheet("font-size: 18px; font-weight: bold;")
            title.setAlignment(Qt.AlignmentFlag.AlignCenter)
            fb_layout.addWidget(title)

            info = QLabel(
                "CachyOS üzerinde gömülü captive portal tarayıcısını kullanmak için:\n"
                "    sudo pacman -S qt6-webengine\n\n"
                "İsterseniz şimdi aşağıdaki düğme ile DoH ve HTTPS-Only kapalı, "
                "yerel DHCP-DNS proxy'ye bağlı temiz bir harici tarayıcı penceresi açabilirsiniz."
            )
            info.setWordWrap(True)
            info.setAlignment(Qt.AlignmentFlag.AlignCenter)
            fb_layout.addWidget(info)

            big_btn = QPushButton("Harici Temiz Tarayıcıda Giriş Sayfasını Aç")
            big_btn.setMinimumHeight(42)
            big_btn.clicked.connect(self._launch_external)
            fb_layout.addWidget(big_btn)

            layout.addWidget(fallback, 1)

    def _build_toolbar(self) -> None:
        tb = QToolBar("Tarayıcı Araç Çubuğu", self)
        tb.setMovable(False)
        self.addToolBar(tb)

        self._act_back = tb.addAction("◀ Geri")
        self._act_back.triggered.connect(lambda: self._web_view and self._web_view.back())

        self._act_fwd = tb.addAction("İleri ▶")
        self._act_fwd.triggered.connect(lambda: self._web_view and self._web_view.forward())

        self._act_reload = tb.addAction("↻ Yenile")
        self._act_reload.triggered.connect(lambda: self._web_view and self._web_view.reload())

        self._act_home = tb.addAction("Portal")
        self._act_home.triggered.connect(lambda: self.open_url(self._detected_url))

        self._url_edit = QLineEdit(self)
        self._url_edit.setPlaceholderText("http://neverssl.com/ veya captive portal adresi...")
        self._url_edit.returnPressed.connect(self._navigate_from_bar)
        tb.addWidget(self._url_edit)

        go_btn = QPushButton("Git", self)
        go_btn.clicked.connect(self._navigate_from_bar)
        tb.addWidget(go_btn)

    def set_network_urls(self, detected_portal_url: str, gateway_ip: str) -> None:
        safe_detected = sanitize_portal_url(detected_portal_url)
        if safe_detected:
            self._detected_url = safe_detected
        self._gateway_url = sanitize_portal_url(f"http://{gateway_ip}/") if gateway_ip else ""
        self._btn_gateway.setEnabled(bool(self._gateway_url))

    def open_url(self, url: str) -> None:
        cleaned = url.strip()
        if not cleaned:
            cleaned = self._detected_url or "http://neverssl.com/"
        if not _URL_SCHEME_RE.match(cleaned) and not cleaned.startswith("-"):
            cleaned = "http://" + cleaned
        safe = sanitize_portal_url(cleaned)
        if not safe:
            msg = f"Güvenli olmayan URL engellendi: {url!r}"
            self.log_message.emit(msg)
            self._banner_label.setText(msg)
            return
        self._url_edit.setText(safe)
        if self._web_view is not None:
            self._web_view.setUrl(QUrl(safe))
        self.log_message.emit(f"Portal tarayıcısı açılıyor: {safe}")

    def mark_online(self) -> None:
        self._set_banner_mode("online")

    def mark_portal_pending(self) -> None:
        self._set_banner_mode("portal")

    def _set_banner_mode(self, mode: str) -> None:
        if mode == "online":
            self._banner.setStyleSheet(
                "background-color: #14532d; color: #dcfce7; border-bottom: 1px solid #22c55e;"
            )
            self._banner_label.setText(
                "İnternet bağlantısı doğrulandı! Artık giriş tamamlandı; bu pencereyi kapatabilirsiniz."
            )
            self._btn_close_done.setVisible(True)
            self.setWindowIcon(make_status_icon("online", 48))
        else:
            self._banner.setStyleSheet(
                "background-color: #451a03; color: #fef3c7; border-bottom: 1px solid #f59e0b;"
            )
            self._banner_label.setText(
                "Giriş bekleniyor — Captive portal ekranında oturum açtıktan sonra "
                "bağlantınız otomatik olarak doğrulanacaktır."
            )
            self._btn_close_done.setVisible(False)
            self.setWindowIcon(make_status_icon("portal", 48))

    def _navigate_from_bar(self) -> None:
        self.open_url(self._url_edit.text())

    def _open_gateway(self) -> None:
        if self._gateway_url:
            self.open_url(self._gateway_url)

    def _on_url_changed(self, qurl: QUrl) -> None:
        self._url_edit.setText(qurl.toString())

    def _on_load_finished(self, ok: bool) -> None:
        url = self._url_edit.text()
        if ok:
            self.log_message.emit(f"Sayfa yüklendi: {url}")
            # Sayfa her yüklendiğinde arka planda internet geldi mi kontrol et
            self.check_connectivity_requested.emit()
        else:
            self.log_message.emit(f"Sayfa yüklenemedi: {url}")

    def set_dhcp_dns_checked(self, checked: bool) -> None:
        """Ana pencereyle onay kutusunu sinyal döngüsü olmadan senkronize eder."""
        prev = self._chk_dhcp_dns.blockSignals(True)
        self._chk_dhcp_dns.setChecked(bool(checked))
        self._chk_dhcp_dns.blockSignals(prev)

    def _on_dhcp_dns_toggled(self, checked: bool) -> None:
        self._proxy.use_dhcp_dns = checked
        self.dhcp_dns_toggled.emit(checked)
        mode_text = "DHCP DNS Proxy etkin" if checked else "Sistem DNS modu etkin"
        self.log_message.emit(f"Tarayıcı DNS yönlendirmesi değişti: {mode_text}")

    def _launch_external(self) -> None:
        target = self._url_edit.text().strip() or self._detected_url or "http://neverssl.com/"
        ok, msg = launch_clean_external_browser(
            target,
            proxy_host=self._proxy.host,
            proxy_port=self._proxy.port,
            ignore_cert_errors=self._chk_allow_ssl.isChecked(),
        )
        self.log_message.emit(f"Harici tarayıcı: {msg}")
        if not ok:
            self._banner_label.setText(msg)
