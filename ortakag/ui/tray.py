"""Sistem tepsisi (KDE Plasma System Tray) ve arka plan ağ izleyici."""

from __future__ import annotations

from PySide6.QtCore import QObject, QTimer
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from ortakag import __app_name__
from ortakag.ui.icons import make_status_icon
from ortakag.ui.main_window import MainWindow


class TrayController(QObject):
    """Sistem tepsisi simgesini, bildirimleri ve periyodik kontrolleri yönetir."""

    def __init__(self, app: QApplication, window: MainWindow) -> None:
        super().__init__(app)
        self._app = app
        self._window = window

        self._notify_on_portal = True
        self._auto_open_portal = False
        self._user_interval_secs = 15
        self._last_state = ""
        self._last_portal_url = ""

        self._tray = QSystemTrayIcon(make_status_icon("checking", 64), self)
        self._tray.setToolTip(f"{__app_name__} — Kontrol ediliyor...")

        menu = QMenu()
        self._act_status = QAction("Durum: Kontrol ediliyor...", menu)
        self._act_status.setEnabled(False)
        menu.addAction(self._act_status)
        menu.addSeparator()

        act_show = QAction("Kontrol Panelini Aç", menu)
        act_show.triggered.connect(self.show_main_window)
        menu.addAction(act_show)

        act_portal = QAction("Captive Portal Giriş Sayfasını Aç", menu)
        act_portal.triggered.connect(lambda: self._window.open_portal_browser())
        menu.addAction(act_portal)

        act_ext = QAction("Harici Temiz Tarayıcıda Aç", menu)
        act_ext.triggered.connect(self._window.open_external_clean_browser)
        menu.addAction(act_ext)

        act_check = QAction("Şimdi Kontrol Et", menu)
        act_check.triggered.connect(lambda: self._window.trigger_check(manual=True))
        menu.addAction(act_check)

        menu.addSeparator()
        act_quit = QAction("Çıkış", menu)
        act_quit.triggered.connect(self.quit_app)
        menu.addAction(act_quit)

        self._tray.setContextMenu(menu)
        self._tray.activated.connect(self._on_tray_activated)
        self._tray.messageClicked.connect(self._on_notification_clicked)

        if QSystemTrayIcon.isSystemTrayAvailable():
            self._tray.show()

        # Sinyalleri bağla
        self._window.status_updated.connect(self._on_status_updated)
        self._window.settings_changed.connect(self._on_settings_changed)

        # Arka plan periyodik tarama zamanlayıcısı (varsayılan 15 sn)
        self._timer = QTimer(self)
        self._timer.setInterval(15_000)
        self._timer.timeout.connect(lambda: self._window.trigger_check(manual=False))
        self._timer.start()

        # İlk kontrolü hemen başlat
        QTimer.singleShot(300, lambda: self._window.trigger_check(manual=False))

    def show_main_window(self) -> None:
        self._window.show()
        self._window.raise_()
        self._window.activateWindow()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            if self._last_state == "portal":
                self._window.open_portal_browser()
            elif self._window.isVisible():
                self._window.hide()
            else:
                self.show_main_window()

    def _on_notification_clicked(self) -> None:
        if self._last_state == "portal":
            self._window.open_portal_browser()
        else:
            self.show_main_window()

    def _on_settings_changed(
        self,
        interval_secs: int,
        notify_portal: bool,
        auto_open_portal: bool,
    ) -> None:
        self._user_interval_secs = max(5, interval_secs)
        if self._last_state != "portal":
            self._timer.setInterval(self._user_interval_secs * 1000)
        self._notify_on_portal = notify_portal
        self._auto_open_portal = auto_open_portal

    def _on_status_updated(self, icon_state: str, short_title: str, portal_url: str) -> None:
        prev_state = self._last_state
        self._last_state = icon_state
        self._last_portal_url = portal_url

        self._tray.setIcon(make_status_icon(icon_state, 64))
        self._tray.setToolTip(f"{__app_name__} — {short_title}")
        self._act_status.setText(f"Durum: {short_title}")

        # Portal yeni tespit edildiyse bildirim gönder / opsiyonel otomatik aç
        if icon_state == "portal" and prev_state != "portal":
            # Portal açıkken daha hızlı kontrol et (4 saniye)
            self._timer.setInterval(4_000)
            if self._notify_on_portal and QSystemTrayIcon.isSystemTrayAvailable():
                self._tray.showMessage(
                    f"{__app_name__} — Ortak Ağ Girişi Gerekli",
                    "Captive portal tespit edildi. Giriş sayfasını açmak için tıklayın.",
                    QSystemTrayIcon.MessageIcon.Warning,
                    8000,
                )
            if self._auto_open_portal:
                self._window.open_portal_browser(portal_url)
        elif prev_state == "portal" and icon_state != "portal":
            # Portal durumundan çıkıldı; kullanıcının seçtiği tarama hızına dön
            self._timer.setInterval(self._user_interval_secs * 1000)
            if icon_state == "online" and QSystemTrayIcon.isSystemTrayAvailable():
                self._tray.showMessage(
                    f"{__app_name__} — Bağlantı Sağlandı",
                    "Ortak ağ girişi tamamlandı ve internet erişimi doğrulandı.",
                    QSystemTrayIcon.MessageIcon.Information,
                    5000,
                )

    def quit_app(self) -> None:
        self._timer.stop()
        self._tray.hide()
        self._window.prepare_quit()
        self._app.quit()
