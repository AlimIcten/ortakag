"""OrtakAğ Ana Pencere (KDE Plasma 6 / Qt6).

Durum özeti, tek tıkla Captive Portal açma, otomatik sorun tanılama,
geri alınabilir CachyOS/NetworkManager onarımları, test ayrıntıları ve günlük.
"""

from __future__ import annotations

from datetime import datetime
import html
from typing import Callable

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ortakag import __app_name__, __version__
from ortakag.core.browser_launcher import launch_clean_external_browser
from ortakag.core.diagnostics import DiagnosticIssue, Severity, analyze_network
from ortakag.core.local_proxy import LocalDhcpDnsProxy
from ortakag.core.network_info import NetworkSnapshot, collect_network_snapshot
from ortakag.core.portal_detector import (
    ConnectivityStatus,
    PortalDetectionResult,
    detect_captive_portal,
)
from ortakag.core.system_fixer import (
    ActionResult,
    SystemFixer,
    is_autostart_enabled,
    set_autostart_enabled,
)
from ortakag.core.url_utils import sanitize_portal_url
from ortakag.ui.icons import make_status_icon
from ortakag.ui.portal_browser import WEBENGINE_AVAILABLE, CaptivePortalWindow


class NetworkCheckThread(QThread):
    """Ağ durumunu ve captive portal testlerini arayüzü dondurmadan yürütür."""

    finished_check = Signal(object, object, object)  # snapshot, portal_result, issues
    failed_check = Signal(str)

    def __init__(self, check_nm_connectivity: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._check_nm_connectivity = check_nm_connectivity

    def run(self) -> None:
        try:
            snapshot = collect_network_snapshot(check_nm_connectivity=self._check_nm_connectivity)
            portal_result = detect_captive_portal(snapshot)
            issues = analyze_network(snapshot, portal_result)
            self.finished_check.emit(snapshot, portal_result, issues)
        except Exception as exc:
            self.failed_check.emit(str(exc))


class FixActionThread(QThread):
    """NetworkManager / sistem onarım komutunu arka planda çalıştırır."""

    finished_action = Signal(str, object)  # action_name, ActionResult

    def __init__(
        self,
        action_name: str,
        fn: Callable[[], ActionResult],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._action_name = action_name
        self._fn = fn

    def run(self) -> None:
        try:
            result = self._fn()
        except Exception as exc:
            result = ActionResult(False, f"Beklenmeyen hata: {exc}")
        self.finished_action.emit(self._action_name, result)


class MainWindow(QMainWindow):
    """OrtakAğ ana kontrol paneli."""

    status_updated = Signal(str, str, str)  # icon_state, short_title, portal_url
    settings_changed = Signal(int, bool, bool)  # poll_secs, notify_portal, auto_open_portal
    proxy_log_received = Signal(str)  # Arka plan proxy thread'lerinden güvenli günlük aktarımı

    def __init__(
        self,
        proxy: LocalDhcpDnsProxy,
        fixer: SystemFixer,
        minimize_to_tray: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._proxy = proxy
        self._fixer = fixer
        self._minimize_to_tray = minimize_to_tray
        self._force_quit = False

        self._snapshot = NetworkSnapshot()
        self._portal_result = PortalDetectionResult(status=ConnectivityStatus.NO_NETWORK)
        self._issues: list[DiagnosticIssue] = []

        self._active_threads: set[QThread] = set()
        self._check_in_progress = False
        self._portal_window: CaptivePortalWindow | None = None

        self.setWindowTitle(f"{__app_name__} v{__version__} — CachyOS Ortak Ağ Yardımcısı")
        self.setWindowIcon(make_status_icon("checking", 64))
        self.resize(900, 680)
        self.setMinimumSize(760, 560)

        self._build_ui()
        self.proxy_log_received.connect(self.append_log)
        self._refresh_backup_ui()

    def _build_ui(self) -> None:
        central = QWidget(self)
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(14, 14, 14, 12)
        root.setSpacing(12)

        # --- Üst Durum Kartı ---
        self._hero_frame = QFrame(self)
        self._hero_frame.setFrameShape(QFrame.Shape.StyledPanel)
        self._hero_frame.setObjectName("heroCard")
        hero_layout = QVBoxLayout(self._hero_frame)
        hero_layout.setContentsMargins(16, 14, 16, 14)
        hero_layout.setSpacing(10)

        top_row = QHBoxLayout()
        self._status_icon_lbl = QLabel()
        self._status_icon_lbl.setPixmap(make_status_icon("checking", 52).pixmap(52, 52))
        self._status_icon_lbl.setFixedSize(56, 56)
        top_row.addWidget(self._status_icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self._status_title = QLabel("Ağ durumu kontrol ediliyor...")
        self._status_title.setStyleSheet("font-size: 18px; font-weight: 700;")
        title_col.addWidget(self._status_title)

        self._status_subtitle = QLabel("NetworkManager ve captive portal taraması başlatılıyor.")
        self._status_subtitle.setWordWrap(True)
        title_col.addWidget(self._status_subtitle)
        top_row.addLayout(title_col, 1)

        hero_layout.addLayout(top_row)

        # Ağ özet ızgarası
        info_grid = QGridLayout()
        info_grid.setHorizontalSpacing(18)
        info_grid.setVerticalSpacing(4)
        self._lbl_ssid = self._add_kv(info_grid, 0, 0, "Wi-Fi / Bağlantı:")
        self._lbl_ip = self._add_kv(info_grid, 0, 2, "Yerel IP / Arayüz:")
        self._lbl_gw = self._add_kv(info_grid, 1, 0, "Ağ Geçidi:")
        self._lbl_dhcp_dns = self._add_kv(info_grid, 1, 2, "DHCP DNS:")
        self._lbl_sys_dns = self._add_kv(info_grid, 2, 0, "Aktif / Sistem DNS:")
        self._lbl_vpn = self._add_kv(info_grid, 2, 2, "VPN / Güvenlik Duvarı:")
        hero_layout.addLayout(info_grid)

        # Ana Eylem Düğmeleri
        cta_row = QHBoxLayout()
        cta_row.setSpacing(8)

        self._btn_open_portal = QPushButton("Captive Portal Giriş Sayfasını Aç")
        self._btn_open_portal.setMinimumHeight(38)
        self._btn_open_portal.setStyleSheet(
            "QPushButton { background-color: #d97706; color: #ffffff; font-weight: 700; "
            "border-radius: 6px; padding: 6px 14px; }"
            "QPushButton:hover { background-color: #b45309; }"
            "QPushButton:disabled { background-color: #64748b; }"
        )
        self._btn_open_portal.clicked.connect(self.open_portal_browser)
        cta_row.addWidget(self._btn_open_portal)

        self._btn_recheck = QPushButton("Şimdi Kontrol Et")
        self._btn_recheck.setMinimumHeight(38)
        self._btn_recheck.clicked.connect(lambda: self.trigger_check(manual=True))
        cta_row.addWidget(self._btn_recheck)

        self._btn_ext_browser = QPushButton("Harici Temiz Tarayıcı")
        self._btn_ext_browser.setMinimumHeight(38)
        self._btn_ext_browser.setToolTip(
            "DoH ve HTTPS-Only kapalı geçici profil ile sistem tarayıcısını açar"
        )
        self._btn_ext_browser.clicked.connect(self.open_external_clean_browser)
        cta_row.addWidget(self._btn_ext_browser)

        self._btn_restore = QPushButton("Değişiklikleri Geri Al")
        self._btn_restore.setMinimumHeight(38)
        self._btn_restore.setStyleSheet(
            "QPushButton { background-color: #2563eb; color: #ffffff; font-weight: 600; "
            "border-radius: 6px; padding: 6px 12px; }"
            "QPushButton:hover { background-color: #1d4ed8; }"
        )
        self._btn_restore.clicked.connect(lambda: self.run_fix_action("restore_backups"))
        cta_row.addWidget(self._btn_restore)

        hero_layout.addLayout(cta_row)
        root.addWidget(self._hero_frame)

        # --- Sekmeler ---
        self._tabs = QTabWidget(self)
        root.addWidget(self._tabs, 1)

        self._build_diagnostics_tab()
        self._build_probes_tab()
        self._build_settings_tab()
        self._build_log_tab()

        # Alt durum satırı
        self.statusBar().showMessage(
            f"Yerel DHCP-DNS Proxy hazır: {self._proxy.proxy_url} | "
            f"Gömülü Tarayıcı: {'Etkin (QtWebEngine)' if WEBENGINE_AVAILABLE else 'Yok (Harici Mod)'}"
        )

    @staticmethod
    def _add_kv(grid: QGridLayout, row: int, col: int, label_text: str) -> QLabel:
        key_lbl = QLabel(label_text)
        key_lbl.setStyleSheet("font-weight: 600; color: #94a3b8;")
        val_lbl = QLabel("—")
        val_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        grid.addWidget(key_lbl, row, col)
        grid.addWidget(val_lbl, row, col + 1)
        return val_lbl

    def _build_diagnostics_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)

        # Sorun listesi kaydırma alanı
        scroll = QScrollArea(tab)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._issues_container = QWidget()
        self._issues_layout = QVBoxLayout(self._issues_container)
        self._issues_layout.setContentsMargins(2, 2, 2, 2)
        self._issues_layout.setSpacing(8)
        self._issues_layout.addStretch(1)
        scroll.setWidget(self._issues_container)
        layout.addWidget(scroll, 1)

        # Tek tıkla hızlı CachyOS onarım araçları
        quick_box = QGroupBox("Hızlı CachyOS / NetworkManager Onarım Araçları (Geri Alınabilir)")
        qgrid = QGridLayout(quick_box)
        qgrid.setSpacing(8)

        actions = [
            ("DNS Önbelleğini Temizle", "flush_dns", "systemd-resolved DNS önbelleğini temizler."),
            (
                "Geçici DHCP DNS Modu",
                "enable_temp_dhcp_dns",
                "Aktif bağlantıda özel DNS ve DoT/DNSSEC'i geçici kapatıp tüm uygulamaları yerel DHCP DNS'e yönlendirir.",
            ),
            (
                "Bu Ağda MAC Sabitle",
                "pin_mac_permanent",
                "Otel/KYK/kampüs oturum kopmasını önlemek için bu Wi-Fi ağında MAC adresini sabitler.",
            ),
            (
                "Bu Ağda IPv6'yı Kapat",
                "disable_ipv6_temp",
                "Yalnızca IPv4 destekleyen ortak ağ portallarında çakışmaları giderir.",
            ),
            (
                "DHCP Yenile / Yeniden Bağlan",
                "renew_dhcp",
                "Aktif ağ profilini kapatıp açarak taze DHCP kiralaması alır.",
            ),
            (
                "CachyOS NM Portal Desteğini Kur",
                "install_nm_connectivity",
                "KDE Plasma'nın captive portalları algılaması için /etc/NetworkManager/conf.d/ dosyası ekler.",
            ),
        ]

        for idx, (label, fix_id, tip) in enumerate(actions):
            btn = QPushButton(label)
            btn.setToolTip(tip)
            btn.setMinimumHeight(34)
            btn.clicked.connect(lambda _checked=False, fid=fix_id: self.run_fix_action(fid))
            qgrid.addWidget(btn, idx // 3, idx % 3)

        layout.addWidget(quick_box)
        self._tabs.addTab(tab, "Tanılama && Hızlı Onarım")

    def _build_probes_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        info = QLabel(
            "OrtakAğ, sistem DNS/DoH ayarlarını atlayarak doğrudan DHCP DNS ve saf HTTP (port 80) "
            "üzerinden aşağıdaki uç noktaları test eder:"
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        self._probe_table = QTableWidget(0, 6, tab)
        self._probe_table.setHorizontalHeaderLabels(
            ["Uç Nokta", "DNS Sunucu", "Çözümlenen IP", "HTTP", "Sonuç", "Yönlendirme / Hata"]
        )
        header = self._probe_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self._probe_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self._probe_table, 1)

        self._tabs.addTab(tab, "Bağlantı Testi Ayrıntıları")

    def _build_settings_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.setSpacing(12)

        proxy_box = QGroupBox("Yerel DHCP-DNS Proxy (Root Gerektirmez)")
        p_layout = QVBoxLayout(proxy_box)
        self._chk_proxy_dhcp = QCheckBox(
            "Captive portal tarayıcısı isteklerini doğrudan Wi-Fi DHCP DNS sunucusu üzerinden çözümle"
        )
        self._chk_proxy_dhcp.setChecked(self._proxy.use_dhcp_dns)
        self._chk_proxy_dhcp.toggled.connect(self._on_proxy_setting_changed)
        p_layout.addWidget(self._chk_proxy_dhcp)

        proxy_addr_lbl = QLabel(
            f"Yerel dinleme adresi: <b>{self._proxy.proxy_url}</b> (yalnızca bu bilgisayar içi)"
        )
        p_layout.addWidget(proxy_addr_lbl)
        layout.addWidget(proxy_box)

        bg_box = QGroupBox("Arka Plan İzleme ve Bildirimler")
        b_layout = QVBoxLayout(bg_box)

        interval_row = QHBoxLayout()
        interval_row.addWidget(QLabel("Otomatik ağ kontrol aralığı (saniye):"))
        self._spin_interval = QSpinBox()
        self._spin_interval.setRange(5, 300)
        self._spin_interval.setValue(15)
        self._spin_interval.valueChanged.connect(self._emit_settings_changed)
        interval_row.addWidget(self._spin_interval)
        interval_row.addStretch(1)
        b_layout.addLayout(interval_row)

        self._chk_notify = QCheckBox("Captive portal tespit edildiğinde masaüstü bildirimi göster")
        self._chk_notify.setChecked(True)
        self._chk_notify.toggled.connect(self._emit_settings_changed)
        b_layout.addWidget(self._chk_notify)

        self._chk_auto_open = QCheckBox(
            "Captive portal tespit edildiğinde giriş tarayıcısını otomatik aç"
        )
        self._chk_auto_open.setChecked(False)
        self._chk_auto_open.toggled.connect(self._emit_settings_changed)
        b_layout.addWidget(self._chk_auto_open)

        self._chk_autostart = QCheckBox(
            "KDE Plasma oturumu açıldığında OrtakAğ'ı sistem tepsisinde otomatik başlat"
        )
        self._chk_autostart.setChecked(is_autostart_enabled())
        self._chk_autostart.toggled.connect(self._on_autostart_toggled)
        b_layout.addWidget(self._chk_autostart)

        layout.addWidget(bg_box)
        layout.addStretch(1)
        self._tabs.addTab(tab, "Ayarlar")

    def _build_log_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        self._log_edit = QPlainTextEdit(tab)
        self._log_edit.setReadOnly(True)
        layout.addWidget(self._log_edit, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        btn_copy = QPushButton("Günlüğü Kopyala")
        btn_copy.clicked.connect(self._copy_logs)
        btn_row.addWidget(btn_copy)

        btn_clear = QPushButton("Temizle")
        btn_clear.clicked.connect(self._log_edit.clear)
        btn_row.addWidget(btn_clear)
        layout.addLayout(btn_row)

        self._tabs.addTab(tab, "Günlük")

    def append_log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self._log_edit.appendPlainText(f"[{ts}] {message}")

    def _copy_logs(self) -> None:
        QApplication.clipboard().setText(self._log_edit.toPlainText())
        self.statusBar().showMessage("Günlük panoya kopyalandı.", 3000)

    def _on_proxy_setting_changed(self, checked: bool) -> None:
        self._proxy.use_dhcp_dns = checked
        if self._portal_window is not None:
            self._portal_window.set_dhcp_dns_checked(checked)
        self.append_log(
            f"Yerel proxy DNS modu: {'DHCP DNS (önerilen)' if checked else 'Sistem DNS'}"
        )

    def _sync_proxy_checkbox_from_portal(self, checked: bool) -> None:
        prev = self._chk_proxy_dhcp.blockSignals(True)
        self._chk_proxy_dhcp.setChecked(bool(checked))
        self._chk_proxy_dhcp.blockSignals(prev)

    def _emit_settings_changed(self) -> None:
        self.settings_changed.emit(
            self._spin_interval.value(),
            self._chk_notify.isChecked(),
            self._chk_auto_open.isChecked(),
        )

    def _on_autostart_toggled(self, checked: bool) -> None:
        res = set_autostart_enabled(checked)
        self.append_log(res.message)
        self.statusBar().showMessage(res.message, 4000)

    def _refresh_backup_ui(self) -> None:
        has_backups = self._fixer.has_pending_backups()
        self._btn_restore.setVisible(has_backups)
        if has_backups:
            self._btn_restore.setToolTip(
                f"Kaydedilmiş geçici değişiklikler: {self._fixer.backup_summary()}"
            )

    def trigger_check(self, manual: bool = False) -> None:
        if self._check_in_progress:
            return
        self._check_in_progress = True
        self._btn_recheck.setEnabled(False)
        if manual:
            self.append_log("Manuel ağ ve captive portal kontrolü başlatıldı...")
            self.statusBar().showMessage("Ağ durumu kontrol ediliyor...")

        worker = NetworkCheckThread(check_nm_connectivity=manual, parent=self)
        self._active_threads.add(worker)
        worker.finished_check.connect(self._on_check_finished)
        worker.failed_check.connect(self._on_check_failed)
        worker.finished.connect(lambda w=worker: self._cleanup_thread(w))
        worker.start()

    def _on_check_failed(self, error_message: str) -> None:
        self._check_in_progress = False
        self._btn_recheck.setEnabled(True)
        self.append_log(f"[HATA] Ağ kontrolü başarısız oldu: {error_message}")
        self.statusBar().showMessage(f"Ağ kontrolü hatası: {error_message}", 6000)

    def _cleanup_thread(self, thread: QThread) -> None:
        if isinstance(thread, NetworkCheckThread):
            self._check_in_progress = False
            self._btn_recheck.setEnabled(True)
        self._active_threads.discard(thread)
        thread.deleteLater()

    def _on_check_finished(
        self,
        snapshot: NetworkSnapshot,
        portal_result: PortalDetectionResult,
        issues: list[DiagnosticIssue],
    ) -> None:
        self._check_in_progress = False
        self._btn_recheck.setEnabled(True)

        prev_status = self._portal_result.status
        self._snapshot = snapshot
        self._portal_result = portal_result
        self._issues = issues

        # Yerel proxy'nin DHCP DNS sunucu listesini tazele
        self._proxy.update_dns_servers(snapshot.preferred_portal_dns_servers)

        # Arayüz bilgilerini güncelle
        self._update_hero_card(snapshot, portal_result)
        self._update_issues_list(issues)
        self._update_probes_table(portal_result)
        self._refresh_backup_ui()

        # Açık portal penceresi varsa durumunu güncelle
        if self._portal_window is not None:
            self._portal_window.set_network_urls(
                portal_result.portal_url, snapshot.gateway
            )
            if (
                portal_result.status == ConnectivityStatus.ONLINE
                and portal_result.system_dns_ok is not False
            ):
                self._portal_window.mark_online()
            elif (
                portal_result.status == ConnectivityStatus.PORTAL_REQUIRED
                or (
                    portal_result.status == ConnectivityStatus.ONLINE
                    and portal_result.system_dns_ok is False
                )
            ):
                self._portal_window.mark_portal_pending()

        if prev_status != portal_result.status:
            self.append_log(
                f"Durum değişti -> {portal_result.status.value}: {portal_result.reason}"
            )

        icon_state, short_title = self._status_to_tray_info(
            portal_result.status, portal_result.system_dns_ok
        )
        self.status_updated.emit(icon_state, short_title, portal_result.portal_url)
        self.statusBar().showMessage(
            f"Son kontrol: {datetime.now().strftime('%H:%M:%S')} | "
            f"Proxy DHCP DNS: {', '.join(self._proxy.dns_servers) or 'Sistem'}",
        )

    @staticmethod
    def _status_to_tray_info(
        status: ConnectivityStatus,
        system_dns_ok: bool | None = None,
    ) -> tuple[str, str]:
        if status == ConnectivityStatus.ONLINE:
            if system_dns_ok is False:
                return "limited", "Portal Geçildi — Sistem DNS Sorunu"
            return "online", "İnternet Bağlı"
        if status == ConnectivityStatus.PORTAL_REQUIRED:
            return "portal", "Captive Portal Girişi Gerekli"
        if status == ConnectivityStatus.LIMITED_OR_DNS_ERROR:
            return "limited", "Sınırlı Bağlantı / DNS Sorunu"
        return "offline", "Ağ Bağlantısı Yok"

    def _update_hero_card(
        self,
        snap: NetworkSnapshot,
        res: PortalDetectionResult,
    ) -> None:
        icon_state, title = self._status_to_tray_info(res.status, res.system_dns_ok)
        self._status_icon_lbl.setPixmap(make_status_icon(icon_state, 52).pixmap(52, 52))
        self.setWindowIcon(make_status_icon(icon_state, 64))
        self._status_title.setText(title)
        self._status_subtitle.setText(res.reason)

        conn_label = snap.ssid or snap.connection_name or "Bağlı değil"
        self._lbl_ssid.setText(conn_label)
        ip_iface = (
            f"{snap.ipv4_address} ({snap.interface})"
            if snap.ipv4_address
            else (snap.interface or "—")
        )
        self._lbl_ip.setText(ip_iface)
        self._lbl_gw.setText(snap.gateway or "—")
        self._lbl_dhcp_dns.setText(", ".join(snap.dhcp_dns_servers) or "Alınamadı")
        sys_dns = snap.active_dns_servers or snap.system_resolv_dns
        self._lbl_sys_dns.setText(", ".join(sys_dns) or "—")

        vpn_txt = ", ".join(v.name for v in snap.active_vpns) if snap.active_vpns else "Yok"
        self._lbl_vpn.setText(f"VPN: {vpn_txt} | FW: {snap.firewall.summary}")

        self._btn_open_portal.setEnabled(snap.is_connected_to_network)

    def _update_issues_list(self, issues: list[DiagnosticIssue]) -> None:
        while self._issues_layout.count() > 0:
            item = self._issues_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

        color_map = {
            Severity.CRITICAL: ("#ef4444", "KRİTİK"),
            Severity.WARNING: ("#f59e0b", "UYARI"),
            Severity.INFO: ("#3b82f6", "BİLGİ"),
            Severity.OK: ("#22c55e", "TAMAM"),
        }

        for issue in issues:
            border_color, badge_text = color_map[issue.severity]
            card = QFrame(self._issues_container)
            card.setFrameShape(QFrame.Shape.StyledPanel)
            card.setStyleSheet(
                f"QFrame {{ border-left: 4px solid {border_color}; border-radius: 4px; "
                "padding: 6px; }"
            )
            clayout = QHBoxLayout(card)
            clayout.setContentsMargins(10, 8, 10, 8)
            clayout.setSpacing(10)

            text_col = QVBoxLayout()
            text_col.setSpacing(3)
            hdr = QLabel(
                f"<span style='color:{border_color}; font-weight:700;'>[{badge_text}]</span> "
                f"<b>{html.escape(issue.title)}</b>"
            )
            hdr.setWordWrap(True)
            text_col.addWidget(hdr)

            desc = QLabel(issue.description)
            desc.setWordWrap(True)
            text_col.addWidget(desc)
            clayout.addLayout(text_col, 1)

            if issue.fix_id:
                fix_btn = QPushButton(issue.fix_label or "Onar")
                fix_btn.setMinimumHeight(32)
                fix_btn.clicked.connect(
                    lambda _checked=False, fid=issue.fix_id: self.run_fix_action(fid)
                )
                clayout.addWidget(fix_btn)

            self._issues_layout.addWidget(card)

        self._issues_layout.addStretch(1)

    def _update_probes_table(self, res: PortalDetectionResult) -> None:
        self._probe_table.setRowCount(len(res.attempts))
        for row, att in enumerate(res.attempts):
            if att.portal_detected:
                outcome = "Portal Tespit"
            elif att.online_confirmed:
                outcome = "Çevrimiçi"
            elif att.error:
                outcome = "Hata"
            else:
                outcome = "Belirsiz"

            detail = att.redirect_location or att.error or ("DNS Hijack!" if att.dns_hijacked else "—")
            cells = [
                att.endpoint_name,
                att.dns_server_used or "—",
                att.resolved_ip or "—",
                str(att.http_status) if att.http_status is not None else "—",
                outcome,
                detail,
            ]
            for col, text in enumerate(cells):
                self._probe_table.setItem(row, col, QTableWidgetItem(text))

    def _resolve_safe_portal_url(self, custom_url: str = "") -> str:
        candidates = [
            custom_url,
            self._portal_result.portal_url,
            f"http://{self._snapshot.gateway}/" if self._snapshot.gateway else "",
            "http://neverssl.com/",
        ]
        for candidate in candidates:
            safe = sanitize_portal_url(candidate)
            if safe:
                return safe
        return "http://neverssl.com/"

    def open_portal_browser(self, custom_url: str = "") -> None:
        target_url = self._resolve_safe_portal_url(custom_url)
        if self._portal_window is None:
            self._portal_window = CaptivePortalWindow(self._proxy, parent=None)
            self._portal_window.check_connectivity_requested.connect(
                lambda: self.trigger_check(manual=False)
            )
            self._portal_window.log_message.connect(self.append_log)
            self._portal_window.dhcp_dns_toggled.connect(self._sync_proxy_checkbox_from_portal)

        self._portal_window.set_dhcp_dns_checked(self._proxy.use_dhcp_dns)
        self._portal_window.set_network_urls(target_url, self._snapshot.gateway)
        if (
            self._portal_result.status == ConnectivityStatus.ONLINE
            and self._portal_result.system_dns_ok is not False
        ):
            self._portal_window.mark_online()
        else:
            self._portal_window.mark_portal_pending()

        self._portal_window.show()
        self._portal_window.raise_()
        self._portal_window.activateWindow()
        self._portal_window.open_url(target_url)

    def open_external_clean_browser(self) -> None:
        target_url = self._resolve_safe_portal_url()
        ok, msg = launch_clean_external_browser(
            target_url,
            proxy_host=self._proxy.host,
            proxy_port=self._proxy.port,
            ignore_cert_errors=False,
        )
        self.append_log(f"Harici temiz tarayıcı: {msg}")
        self.statusBar().showMessage(msg, 5000)
        if not ok:
            QMessageBox.warning(self, __app_name__, msg)

    def run_fix_action(self, fix_id: str) -> None:
        if fix_id == "open_portal":
            self.open_portal_browser()
            return

        snap = self._snapshot
        action_map: dict[str, tuple[str, Callable[[], ActionResult]]] = {
            "flush_dns": ("DNS Önbelleğini Temizle", self._fixer.flush_dns_cache),
            "enable_temp_dhcp_dns": (
                "Geçici DHCP DNS Modu",
                lambda: self._fixer.enable_temp_dhcp_dns(snap),
            ),
            "pin_mac_permanent": (
                "MAC Adresini Sabitle",
                lambda: self._fixer.pin_mac_permanent(snap),
            ),
            "disable_ipv6_temp": (
                "IPv6 Geçici Kapat",
                lambda: self._fixer.disable_ipv6_temp(snap),
            ),
            "pause_nm_vpns": (
                "VPN Geçici Duraklat",
                lambda: self._fixer.pause_nm_vpns(snap),
            ),
            "renew_dhcp": (
                "DHCP Yenile",
                lambda: self._fixer.renew_dhcp_connection(snap),
            ),
            "install_nm_connectivity": (
                "NM Portal Desteği Kur",
                self._fixer.install_nm_connectivity_conf,
            ),
            "restore_backups": (
                "Değişiklikleri Geri Al",
                self._fixer.restore_all_backups,
            ),
        }

        entry = action_map.get(fix_id)
        if not entry:
            return

        action_label, fn = entry
        self.append_log(f"Onarım işlemi başlatılıyor: {action_label}...")
        self.statusBar().showMessage(f"Çalıştırılıyor: {action_label}...")

        worker = FixActionThread(action_label, fn, parent=self)
        self._active_threads.add(worker)
        worker.finished_action.connect(self._on_fix_finished)
        worker.finished.connect(lambda w=worker: self._cleanup_thread(w))
        worker.start()

    def _on_fix_finished(self, action_label: str, result: ActionResult) -> None:
        prefix = "BAŞARILI" if result.ok else "HATA"
        self.append_log(f"[{prefix}] {action_label}: {result.message}")
        self.statusBar().showMessage(result.message, 6000)
        self._refresh_backup_ui()

        if not result.ok:
            QMessageBox.warning(self, f"{__app_name__} — {action_label}", result.message)

        # İşlem sonrası ağı yeniden kontrol et
        self.trigger_check(manual=False)

    def prepare_quit(self) -> None:
        self._force_quit = True
        if self._portal_window is not None:
            self._portal_window.close()
        for worker in list(self._active_threads):
            if worker.isRunning():
                worker.wait(1500)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._minimize_to_tray and not self._force_quit:
            self.hide()
            event.ignore()
            return
        super().closeEvent(event)
