"""OrtakAğ giriş noktası (GUI + Sistem Tepsisi + CLI Tanılama Modu)."""

from __future__ import annotations

import argparse
import logging
import os
import sys

from ortakag import __app_id__, __app_name__, __version__
from ortakag.core.diagnostics import analyze_network
from ortakag.core.local_proxy import LocalDhcpDnsProxy
from ortakag.core.network_info import collect_network_snapshot
from ortakag.core.portal_detector import detect_captive_portal
from ortakag.core.system_fixer import SystemFixer


def _run_cli_check() -> int:
    """GUI başlatmadan terminalde ağ ve captive portal raporu yazdırır."""
    print(f"=== {__app_name__} v{__version__} — Ağ & Captive Portal Tanılama ===")
    snap = collect_network_snapshot(check_nm_connectivity=True)
    res = detect_captive_portal(snap)
    issues = analyze_network(snap, res)

    print(f"Arayüz / Bağlantı : {snap.interface or '-'} ({snap.ssid or snap.connection_name or 'Yok'})")
    print(f"Yerel IP / Geçit  : {snap.ipv4_address or '-'} -> {snap.gateway or '-'}")
    print(f"DHCP DNS          : {', '.join(snap.dhcp_dns_servers) or '-'}")
    print(f"Aktif DNS         : {', '.join(snap.active_dns_servers or snap.system_resolv_dns) or '-'}")
    print(f"systemd-resolved  : aktif={snap.resolved.active}, DNSSEC={snap.resolved.dnssec}, DoT={snap.resolved.dns_over_tls}")
    print(f"Aktif VPN         : {', '.join(v.name for v in snap.active_vpns) or 'Yok'}")
    print(f"Güvenlik Duvarı   : {snap.firewall.summary}")
    print(f"NM Connectivity   : {snap.nm_connectivity}")
    print(f"Durum             : {res.status.value}")
    if res.system_dns_ok is not None:
        sys_dns_label = "Tamam" if res.system_dns_ok else f"Başarısız ({res.system_dns_error})"
        print(f"Sistem DNS        : {sys_dns_label}")
    print(f"Açıklama          : {res.reason}")
    if res.portal_url:
        print(f"Portal Adresi     : {res.portal_url}")

    print("\n--- Tespit Edilen Bulgular ---")
    for issue in issues:
        print(f"[{issue.severity.value.upper()}] {issue.title}")
        print(f"    {issue.description}")

    return 0


def _configure_qtwebengine_proxy_flag(proxy_url: str) -> None:
    """Chromium tabanlı QtWebEngine için yerel proxy bayrağını ortam değişkenine ekler."""
    existing = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "").strip()
    extra = f"--proxy-server={proxy_url} --proxy-bypass-list=127.0.0.1;localhost"
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = f"{existing} {extra}".strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=__app_id__,
        description="CachyOS / Linux Halka Açık Wi-Fi ve Captive Portal Yardımcısı",
    )
    parser.add_argument(
        "--tray",
        "--minimized",
        action="store_true",
        dest="start_in_tray",
        help="Uygulamayı ana pencereyi açmadan sistem tepsisinde başlat",
    )
    parser.add_argument(
        "--check",
        "--cli",
        action="store_true",
        dest="cli_check",
        help="Grafik arayüz açmadan terminalde hızlı tanılama raporu çalıştır",
    )
    parser.add_argument(
        "--open-portal",
        action="store_true",
        help="Başlangıçta doğrudan Captive Portal tarayıcısını aç",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Ayrıntılı hata ayıklama günlüklerini etkinleştir",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__app_name__} {__version__}",
    )

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.cli_check:
        return _run_cli_check()

    try:
        from PySide6.QtNetwork import QNetworkProxy
        from PySide6.QtWidgets import QApplication, QSystemTrayIcon
    except ImportError:
        print(
            "HATA: PySide6 (Qt6) bulunamadı!\n"
            "CachyOS / Arch Linux üzerinde kurmak için şu komutu çalıştırın:\n"
            "    sudo pacman -S pyside6 qt6-webengine\n"
            "Veya terminal tanılama modu için: ortakag --check",
            file=sys.stderr,
        )
        return 1

    from ortakag.ui.single_instance import SingleInstanceGuard

    # 1. Tek-örnek (Single-Instance) kontrolü: zaten çalışıyorsa mevcut pencereyi öne getir
    instance_guard = SingleInstanceGuard()
    if args.open_portal:
        forward_cmd = "open-portal"
    elif args.start_in_tray:
        forward_cmd = "noop"
    else:
        forward_cmd = "show"

    if instance_guard.try_notify_existing(forward_cmd):
        logging.getLogger("ortakag").info(
            "OrtakAğ zaten çalışıyor; komut mevcut örneğe iletildi (%s).", forward_cmd
        )
        return 0

    # 2. Yerel DHCP-DNS Proxy'yi QApplication'dan ÖNCE başlat ki QtWebEngine portu bilsin
    initial_snap = collect_network_snapshot(check_nm_connectivity=False)
    proxy = LocalDhcpDnsProxy(
        dns_servers=initial_snap.preferred_portal_dns_servers,
        use_dhcp_dns=True,
    )
    proxy.start()
    _configure_qtwebengine_proxy_flag(proxy.proxy_url)

    from ortakag.ui.main_window import MainWindow
    from ortakag.ui.tray import TrayController

    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setApplicationDisplayName(__app_name__)
    app.setDesktopFileName(__app_id__)
    app.setQuitOnLastWindowClosed(False)

    # Qt ağ yığınına da yerel DHCP-DNS proxy'yi bildir
    qt_proxy = QNetworkProxy(
        QNetworkProxy.ProxyType.HttpProxy,
        proxy.host,
        proxy.port,
    )
    QNetworkProxy.setApplicationProxy(qt_proxy)

    fixer = SystemFixer()
    tray_available = QSystemTrayIcon.isSystemTrayAvailable()
    window = MainWindow(
        proxy=proxy,
        fixer=fixer,
        minimize_to_tray=tray_available,
    )
    proxy._on_log = window.proxy_log_received.emit  # noqa: SLF001

    tray = TrayController(app, window)
    # Referansı canlı tut
    app._ortakag_tray = tray  # type: ignore[attr-defined]

    def _on_second_instance_command(cmd: str) -> None:
        if cmd == "open-portal":
            window.open_portal_browser()
        elif cmd == "show":
            tray.show_main_window()

    instance_guard.start_listening(_on_second_instance_command)

    if args.open_portal:
        window.open_portal_browser()
    elif not args.start_in_tray or not tray_available:
        window.show()

    try:
        return app.exec()
    finally:
        instance_guard.stop()
        proxy.stop()


if __name__ == "__main__":
    raise SystemExit(main())
