"""MainWindow ve NetworkCheckThread güvenlik / dayanıklılık testleri (Qt offscreen)."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication

    from ortakag.core.local_proxy import LocalDhcpDnsProxy
    from ortakag.core.network_info import NetworkSnapshot
    from ortakag.core.portal_detector import ConnectivityStatus, PortalDetectionResult
    from ortakag.core.system_fixer import SystemFixer
    from ortakag.ui.main_window import MainWindow, NetworkCheckThread

    PYSIDE6_AVAILABLE = True
except ImportError:
    PYSIDE6_AVAILABLE = False


@unittest.skipUnless(PYSIDE6_AVAILABLE, "PySide6 gerekli")
class TestMainWindow(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.proxy = LocalDhcpDnsProxy(dns_servers=[], use_dhcp_dns=True)
        self.fixer = SystemFixer(backup_path=Path(self._tmpdir.name) / "backup.json")
        self.window = MainWindow(self.proxy, self.fixer, minimize_to_tray=False)

    def tearDown(self) -> None:
        self.window.prepare_quit()
        self.window.close()
        self._tmpdir.cleanup()

    def test_network_check_thread_catches_exception_and_unlocks_ui(self) -> None:
        errors: list[str] = []
        worker = NetworkCheckThread(check_nm_connectivity=False)
        worker.failed_check.connect(errors.append)

        with patch(
            "ortakag.ui.main_window.collect_network_snapshot",
            side_effect=ValueError("DNS encode boom"),
        ):
            worker.run()

        self.assertEqual(errors, ["DNS encode boom"])

        # MainWindow _cleanup_thread ve _on_check_failed UI yenilemeyi kilitsiz bırakmalı
        self.window._check_in_progress = True
        self.window._btn_recheck.setEnabled(False)
        self.window._on_check_failed("DNS encode boom")
        self.assertFalse(self.window._check_in_progress)
        self.assertTrue(self.window._btn_recheck.isEnabled())

        # _cleanup_thread tek başına da NetworkCheckThread bitişinde kilidi açmalı
        self.window._check_in_progress = True
        self.window._btn_recheck.setEnabled(False)
        self.window._cleanup_thread(worker)
        self.assertFalse(self.window._check_in_progress)
        self.assertTrue(self.window._btn_recheck.isEnabled())

    def test_portal_window_does_not_mark_online_when_system_dns_is_broken(self) -> None:
        fake_portal = MagicMock()
        self.window._portal_window = fake_portal

        snap = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="172.20.51.74",
            gateway="172.20.51.254",
            dhcp_dns_servers=["172.20.51.254"],
        )
        broken_dns_result = PortalDetectionResult(
            status=ConnectivityStatus.ONLINE,
            reason="Portal geçildi ama sistem DNS çalışmıyor.",
            system_dns_ok=False,
            system_dns_error="Temporary failure",
        )

        self.window._on_check_finished(snap, broken_dns_result, [])
        fake_portal.mark_online.assert_not_called()
        fake_portal.mark_portal_pending.assert_called_once()

        # Sistem DNS düzeldiğinde mark_online çağrılmalı
        fake_portal.reset_mock()
        ok_result = PortalDetectionResult(
            status=ConnectivityStatus.ONLINE,
            reason="İnternet erişimi doğrulandı.",
            system_dns_ok=True,
        )
        self.window._on_check_finished(snap, ok_result, [])
        fake_portal.mark_online.assert_called_once()

    def test_open_external_browser_defaults_to_strict_tls_and_sanitizes_url(self) -> None:
        self.window._snapshot = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="192.168.1.50",
            gateway="192.168.1.1",
        )
        self.window._portal_result = PortalDetectionResult(
            status=ConnectivityStatus.PORTAL_REQUIRED,
            portal_url="file:///etc/passwd",
        )

        with patch(
            "ortakag.ui.main_window.launch_clean_external_browser",
            return_value=(True, "OK"),
        ) as mock_launch:
            self.window.open_external_clean_browser()

        mock_launch.assert_called_once_with(
            "http://192.168.1.1/",
            proxy_host=self.proxy.host,
            proxy_port=self.proxy.port,
            ignore_cert_errors=False,
        )


if __name__ == "__main__":
    unittest.main()
