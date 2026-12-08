"""SystemFixer yedekleme, geri alma ve NetworkManager onarım testleri."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ortakag.core.network_info import NetworkSnapshot, VpnInfo
from ortakag.core.system_fixer import SystemFixer, set_autostart_enabled


class TestSystemFixer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.backup_path = Path(self._tmpdir.name) / "backup_state.json"
        self.fixer = SystemFixer(backup_path=self.backup_path)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_enable_temp_dhcp_dns_records_backup_and_restores(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="KafeWiFi",
            ignore_auto_dns=True,
            static_dns_configured=["1.1.1.1", "8.8.8.8"],
        )
        calls: list[list[str]] = []

        def fake_run(args: list[str], timeout: float = 5.0):
            calls.append(args)
            return 0, "", ""

        with patch("ortakag.core.system_fixer.run_cmd", side_effect=fake_run):
            res = self.fixer.enable_temp_dhcp_dns(snap)

        self.assertTrue(res.ok)
        self.assertTrue(self.fixer.has_pending_backups())
        data = json.loads(self.backup_path.read_text(encoding="utf-8"))
        self.assertEqual(
            data["connections"]["KafeWiFi"],
            {"ipv4.ignore-auto-dns": "yes", "ipv4.dns": "1.1.1.1 8.8.8.8"},
        )

        # Geri alma
        calls.clear()
        with patch("ortakag.core.system_fixer.run_cmd", side_effect=fake_run):
            restore_res = self.fixer.restore_all_backups()

        self.assertTrue(restore_res.ok)
        self.assertFalse(self.fixer.has_pending_backups())
        self.assertTrue(any("modify" in c and "KafeWiFi" in c for c in calls))

    def test_failed_nmcli_modify_does_not_create_phantom_backup(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="KafeWiFi",
            ignore_auto_dns=True,
            static_dns_configured=["1.1.1.1"],
        )
        with patch("ortakag.core.system_fixer.run_cmd", return_value=(1, "", "permission denied")):
            res = self.fixer.enable_temp_dhcp_dns(snap)

        self.assertFalse(res.ok)
        self.assertFalse(self.fixer.has_pending_backups())

    def test_pin_mac_permanent_rejects_ethernet(self) -> None:
        snap = NetworkSnapshot(interface="eth0", device_type="ethernet", connection_name="Wired")
        res = self.fixer.pin_mac_permanent(snap)
        self.assertFalse(res.ok)

    def test_pin_mac_permanent_preserves_first_original_value(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="KYK",
            cloned_mac_setting="random",
        )
        with patch("ortakag.core.system_fixer.run_cmd", return_value=(0, "", "")):
            res1 = self.fixer.pin_mac_permanent(snap)
            snap.cloned_mac_setting = "permanent"
            res2 = self.fixer.pin_mac_permanent(snap)

        self.assertTrue(res1.ok)
        self.assertTrue(res2.ok)
        data = json.loads(self.backup_path.read_text(encoding="utf-8"))
        # İkinci çağrı ilk orijinal değeri ("random") ezmemeli
        self.assertEqual(data["connections"]["KYK"]["802-11-wireless.cloned-mac-address"], "random")

    def test_pause_nm_vpns_and_restore(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            active_vpns=[
                VpnInfo(name="Mullvad", kind="wireguard", can_pause_via_nm=True),
                VpnInfo(name="Tailscale", kind="tailscale", can_pause_via_nm=False),
            ],
        )
        with patch("ortakag.core.system_fixer.run_cmd", return_value=(0, "", "")):
            res = self.fixer.pause_nm_vpns(snap)
        self.assertTrue(res.ok)
        self.assertIn("Mullvad", res.message)
        self.assertTrue(self.fixer.has_pending_backups())

        with patch("ortakag.core.system_fixer.run_cmd", return_value=(0, "", "")):
            res_restore = self.fixer.restore_all_backups()
        self.assertTrue(res_restore.ok)
        self.assertFalse(self.fixer.has_pending_backups())

    def test_flush_dns_cache_fallback_to_pkexec(self) -> None:
        with (
            patch("ortakag.core.system_fixer.shutil.which", side_effect=lambda x: f"/usr/bin/{x}"),
            patch(
                "ortakag.core.system_fixer.run_cmd",
                side_effect=[(1, "", "auth required"), (0, "", "")],
            ),
        ):
            res = self.fixer.flush_dns_cache()
        self.assertTrue(res.ok)

    def test_set_autostart_enabled_creates_and_removes_desktop_file(self) -> None:
        fake_autostart = Path(self._tmpdir.name) / "autostart" / "ortakag.desktop"
        with patch("ortakag.core.system_fixer.AUTOSTART_FILE", fake_autostart):
            res_on = set_autostart_enabled(True, exec_cmd="/usr/local/bin/ortakag --tray")
            self.assertTrue(res_on.ok)
            self.assertTrue(fake_autostart.exists())
            self.assertIn("Exec=/usr/local/bin/ortakag --tray", fake_autostart.read_text(encoding="utf-8"))

            res_off = set_autostart_enabled(False)
            self.assertTrue(res_off.ok)
            self.assertFalse(fake_autostart.exists())


if __name__ == "__main__":
    unittest.main()
