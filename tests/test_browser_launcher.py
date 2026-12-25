"""Harici temiz profilli tarayıcı başlatıcı birim testleri."""

from __future__ import annotations

from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

from ortakag.core.browser_launcher import (
    detect_available_external_browser,
    launch_clean_external_browser,
)


class TestBrowserLauncher(unittest.TestCase):
    def test_detect_prefers_chromium_over_firefox_and_xdg(self) -> None:
        def fake_which(cmd: str) -> str | None:
            if cmd in ("chromium", "firefox", "xdg-open"):
                return f"/usr/bin/{cmd}"
            return None

        with patch("ortakag.core.browser_launcher.shutil.which", side_effect=fake_which):
            self.assertEqual(detect_available_external_browser(), ("chromium", "/usr/bin/chromium"))

    def test_detect_falls_back_to_firefox_then_xdg(self) -> None:
        with patch(
            "ortakag.core.browser_launcher.shutil.which",
            side_effect=lambda c: "/usr/bin/firefox" if c == "firefox" else None,
        ):
            self.assertEqual(detect_available_external_browser(), ("firefox", "/usr/bin/firefox"))

        with patch(
            "ortakag.core.browser_launcher.shutil.which",
            side_effect=lambda c: "/usr/bin/xdg-open" if c == "xdg-open" else None,
        ):
            self.assertEqual(detect_available_external_browser(), ("xdg", "/usr/bin/xdg-open"))

        with patch("ortakag.core.browser_launcher.shutil.which", return_value=None):
            self.assertIsNone(detect_available_external_browser())

    def test_launch_chromium_passes_proxy_and_disables_doh(self) -> None:
        captured: list[list[str]] = []

        def fake_popen(args: list[str], **_kwargs):
            captured.append(args)
            return None

        with (
            patch(
                "ortakag.core.browser_launcher.detect_available_external_browser",
                return_value=("chromium", "/usr/bin/chromium"),
            ),
            patch("ortakag.core.browser_launcher.subprocess.Popen", side_effect=fake_popen),
        ):
            ok, msg = launch_clean_external_browser(
                "http://neverssl.com/",
                proxy_host="127.0.0.1",
                proxy_port=43210,
                ignore_cert_errors=True,
            )

        self.assertTrue(ok)
        self.assertIn("chromium", msg)
        self.assertEqual(len(captured), 1)
        args = captured[0]
        self.assertIn("--proxy-server=http://127.0.0.1:43210", args)
        self.assertIn("--ignore-certificate-errors", args)
        self.assertTrue(any("DnsOverHttps" in a for a in args))
        self.assertEqual(args[-2:], ["--", "http://neverssl.com/"])

        # Test sırasında oluşturulan geçici profil dizinini temizle
        for a in args:
            if a.startswith("--user-data-dir="):
                shutil.rmtree(a.split("=", 1)[1], ignore_errors=True)

    def test_launch_chromium_defaults_to_strict_tls_without_ignore_cert_flag(self) -> None:
        captured: list[list[str]] = []

        def fake_popen(args: list[str], **_kwargs):
            captured.append(args)
            return None

        with (
            patch(
                "ortakag.core.browser_launcher.detect_available_external_browser",
                return_value=("chromium", "/usr/bin/chromium"),
            ),
            patch("ortakag.core.browser_launcher.subprocess.Popen", side_effect=fake_popen),
        ):
            ok, _msg = launch_clean_external_browser("https://portal.example.com/")

        self.assertTrue(ok)
        args = captured[0]
        self.assertNotIn("--ignore-certificate-errors", args)
        self.assertEqual(args[-2:], ["--", "https://portal.example.com/"])
        for a in args:
            if a.startswith("--user-data-dir="):
                shutil.rmtree(a.split("=", 1)[1], ignore_errors=True)

    def test_launch_firefox_writes_user_js_with_proxy_and_no_doh(self) -> None:
        captured: list[list[str]] = []

        def fake_popen(args: list[str], **_kwargs):
            captured.append(args)
            return None

        with (
            patch(
                "ortakag.core.browser_launcher.detect_available_external_browser",
                return_value=("firefox", "/usr/bin/firefox"),
            ),
            patch("ortakag.core.browser_launcher.subprocess.Popen", side_effect=fake_popen),
        ):
            ok, msg = launch_clean_external_browser(
                "http://portal.local/",
                proxy_host="127.0.0.1",
                proxy_port=54321,
            )

        self.assertTrue(ok)
        self.assertIn("firefox", msg)
        args = captured[0]
        self.assertEqual(args[-2:], ["--", "http://portal.local/"])
        profile_idx = args.index("--profile") + 1
        profile_dir = Path(args[profile_idx])
        try:
            user_js = (profile_dir / "user.js").read_text(encoding="utf-8")
            self.assertIn('user_pref("network.trr.mode", 5);', user_js)
            self.assertIn('user_pref("dom.security.https_only_mode", false);', user_js)
            self.assertIn('user_pref("network.proxy.http_port", 54321);', user_js)
        finally:
            shutil.rmtree(profile_dir, ignore_errors=True)

    def test_temporary_profile_cleaned_up_after_process_exits(self) -> None:
        import time

        created_dirs: list[Path] = []

        class _FakeProc:
            def wait(self) -> int:
                return 0

        def fake_popen(args: list[str], **_kwargs):
            for a in args:
                if a.startswith("--user-data-dir="):
                    created_dirs.append(Path(a.split("=", 1)[1]))
            return _FakeProc()

        with (
            patch(
                "ortakag.core.browser_launcher.detect_available_external_browser",
                return_value=("chromium", "/usr/bin/chromium"),
            ),
            patch("ortakag.core.browser_launcher.subprocess.Popen", side_effect=fake_popen),
        ):
            ok, _msg = launch_clean_external_browser("http://neverssl.com/", proxy_port=0)

        self.assertTrue(ok)
        self.assertEqual(len(created_dirs), 1)
        # Arka plan temizlik iş parçacığının dizini silmesini bekle
        deadline = time.monotonic() + 2.0
        while created_dirs[0].exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(created_dirs[0].exists())

    def test_launch_xdg_open_passes_validated_http_url_without_double_dash(self) -> None:
        captured: list[list[str]] = []

        with (
            patch(
                "ortakag.core.browser_launcher.detect_available_external_browser",
                return_value=("xdg", "/usr/bin/xdg-open"),
            ),
            patch(
                "ortakag.core.browser_launcher.subprocess.Popen",
                side_effect=lambda args, **_kw: captured.append(args),
            ),
        ):
            ok, _msg = launch_clean_external_browser("http://portal.example.com/login")

        self.assertTrue(ok)
        self.assertEqual(captured, [["/usr/bin/xdg-open", "http://portal.example.com/login"]])

    def test_launch_rejects_unsafe_urls_before_spawning_process(self) -> None:
        unsafe_urls = [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "--gpu-launcher=id",
            "-P",
            "http://example.com/\r\nInjected",
            "http://example.com/\x00evil",
            "",
        ]
        with patch("ortakag.core.browser_launcher.subprocess.Popen") as mock_popen:
            for bad_url in unsafe_urls:
                with self.subTest(bad_url=bad_url):
                    ok, msg = launch_clean_external_browser(bad_url)
                    self.assertFalse(ok)
                    self.assertIn("reddedildi", msg)
            mock_popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
