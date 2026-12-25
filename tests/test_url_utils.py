"""Portal URL doğrulama ve temizleme (url_utils) birim testleri."""

from __future__ import annotations

import unittest

from ortakag.core.url_utils import is_safe_http_url, sanitize_portal_url


class TestUrlUtils(unittest.TestCase):
    def test_valid_http_and_https_urls(self) -> None:
        valid_urls = [
            "http://neverssl.com/",
            "https://wifi.gsb.gov.tr/login?next=%2Fhome",
            "http://192.168.1.1:8080/portal",
            "http://[fe80::1]/login",
            "HTTPS://PORTAL.EXAMPLE.COM/auth",
        ]
        for url in valid_urls:
            with self.subTest(url=url):
                self.assertTrue(is_safe_http_url(url))
                self.assertEqual(sanitize_portal_url(url), url)

    def test_rejects_dangerous_schemes_and_injections(self) -> None:
        dangerous = [
            "",
            "   ",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "ftp://example.com/file",
            "chrome://settings",
            "--gpu-launcher=id",
            "--proxy-server=http://evil:8080",
            "-new-window",
            "http://example.com/\r\nX-Inject: 1",
            "http://example.com/\nfoo",
            "http://example.com/\x00bar",
            "http://example.com/\x1b[31m",
            "http://",
            "https:///missing-host",
            "http://example.com:99999/",
            "http://bad host.example/",
        ]
        for url in dangerous:
            with self.subTest(url=url):
                self.assertFalse(is_safe_http_url(url))
                self.assertEqual(sanitize_portal_url(url), "")

    def test_sanitize_with_base_url_resolves_relative_and_blocks_unsafe(self) -> None:
        self.assertEqual(
            sanitize_portal_url("/hotspot/login", base_url="http://10.0.0.1/index"),
            "http://10.0.0.1/hotspot/login",
        )
        self.assertEqual(
            sanitize_portal_url("file:///etc/passwd", base_url="http://10.0.0.1/"),
            "",
        )
        self.assertEqual(
            sanitize_portal_url("javascript:alert(1)", base_url="http://10.0.0.1/"),
            "",
        )
        self.assertEqual(
            sanitize_portal_url("--proxy-server=evil", base_url="http://10.0.0.1/"),
            "",
        )
        self.assertEqual(
            sanitize_portal_url("/ok\r\nInjected: yes", base_url="http://10.0.0.1/"),
            "",
        )


if __name__ == "__main__":
    unittest.main()
