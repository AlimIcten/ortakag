"""Captive portal dedektörü ve HTTP yanıt değerlendirme testleri."""

from __future__ import annotations

import socket
import ssl
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from ortakag.core.dns_client import DnsLookupResult
from ortakag.core.network_info import NetworkSnapshot
from ortakag.core.portal_detector import (
    DEFAULT_PROBES,
    ConnectivityStatus,
    ProbeEndpoint,
    _check_system_dns_works,
    _https_get_to_ip,
    detect_captive_portal,
    evaluate_probe_response,
    extract_embedded_redirect_url,
)


def _mock_online_http(
    target_ip: str,
    host_header: str,
    path: str,
    port: int = 80,
    timeout: float = 3.5,
) -> tuple[int, dict[str, str], str]:
    if host_header == "connectivitycheck.gstatic.com":
        return 204, {}, ""
    if host_header == "detectportal.firefox.com":
        return 200, {}, "success\n"
    if host_header == "nmcheck.gnome.org":
        return 200, {}, "NetworkManager is online\n"
    if host_header == "captive.apple.com":
        return 200, {}, "<HTML><BODY>Success</BODY></HTML>"
    return 200, {}, "NeverSSL"


class TestPortalDetector(unittest.TestCase):
    def test_google_204_online(self) -> None:
        probe = DEFAULT_PROBES[0]  # Google 204
        online, portal, url = evaluate_probe_response(probe, 204, {}, "", dns_hijacked=False)
        self.assertTrue(online)
        self.assertFalse(portal)
        self.assertEqual(url, "")

    def test_firefox_success_txt_online(self) -> None:
        probe = DEFAULT_PROBES[1]  # Firefox Portal (/success.txt)
        self.assertEqual(probe.path, "/success.txt")
        online, portal, url = evaluate_probe_response(probe, 200, {}, "success\n", dns_hijacked=False)
        self.assertTrue(online)
        self.assertFalse(portal)
        self.assertEqual(url, "")

    def test_http_302_redirect_detects_portal(self) -> None:
        probe = DEFAULT_PROBES[0]
        online, portal, url = evaluate_probe_response(
            probe,
            302,
            {"location": "http://portal.hotel.local/login?dst=abc"},
            "",
            dns_hijacked=False,
        )
        self.assertFalse(online)
        self.assertTrue(portal)
        self.assertEqual(url, "http://portal.hotel.local/login?dst=abc")

    def test_relative_redirect_resolved(self) -> None:
        probe = DEFAULT_PROBES[0]
        online, portal, url = evaluate_probe_response(
            probe,
            302,
            {"location": "/hotspot/login"},
            "",
        )
        self.assertFalse(online)
        self.assertTrue(portal)
        self.assertEqual(url, "http://connectivitycheck.gstatic.com/hotspot/login")

    def test_http_511_detects_portal(self) -> None:
        probe = DEFAULT_PROBES[0]
        body = '<html><meta http-equiv="refresh" content="0;url=http://10.0.0.1/auth"></html>'
        online, portal, url = evaluate_probe_response(probe, 511, {}, body)
        self.assertFalse(online)
        self.assertTrue(portal)
        self.assertEqual(url, "http://10.0.0.1/auth")

    def test_meta_refresh_extracted(self) -> None:
        html = '<html><head><meta http-equiv="refresh" content="0;url=https://wifi.gsb.gov.tr/login"></head></html>'
        extracted = extract_embedded_redirect_url(html, "http://neverssl.com/")
        self.assertEqual(extracted, "https://wifi.gsb.gov.tr/login")

    def test_meta_refresh_reversed_attribute_order(self) -> None:
        html = "<html><head><meta content=\"0; URL='http://192.168.10.1/hotspot'\" http-equiv=\"refresh\"></head></html>"
        extracted = extract_embedded_redirect_url(html, "http://neverssl.com/")
        self.assertEqual(extracted, "http://192.168.10.1/hotspot")

    def test_js_relative_redirect_extracted(self) -> None:
        html = '<script>window.location.href = "/captive/login.html";</script>'
        extracted = extract_embedded_redirect_url(html, "http://10.10.0.1/index")
        self.assertEqual(extracted, "http://10.10.0.1/captive/login.html")

    def test_dns_hijack_prevents_false_online(self) -> None:
        probe = DEFAULT_PROBES[0]
        online, portal, url = evaluate_probe_response(probe, 204, {}, "", dns_hijacked=True)
        self.assertFalse(online)
        self.assertTrue(portal)
        self.assertEqual(url, probe.url)

    def test_detect_captive_portal_no_network(self) -> None:
        snap = NetworkSnapshot()
        res = detect_captive_portal(snap)
        self.assertEqual(res.status, ConnectivityStatus.NO_NETWORK)

    def test_detect_captive_portal_rfc8908_https_captive_false_continues_to_online(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="192.168.1.50",
            gateway="192.168.1.1",
            dhcp_dns_servers=["192.168.1.1"],
            dhcp_captive_portal_uri="https://portal.belediye.local/api/capport",
        )
        public_dns = DnsLookupResult("example.com", "192.168.1.1", ipv4_addresses=["142.250.1.1"])

        with (
            patch("ortakag.core.portal_detector.resolve_with_dhcp_dns", return_value=public_dns),
            patch(
                "ortakag.core.portal_detector._https_get_to_ip",
                return_value=(200, {}, '{"captive": false}'),
            ),
            patch(
                "ortakag.core.portal_detector._http_get_to_ip",
                side_effect=_mock_online_http,
            ),
            patch(
                "ortakag.core.portal_detector._check_system_dns_works",
                return_value=(True, ""),
            ),
        ):
            res = detect_captive_portal(snap)
            self.assertEqual(res.status, ConnectivityStatus.ONLINE)

    def test_detect_captive_portal_rfc8908_https_captive_true(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="192.168.1.50",
            gateway="192.168.1.1",
            dhcp_dns_servers=["192.168.1.1"],
            dhcp_captive_portal_uri="https://portal.belediye.local/api/capport",
        )
        portal_dns = DnsLookupResult("portal.belediye.local", "192.168.1.1", ipv4_addresses=["192.168.1.1"])

        with (
            patch("ortakag.core.portal_detector.resolve_with_dhcp_dns", return_value=portal_dns),
            patch(
                "ortakag.core.portal_detector._https_get_to_ip",
                return_value=(
                    200,
                    {},
                    '{"captive": true, "user-portal-url": "https://portal.belediye.local/login"}',
                ),
            ),
        ):
            res = detect_captive_portal(snap)
            self.assertEqual(res.status, ConnectivityStatus.PORTAL_REQUIRED)
            self.assertTrue(res.rfc8908_api_used)
            self.assertEqual(res.portal_url, "https://portal.belediye.local/login")

    def test_detect_captive_portal_limited_when_all_probes_and_gateway_fail(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="192.168.1.50",
            gateway="192.168.1.1",
            dhcp_dns_servers=["192.168.1.1"],
        )
        failed_dns = DnsLookupResult("test", "192.168.1.1", error="timeout")

        with (
            patch("ortakag.core.portal_detector.resolve_with_dhcp_dns", return_value=failed_dns),
            patch("ortakag.core.portal_detector._http_get_to_ip", side_effect=OSError("refused")),
        ):
            res = detect_captive_portal(snap, probes=DEFAULT_PROBES[:2])
            self.assertEqual(res.status, ConnectivityStatus.LIMITED_OR_DNS_ERROR)
            self.assertEqual(res.portal_url, "http://192.168.1.1/")

    def test_detect_captive_portal_online_reports_broken_system_dns(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="172.20.51.74",
            gateway="172.20.51.254",
            dhcp_dns_servers=["172.20.51.254"],
        )
        public_dns = DnsLookupResult("connectivitycheck.gstatic.com", "172.20.51.254", ipv4_addresses=["142.250.1.1"])

        with (
            patch("ortakag.core.portal_detector.resolve_with_dhcp_dns", return_value=public_dns),
            patch(
                "ortakag.core.portal_detector._http_get_to_ip",
                side_effect=_mock_online_http,
            ),
            patch(
                "ortakag.core.portal_detector._check_system_dns_works",
                return_value=(False, "Temporary failure in name resolution"),
            ),
        ):
            res = detect_captive_portal(snap)

        self.assertEqual(res.status, ConnectivityStatus.ONLINE)
        self.assertFalse(res.system_dns_ok)
        self.assertIn("Temporary failure", res.system_dns_error)

    def test_rejects_unsafe_redirect_and_meta_refresh_urls(self) -> None:
        probe = DEFAULT_PROBES[0]
        online, portal, url = evaluate_probe_response(
            probe,
            302,
            {"location": "file:///etc/passwd"},
            "",
        )
        self.assertFalse(online)
        self.assertTrue(portal)
        self.assertEqual(url, probe.url)

        _, _, js_url = evaluate_probe_response(
            probe,
            302,
            {"location": "javascript:alert(1)"},
            "",
        )
        self.assertEqual(js_url, probe.url)

        html_bad = '<html><meta http-equiv="refresh" content="0;url=file:///etc/passwd"></html>'
        self.assertEqual(extract_embedded_redirect_url(html_bad, "http://neverssl.com/"), "")

    def test_rejects_unsafe_rfc8908_user_portal_url(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="192.168.1.50",
            gateway="192.168.1.1",
            dhcp_dns_servers=["192.168.1.1"],
            dhcp_captive_portal_uri="https://portal.local/api",
        )
        dns_res = DnsLookupResult("portal.local", "192.168.1.1", ipv4_addresses=["192.168.1.1"])
        with (
            patch("ortakag.core.portal_detector.resolve_with_dhcp_dns", return_value=dns_res),
            patch(
                "ortakag.core.portal_detector._https_get_to_ip",
                return_value=(
                    200,
                    {},
                    '{"captive": true, "user-portal-url": "--gpu-launcher=id"}',
                ),
            ),
            patch(
                "ortakag.core.portal_detector._http_get_to_ip",
                side_effect=OSError("unreachable"),
            ),
        ):
            res = detect_captive_portal(snap, probes=DEFAULT_PROBES[:1])

        self.assertNotEqual(res.portal_url, "--gpu-launcher=id")
        self.assertFalse(res.rfc8908_api_used)

    def test_https_get_to_ip_verifies_tls_by_default_and_closes_socket_on_wrap_error(self) -> None:
        fake_raw = MagicMock()
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError("self-signed")

        with (
            patch("ortakag.core.portal_detector.ssl.create_default_context", return_value=fake_ctx),
            patch("ortakag.core.portal_detector.socket.create_connection", return_value=fake_raw),
        ):
            with self.assertRaises(ssl.SSLCertVerificationError):
                _https_get_to_ip("192.168.1.1", "portal.local", "portal.local", "/api")

        # Varsayılan doğrulama devre dışı bırakılmamış olmalı ve raw_sock mutlaka kapatılmalı
        self.assertNotEqual(fake_ctx.verify_mode, ssl.CERT_NONE)
        fake_raw.close.assert_called_once()

    def test_check_system_dns_works_rejects_cgnat_and_private_accepts_global(self) -> None:
        for non_global in ["100.64.0.1", "100.127.255.254", "192.168.1.1", "127.0.0.1", "0.0.0.0"]:
            with self.subTest(ip=non_global):
                fake_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (non_global, 80))]
                with patch("ortakag.core.portal_detector.socket.getaddrinfo", return_value=fake_infos):
                    ok, err = _check_system_dns_works("connectivitycheck.gstatic.com", timeout=1.0)
                self.assertFalse(ok)
                self.assertIn(non_global, err)

        global_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.250.1.1", 80))]
        with patch("ortakag.core.portal_detector.socket.getaddrinfo", return_value=global_infos):
            ok, err = _check_system_dns_works("connectivitycheck.gstatic.com", timeout=1.0)
        self.assertTrue(ok)
        self.assertEqual(err, "")

    def test_check_system_dns_works_does_not_leak_threads_when_blocked(self) -> None:
        release = threading.Event()
        entered = threading.Event()
        call_count = 0

        def blocking_getaddrinfo(*_args, **_kwargs):
            nonlocal call_count
            call_count += 1
            entered.set()
            release.wait(timeout=5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.250.1.1", 80))]

        before_threads = threading.active_count()
        try:
            with patch("ortakag.core.portal_detector.socket.getaddrinfo", side_effect=blocking_getaddrinfo):
                for _ in range(4):
                    ok, err = _check_system_dns_works("slow.example.test", timeout=0.05)
                    self.assertFalse(ok)
                    self.assertIn("zaman aşımı", err)
                entered.wait(timeout=1.0)
                # Tek sınırlı işçi kullanıldığı için en fazla 1 yeni iş parçacığı ve 1 çağrı olmalı
                self.assertEqual(call_count, 1)
                self.assertLessEqual(threading.active_count(), before_threads + 1)
        finally:
            release.set()
            # Takılı görevin tamamlanmasını bekle ki sonraki testleri etkilemesin
            time.sleep(0.05)

    def test_detect_captive_portal_runs_probes_concurrently(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            ipv4_address="192.168.1.50",
            gateway="192.168.1.1",
            dhcp_dns_servers=["192.168.1.1"],
        )
        public_dns = DnsLookupResult("example.com", "192.168.1.1", ipv4_addresses=["142.250.1.1"])
        probes = [
            ProbeEndpoint("P1", "connectivitycheck.gstatic.com", "/generate_204", 204),
            ProbeEndpoint("P2", "detectportal.firefox.com", "/success.txt", 200, "success"),
            ProbeEndpoint("P3", "nmcheck.gnome.org", "/check_network_status.txt", 200, "NetworkManager is online"),
        ]

        def slow_http(target_ip: str, host_header: str, path: str, port: int = 80, timeout: float = 3.5):
            time.sleep(0.15)
            return _mock_online_http(target_ip, host_header, path, port=port, timeout=timeout)

        with (
            patch("ortakag.core.portal_detector.resolve_with_dhcp_dns", return_value=public_dns),
            patch("ortakag.core.portal_detector._http_get_to_ip", side_effect=slow_http),
            patch("ortakag.core.portal_detector._check_system_dns_works", return_value=(True, "")),
        ):
            t0 = time.monotonic()
            res = detect_captive_portal(snap, probes=probes)
            elapsed = time.monotonic() - t0

        self.assertEqual(res.status, ConnectivityStatus.ONLINE)
        # 3 probe * 0.15s = 0.45s sıralı olurdu; paralel çalışmada ~0.15-0.25s sürmeli
        self.assertLess(elapsed, 0.35)


if __name__ == "__main__":
    unittest.main()
