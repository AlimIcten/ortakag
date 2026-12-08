"""Captive portal dedektörü ve HTTP yanıt değerlendirme testleri."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from ortakag.core.dns_client import DnsLookupResult
from ortakag.core.network_info import NetworkSnapshot
from ortakag.core.portal_detector import (
    DEFAULT_PROBES,
    ConnectivityStatus,
    detect_captive_portal,
    evaluate_probe_response,
    extract_embedded_redirect_url,
)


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
                side_effect=[
                    (204, {}, ""),
                    (200, {}, "<meta>success</meta>"),
                ],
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


if __name__ == "__main__":
    unittest.main()
