"""Uçtan uca Captive Portal simülasyon testleri (DNS hijack + HTTP 302/511/meta-refresh/RFC 8908 + Proxy)."""

from __future__ import annotations

import http.client
import unittest
from unittest.mock import patch

from ortakag.core.dns_client import query_dns_server
from ortakag.core.local_proxy import LocalDhcpDnsProxy
from ortakag.core.network_info import NetworkSnapshot
from ortakag.core.portal_detector import (
    DEFAULT_PROBES,
    ConnectivityStatus,
    _http_get_to_ip,
    detect_captive_portal,
)
from scripts.simulate_captive_portal import CaptivePortalSimulator, PortalMode


class TestCaptivePortalSimulation(unittest.TestCase):
    def _run_full_lifecycle(self, mode: PortalMode) -> None:
        sim = CaptivePortalSimulator(
            bind_ip="127.0.0.1",
            http_port=0,
            dns_port=0,
            mode=mode,
            hijack_ip="10.99.0.1",
            online_ip="93.184.216.34",
            quiet=True,
        )
        http_port, dns_port = sim.start()
        assert dns_port is not None
        proxy = LocalDhcpDnsProxy(dns_servers=["127.0.0.1"], use_dhcp_dns=True, allow_loopback=True)
        proxy_port = proxy.start()

        try:
            snap = NetworkSnapshot(
                interface="wlan0",
                device_type="wifi",
                connection_name="Belediye-Sim",
                ssid="Belediye-Sim",
                ipv4_address="10.99.0.50",
                gateway="10.99.0.1",
                dhcp_dns_servers=["10.99.0.1"],
                dhcp_captive_portal_uri=sim.rfc8908_api_url if mode == "rfc8908" else "",
            )

            # DNS sorgularını gerçek UDP simülatör portuna, HTTP port 80'i simülatör HTTP portuna yönlendir
            def routed_dns(hostname: str, _servers: list[str], timeout: float = 2.0, allow_system_fallback: bool = True):
                return query_dns_server(hostname, "127.0.0.1", timeout=timeout, port=dns_port)

            def routed_http(target_ip: str, host_header: str, path: str, port: int = 80, timeout: float = 3.5):
                return _http_get_to_ip("127.0.0.1", host_header, path, port=http_port, timeout=timeout)

            with (
                patch("ortakag.core.portal_detector.resolve_with_dhcp_dns", side_effect=routed_dns),
                patch("ortakag.core.portal_detector._http_get_to_ip", side_effect=routed_http),
            ):
                # 1. Giriş öncesi: Portal tespit edilmeli
                before = detect_captive_portal(snap, probes=DEFAULT_PROBES[:2])
                self.assertEqual(before.status, ConnectivityStatus.PORTAL_REQUIRED)
                self.assertEqual(before.portal_url, sim.login_url)
                if mode == "rfc8908":
                    self.assertTrue(before.rfc8908_api_used)
                else:
                    self.assertTrue(before.dns_hijack_detected)

                # 2. Yerel DHCP-DNS proxy üzerinden giriş sayfasını aç ve POST /login ile oturum aç
                with patch.object(proxy, "_resolve_host", return_value=("127.0.0.1", "sim-dhcp")):
                    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=3.0)
                    conn.request("GET", sim.login_url, headers={"Host": f"127.0.0.1:{http_port}"})
                    login_page = conn.getresponse()
                    html = login_page.read().decode("utf-8")
                    self.assertEqual(login_page.status, 200)
                    self.assertIn("Giriş Yap", html)
                    conn.close()

                    conn2 = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=3.0)
                    conn2.request(
                        "POST",
                        sim.login_url,
                        body=b"",
                        headers={"Host": f"127.0.0.1:{http_port}", "Content-Length": "0"},
                    )
                    post_resp = conn2.getresponse()
                    post_resp.read()
                    self.assertEqual(post_resp.status, 302)
                    conn2.close()

                self.assertTrue(sim.authenticated)

                # 3. Giriş sonrası: İnternet erişimi ONLINE olarak doğrulanmalı
                after = detect_captive_portal(snap, probes=DEFAULT_PROBES[:2])
                self.assertEqual(after.status, ConnectivityStatus.ONLINE)
                self.assertFalse(after.dns_hijack_detected)
        finally:
            proxy.stop()
            sim.stop()

    def test_simulation_mode_302(self) -> None:
        self._run_full_lifecycle("302")

    def test_simulation_mode_meta_refresh(self) -> None:
        self._run_full_lifecycle("meta-refresh")

    def test_simulation_mode_http_511(self) -> None:
        self._run_full_lifecycle("511")

    def test_simulation_mode_rfc8908(self) -> None:
        self._run_full_lifecycle("rfc8908")


if __name__ == "__main__":
    unittest.main()
