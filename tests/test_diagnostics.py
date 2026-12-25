"""Sorun analizi (diagnostics) ve nmcli ayrıştırıcı birim testleri."""

from __future__ import annotations

import unittest

from ortakag.core.diagnostics import Severity, analyze_network
from ortakag.core.network_info import (
    FirewallInfo,
    NetworkSnapshot,
    ResolvedInfo,
    VpnInfo,
    split_nmcli_terse,
)
from ortakag.core.portal_detector import ConnectivityStatus, PortalDetectionResult


class TestDiagnostics(unittest.TestCase):
    def test_split_nmcli_terse_escaped_colons(self) -> None:
        line = r"wlan0:wifi:connected:Kafe\:Ozel\:Wifi"
        self.assertEqual(split_nmcli_terse(line), ["wlan0", "wifi", "connected", "Kafe:Ozel:Wifi"])

    def test_no_network_returns_only_critical_no_network(self) -> None:
        snap = NetworkSnapshot()
        portal_res = PortalDetectionResult(status=ConnectivityStatus.NO_NETWORK)
        issues = analyze_network(snap, portal_res)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].code, "NO_NETWORK")
        self.assertEqual(issues[0].severity, Severity.CRITICAL)

    def test_detects_vpn_custom_dns_dnssec_and_mac_random(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="KYK-WIFI",
            ssid="KYK-WIFI",
            state="connected",
            ipv4_address="10.20.30.40",
            gateway="10.20.30.1",
            dhcp_dns_servers=["10.20.30.1"],
            active_dns_servers=["1.1.1.1"],
            ignore_auto_dns=True,
            static_dns_configured=["1.1.1.1"],
            cloned_mac_setting="random",
            ipv6_method="auto",
            resolved=ResolvedInfo(active=True, dnssec="yes", dns_over_tls="yes"),
            active_vpns=[VpnInfo(name="Mullvad-TR", kind="wireguard", can_pause_via_nm=True)],
            nm_connectivity_conf_present=False,
        )
        portal_res = PortalDetectionResult(
            status=ConnectivityStatus.PORTAL_REQUIRED,
            portal_url="https://wifi.gsb.gov.tr/",
            reason="HTTP 302 yönlendirme tespit edildi.",
        )

        issues = analyze_network(snap, portal_res)
        codes = {i.code for i in issues}
        self.assertIn("PORTAL_REQUIRED", codes)
        self.assertIn("VPN_ACTIVE", codes)
        self.assertIn("CUSTOM_DNS_OVERRIDE", codes)
        self.assertIn("RESOLVED_STRICT_DNS", codes)
        self.assertIn("MAC_RANDOMIZED", codes)
        self.assertIn("IPV6_MAY_INTERFERE", codes)
        self.assertIn("NM_CONNECTIVITY_MISSING", codes)

        vpn_issue = next(i for i in issues if i.code == "VPN_ACTIVE")
        self.assertEqual(vpn_issue.severity, Severity.CRITICAL)
        self.assertEqual(vpn_issue.fix_id, "pause_nm_vpns")
        # Önem sırasına göre sıralı olmalı (CRITICAL en başta)
        self.assertEqual(issues[0].severity, Severity.CRITICAL)

    def test_online_with_vpn_marks_vpn_as_info(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="Kafe",
            ipv4_address="192.168.1.20",
            gateway="192.168.1.1",
            active_vpns=[VpnInfo(name="Tailscale", kind="tailscale", can_pause_via_nm=False)],
            nm_connectivity_conf_present=True,
        )
        portal_res = PortalDetectionResult(status=ConnectivityStatus.ONLINE)
        issues = analyze_network(snap, portal_res)
        vpn_issue = next(i for i in issues if i.code == "VPN_ACTIVE")
        self.assertEqual(vpn_issue.severity, Severity.INFO)
        self.assertEqual(vpn_issue.fix_id, "")

    def test_limited_connection_reports_active_firewall(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="Belediye-WiFi",
            ipv4_address="10.0.0.5",
            gateway="10.0.0.1",
            firewall=FirewallInfo(ufw_active=True, summary="UFW"),
            nm_connectivity_conf_present=True,
        )
        portal_res = PortalDetectionResult(status=ConnectivityStatus.LIMITED_OR_DNS_ERROR, reason="Timeout")
        issues = analyze_network(snap, portal_res)
        codes = {i.code for i in issues}
        self.assertIn("LIMITED_CONN", codes)
        self.assertIn("FIREWALL_ACTIVE", codes)

    def test_detects_global_resolved_public_dns_without_nm_static_dns(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="Kafe",
            ipv4_address="192.168.1.50",
            gateway="192.168.1.1",
            dhcp_dns_servers=["192.168.1.1"],
            active_dns_servers=["192.168.1.1"],
            ignore_auto_dns=False,
            static_dns_configured=[],
            resolved=ResolvedInfo(active=True, dnssec="no", dns_over_tls="no", current_dns=["1.1.1.1"]),
            nm_connectivity_conf_present=True,
        )
        portal_res = PortalDetectionResult(status=ConnectivityStatus.PORTAL_REQUIRED)
        issues = analyze_network(snap, portal_res)
        dns_issues = [i for i in issues if i.code == "CUSTOM_DNS_OVERRIDE"]
        self.assertEqual(len(dns_issues), 1)
        self.assertIn("1.1.1.1", dns_issues[0].title)
        self.assertEqual(dns_issues[0].fix_id, "enable_temp_dhcp_dns")

    def test_online_with_broken_system_dns_raises_critical_issue_with_fix(self) -> None:
        snap = NetworkSnapshot(
            interface="wlan0",
            device_type="wifi",
            connection_name="Uskudar Wifi",
            ipv4_address="172.20.51.74",
            gateway="172.20.51.254",
            dhcp_dns_servers=["172.20.51.254"],
            active_dns_servers=["172.20.51.254"],
            resolved=ResolvedInfo(
                active=True,
                dnssec="no/unsupported",
                dns_over_tls="yes",
                current_dns=["172.20.51.254", "1.1.1.1"],
            ),
            nm_connectivity_conf_present=True,
        )
        portal_res = PortalDetectionResult(
            status=ConnectivityStatus.ONLINE,
            reason="Captive portal geçildi ancak sistem DNS çalışmıyor.",
            system_dns_ok=False,
            system_dns_error="Temporary failure in name resolution",
        )
        issues = analyze_network(snap, portal_res)
        codes = [i.code for i in issues]
        self.assertIn("SYSTEM_DNS_BROKEN", codes)
        self.assertNotIn("ONLINE_OK", codes)
        sys_dns_issue = next(i for i in issues if i.code == "SYSTEM_DNS_BROKEN")
        self.assertEqual(sys_dns_issue.severity, Severity.CRITICAL)
        self.assertEqual(sys_dns_issue.fix_id, "enable_temp_dhcp_dns")

        strict_issue = next(i for i in issues if i.code == "RESOLVED_STRICT_DNS")
        self.assertEqual(strict_issue.fix_id, "enable_temp_dhcp_dns")


if __name__ == "__main__":
    unittest.main()
