"""network_info modülü (nmcli, fallback ip route, resolved, VPN, DNS önceliği) testleri."""

from __future__ import annotations

import time
import unittest
from unittest.mock import patch

from ortakag.core.network_info import (
    NetworkSnapshot,
    _inspect_resolved,
    _inspect_vpns,
    _parse_resolved_section,
    collect_network_snapshot,
    list_wifi_networks,
)


class TestNetworkInfo(unittest.TestCase):
    def test_preferred_portal_dns_servers_ordering(self) -> None:
        snap = NetworkSnapshot(
            gateway="192.168.10.1",
            dhcp_dns_servers=["8.8.8.8", "10.0.0.53", "127.0.0.53"],
            active_dns_servers=["1.1.1.1", "192.168.10.2"],
        )
        # Sıra: özel DHCP DNS -> gateway -> kalan DHCP DNS -> özel aktif DNS -> kamusal aktif DNS
        # 127.* dışarıda bırakılır
        self.assertEqual(
            snap.preferred_portal_dns_servers,
            ["10.0.0.53", "192.168.10.1", "8.8.8.8", "192.168.10.2", "1.1.1.1"],
        )

    def test_preferred_portal_dns_servers_prioritizes_cgnat(self) -> None:
        snap = NetworkSnapshot(
            gateway="100.64.0.1",
            dhcp_dns_servers=["100.64.0.2"],
        )
        self.assertEqual(snap.preferred_portal_dns_servers, ["100.64.0.2", "100.64.0.1"])

    def test_collect_network_snapshot_with_nmcli_and_rfc8908(self) -> None:
        def fake_run_cmd(args: list[str], timeout: float = 5.0):
            if args[:4] == ["nmcli", "-t", "-f", "NAME,TYPE,DEVICE"]:
                return 0, "", ""
            if args[:3] == ["ip", "-o", "link"]:
                return 0, "1: lo: <LOOPBACK>\n2: wlan0: <UP>", ""
            if args[:2] == ["systemctl", "is-active"]:
                return 3, "inactive", ""
            if args[:4] == ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION"]:
                return (
                    0,
                    "wlan0:wifi:connected:Kafe\\:WiFi\nwlan1:wifi:connecting (getting IP):Other\neth0:ethernet:disconnected:--",
                    "",
                )
            if args[:3] == ["nmcli", "-t", "device"]:
                return (
                    0,
                    "\n".join(
                        [
                            "GENERAL.HWADDR:AA\\:BB\\:CC\\:DD\\:EE\\:FF",
                            "IP4.ADDRESS[1]:192.168.50.42/24",
                            "IP4.GATEWAY:192.168.50.1",
                            "IP4.DNS[1]:1.1.1.1",
                            "DHCP4.OPTION[1]:domain_name_servers = 192.168.50.1 192.168.50.2",
                            'DHCP4.OPTION[2]:captive_portal_uri = "https://portal.kafe.local/api"',
                        ]
                    ),
                    "",
                )
            if args[:3] == ["nmcli", "-t", "-f"] and args[4:6] == ["connection", "show"]:
                return (
                    0,
                    "\n".join(
                        [
                            "connection.uuid:1234-uuid",
                            "802-11-wireless.ssid:Kafe\\:WiFi",
                            "802-11-wireless.cloned-mac-address:random",
                            "ipv4.ignore-auto-dns:yes",
                            "ipv4.dns:1.1.1.1,8.8.8.8",
                            "ipv4.dns-search:corp.local",
                            "connection.dns-over-tls:-1",
                            "connection.dnssec:-1",
                            "ipv6.method:auto",
                        ]
                    ),
                    "",
                )
            if args[:3] == ["nmcli", "networking", "connectivity"]:
                return 0, "portal", ""
            return -1, "", "not found"

        with (
            patch("ortakag.core.network_info.run_cmd", side_effect=fake_run_cmd),
            patch("ortakag.core.network_info._parse_resolv_conf", return_value=["127.0.0.53"]),
            patch("ortakag.core.network_info._check_nm_connectivity_conf", return_value=True),
        ):
            snap = collect_network_snapshot()

        self.assertTrue(snap.is_connected_to_network)
        self.assertEqual(snap.interface, "wlan0")  # connected tercih edilmeli, connecting değil
        self.assertEqual(snap.connection_name, "Kafe:WiFi")
        self.assertEqual(snap.ssid, "Kafe:WiFi")
        self.assertEqual(snap.ipv4_address, "192.168.50.42")
        self.assertEqual(snap.gateway, "192.168.50.1")
        self.assertEqual(snap.dhcp_dns_servers, ["192.168.50.1", "192.168.50.2"])
        self.assertEqual(snap.dhcp_captive_portal_uri, "https://portal.kafe.local/api")
        self.assertTrue(snap.ignore_auto_dns)
        self.assertEqual(snap.static_dns_configured, ["1.1.1.1", "8.8.8.8"])
        self.assertEqual(snap.cloned_mac_setting, "random")
        self.assertEqual(snap.nm_connectivity, "portal")

    def test_collect_network_snapshot_fallback_without_nmcli(self) -> None:
        def fake_run_cmd(args: list[str], timeout: float = 5.0):
            if args[0] == "nmcli":
                return -1, "", "Komut bulunamadı: nmcli"
            if args == ["ip", "-4", "route", "show", "default"]:
                return 0, "default via 10.0.0.1 dev wlan0 proto dhcp metric 600", ""
            if args == ["ip", "-4", "-o", "addr", "show", "dev", "wlan0"]:
                return 0, "3: wlan0    inet 10.0.0.25/24 brd 10.0.0.255 scope global wlan0", ""
            if args[:2] == ["systemctl", "is-active"]:
                return 3, "inactive", ""
            if args[:3] == ["ip", "-o", "link"]:
                return 0, "", ""
            return -1, "", ""

        with (
            patch("ortakag.core.network_info.run_cmd", side_effect=fake_run_cmd),
            patch("ortakag.core.network_info._parse_resolv_conf", return_value=[]),
            patch("ortakag.core.network_info._check_nm_connectivity_conf", return_value=False),
        ):
            snap = collect_network_snapshot()

        self.assertTrue(snap.is_connected_to_network)
        self.assertEqual(snap.interface, "wlan0")
        self.assertEqual(snap.device_type, "wifi")
        self.assertEqual(snap.gateway, "10.0.0.1")
        self.assertEqual(snap.ipv4_address, "10.0.0.25")

    def test_inspect_resolved_parses_dnssec_and_dot(self) -> None:
        sample = "\n".join(
            [
                "Link 3 (wlan0)",
                "    Current Scopes: DNS",
                "    Protocols: +DefaultRoute -LLMNR -mDNS +DNSOverTLS DNSSEC=yes/supported",
                "    DNSSEC setting: yes",
                "    DNSOverTLS setting: opportunistic",
                "    Current DNS Server: 1.1.1.1#cloudflare-dns.com",
                "    DNS Servers: 1.1.1.1 9.9.9.9",
            ]
        )

        def fake_run(args: list[str], timeout: float = 5.0):
            if args[:2] == ["systemctl", "is-active"]:
                return 0, "active", ""
            return 0, sample, ""

        with patch("ortakag.core.network_info.run_cmd", side_effect=fake_run):
            info = _inspect_resolved("wlan0")

        self.assertTrue(info.active)
        self.assertEqual(info.dnssec, "yes")
        self.assertEqual(info.dns_over_tls, "opportunistic")
        self.assertEqual(info.current_dns, ["1.1.1.1", "9.9.9.9"])

    def test_inspect_resolved_parses_protocols_flags_and_global_dns(self) -> None:
        sample = "\n".join(
            [
                "Global",
                "           Protocols: +LLMNR +mDNS +DNSOverTLS DNSSEC=no/unsupported",
                "    resolv.conf mode: stub",
                "  Current DNS Server: 1.0.0.1#cloudflare-dns.com",
                "         DNS Servers: 1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com",
                "                      2606:4700:4700::1111#cloudflare-dns.com",
                "Fallback DNS Servers: 9.9.9.9#dns.quad9.net 8.8.8.8#dns.google",
                "",
                "Link 2 (enp3s0)",
                "    Current Scopes: none",
                "         Protocols: -DefaultRoute +LLMNR +mDNS -DNSOverTLS DNSSEC=no/unsupported",
                "",
                "Link 3 (wlan0)",
                "    Current Scopes: DNS LLMNR/IPv4",
                "         Protocols: +DefaultRoute +LLMNR +mDNS +DNSOverTLS DNSSEC=no/unsupported",
                "Current DNS Server: 172.20.51.254",
                "       DNS Servers: 172.20.51.254",
                "     Default Route: yes",
            ]
        )

        def fake_run(args: list[str], timeout: float = 5.0):
            if args[:2] == ["systemctl", "is-active"]:
                return 0, "active", ""
            return 0, sample, ""

        with patch("ortakag.core.network_info.run_cmd", side_effect=fake_run):
            info = _inspect_resolved("wlan0")

        self.assertTrue(info.active)
        self.assertEqual(info.dns_over_tls, "yes")
        self.assertEqual(info.dnssec, "no/unsupported")
        self.assertIn("172.20.51.254", info.current_dns)
        self.assertIn("1.1.1.1", info.current_dns)
        self.assertIn("1.0.0.1", info.current_dns)
        # Fallback DNS sunucuları aktif DNS olarak sayılmamalı
        self.assertNotIn("9.9.9.9", info.current_dns)
        self.assertNotIn("8.8.8.8", info.current_dns)

    def test_inspect_resolved_link_disabling_dot_overrides_global_dot(self) -> None:
        sample = "\n".join(
            [
                "Global",
                "           Protocols: +LLMNR +mDNS +DNSOverTLS DNSSEC=no/unsupported",
                "         DNS Servers: 1.1.1.1#cloudflare-dns.com",
                "",
                "Link 3 (wlan0)",
                "    Current Scopes: DNS",
                "         Protocols: +DefaultRoute +LLMNR +mDNS -DNSOverTLS DNSSEC=no/unsupported",
                "Current DNS Server: 172.20.51.254",
                "       DNS Servers: 172.20.51.254",
                "        DNS Domain: ~.",
            ]
        )

        def fake_run(args: list[str], timeout: float = 5.0):
            if args[:2] == ["systemctl", "is-active"]:
                return 0, "active", ""
            return 0, sample, ""

        with patch("ortakag.core.network_info.run_cmd", side_effect=fake_run):
            info = _inspect_resolved("wlan0")

        self.assertEqual(info.dns_over_tls, "no")
        self.assertIn("172.20.51.254", info.current_dns)

    def test_inspect_vpns_deduplicates_nm_and_kernel_interfaces(self) -> None:
        def fake_run(args: list[str], timeout: float = 5.0):
            if args[0] == "nmcli":
                return 0, "WorkWG:wireguard:wg0\nHomeWifi:802-11-wireless:wlan0", ""
            if args[0] == "ip":
                return 0, "4: wg0: <POINTOPOINT,UP>\n5: tailscale0: <POINTOPOINT,UP>", ""
            return -1, "", ""

        with patch("ortakag.core.network_info.run_cmd", side_effect=fake_run):
            vpns = _inspect_vpns()

        self.assertEqual(len(vpns), 2)
        self.assertEqual(vpns[0].name, "WorkWG")
        self.assertTrue(vpns[0].can_pause_via_nm)
        self.assertEqual(vpns[1].name, "Tailscale")
        self.assertFalse(vpns[1].can_pause_via_nm)

    def test_list_wifi_networks_deduplicates_and_labels_open(self) -> None:
        out = "*:Belediye-WiFi:85:\n :Belediye-WiFi:60:\n :Kafe:70:WPA2"
        with patch("ortakag.core.network_info.run_cmd", return_value=(0, out, "")):
            nets = list_wifi_networks()
        self.assertEqual(len(nets), 2)
        self.assertEqual(nets[0]["ssid"], "Belediye-WiFi")
        self.assertEqual(nets[0]["in_use"], "*")
        self.assertEqual(nets[0]["security"], "Açık")
        self.assertEqual(nets[1]["security"], "WPA2")

    def test_parse_resolved_section_preserves_ipv6_continuations_and_following_servers(self) -> None:
        lines = [
            "    Current Scopes: DNS",
            "         Protocols: +DefaultRoute +DNSOverTLS DNSSEC=no/unsupported",
            "       DNS Servers: 172.20.51.254",
            "                    fe80::1%wlan0",
            "                    fd00::1",
            "                    ::1",
            "                    2606:4700::1111#cloudflare-dns.com",
            "                    1.1.1.1",
            "Fallback DNS Servers: 9.9.9.9",
        ]
        dnssec, dot, servers = _parse_resolved_section(lines)
        self.assertEqual(dot, "yes")
        self.assertEqual(dnssec, "no/unsupported")
        self.assertEqual(
            servers,
            ["172.20.51.254", "fe80::1", "fd00::1", "::1", "2606:4700::1111", "1.1.1.1"],
        )
        self.assertNotIn("9.9.9.9", servers)

    def test_collect_network_snapshot_uses_uuid_or_id_selector_for_connection_show(self) -> None:
        captured_show_cmds: list[list[str]] = []

        def make_fake_run(include_uuid: bool):
            def fake_run_cmd(args: list[str], timeout: float = 5.0):
                if args[:4] == ["nmcli", "-t", "-f", "NAME,TYPE,DEVICE"]:
                    return 0, "", ""
                if args[:3] == ["ip", "-o", "link"]:
                    return 0, "", ""
                if args[:2] == ["systemctl", "is-active"]:
                    return 3, "inactive", ""
                if args[:4] == ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION"]:
                    return 0, "wlan0:wifi:connected:-FreeWiFi", ""
                if args[:3] == ["nmcli", "-t", "device"]:
                    lines = ["IP4.ADDRESS[1]:10.0.0.5/24", "IP4.GATEWAY:10.0.0.1"]
                    if include_uuid:
                        lines.append("GENERAL.CON-UUID:abcd-1234-uuid")
                    return 0, "\n".join(lines), ""
                if args[:3] == ["nmcli", "-t", "-f"] and args[4:6] == ["connection", "show"]:
                    captured_show_cmds.append(args)
                    return 0, "connection.uuid:abcd-1234-uuid\n802-11-wireless.ssid:-FreeWiFi", ""
                if args[:3] == ["nmcli", "networking", "connectivity"]:
                    return 0, "portal", ""
                return -1, "", ""

            return fake_run_cmd

        with (
            patch("ortakag.core.network_info.run_cmd", side_effect=make_fake_run(True)),
            patch("ortakag.core.network_info._parse_resolv_conf", return_value=[]),
            patch("ortakag.core.network_info._check_nm_connectivity_conf", return_value=True),
        ):
            collect_network_snapshot()

        with (
            patch("ortakag.core.network_info.run_cmd", side_effect=make_fake_run(False)),
            patch("ortakag.core.network_info._parse_resolv_conf", return_value=[]),
            patch("ortakag.core.network_info._check_nm_connectivity_conf", return_value=True),
        ):
            collect_network_snapshot()

        self.assertEqual(captured_show_cmds[0][-2:], ["uuid", "abcd-1234-uuid"])
        self.assertEqual(captured_show_cmds[1][-2:], ["id", "-FreeWiFi"])

    def test_collect_network_snapshot_runs_independent_checks_in_parallel(self) -> None:
        def slow_run(args: list[str], timeout: float = 5.0):
            if args[:4] == ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION"]:
                time.sleep(0.1)
                return 0, "wlan0:wifi:connected:Kafe", ""
            if args[:3] == ["nmcli", "networking", "connectivity"]:
                time.sleep(0.15)
                return 0, "full", ""
            if args[:2] == ["systemctl", "is-active"]:
                time.sleep(0.05)
                return 3, "inactive", ""
            if args[:4] == ["nmcli", "-t", "-f", "NAME,TYPE,DEVICE"]:
                time.sleep(0.1)
                return 0, "", ""
            if args[:3] == ["ip", "-o", "link"]:
                time.sleep(0.05)
                return 0, "", ""
            return 0, "", ""

        with (
            patch("ortakag.core.network_info.run_cmd", side_effect=slow_run),
            patch("ortakag.core.network_info._parse_resolv_conf", return_value=[]),
            patch("ortakag.core.network_info._check_nm_connectivity_conf", return_value=True),
        ):
            t0 = time.monotonic()
            snap = collect_network_snapshot()
            elapsed = time.monotonic() - t0

        self.assertEqual(snap.nm_connectivity, "full")
        # Sıralı olsaydı >= 0.50s sürerdi; paralel çalıştırmada çok daha kısa sürmeli
        self.assertLess(elapsed, 0.38)


if __name__ == "__main__":
    unittest.main()
