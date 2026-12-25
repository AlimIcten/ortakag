"""Saf Python UDP DNS istemcisi birim testleri."""

from __future__ import annotations

import socket
import struct
import threading
import unittest

from ortakag.core.dns_client import (
    DNS_CLASS_IN,
    DNS_TYPE_A,
    DNS_TYPE_CNAME,
    DnsLookupResult,
    build_dns_query,
    decode_domain_name,
    encode_domain_name,
    is_ip_literal,
    parse_dns_response,
    query_dns_server,
    resolve_with_dhcp_dns,
)


def _start_mock_udp_dns_server(answer_ip: str | None = "10.99.0.1", rcode: int = 0):
    """Test için geçici yerel UDP DNS sunucusu başlatır."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3.0)
    port = sock.getsockname()[1]

    def _serve_once() -> None:
        try:
            data, addr = sock.recvfrom(4096)
            txid = struct.unpack("!H", data[:2])[0]
            question = data[12:]
            flags = 0x8180 | (rcode & 0x0F)
            if answer_ip and rcode == 0:
                header = struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0)
                answer = (
                    b"\xc0\x0c"
                    + struct.pack("!HHIH", DNS_TYPE_A, DNS_CLASS_IN, 60, 4)
                    + socket.inet_aton(answer_ip)
                )
                sock.sendto(header + question + answer, addr)
            else:
                header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
                sock.sendto(header + question, addr)
        except OSError:
            pass
        finally:
            sock.close()

    thread = threading.Thread(target=_serve_once, daemon=True)
    thread.start()
    return port, thread


class TestDnsClient(unittest.TestCase):
    def test_is_ip_literal(self) -> None:
        self.assertTrue(is_ip_literal("192.168.1.1"))
        self.assertTrue(is_ip_literal("10.0.0.1"))
        self.assertTrue(is_ip_literal("[::1]"))
        self.assertFalse(is_ip_literal("neverssl.com"))
        self.assertFalse(is_ip_literal("wifi.kyk.gov.tr"))

    def test_encode_and_decode_domain(self) -> None:
        encoded = encode_domain_name("connectivitycheck.gstatic.com")
        name, next_off = decode_domain_name(encoded, 0)
        self.assertEqual(name, "connectivitycheck.gstatic.com")
        self.assertEqual(next_off, len(encoded))

    def test_encode_invalid_label_raises(self) -> None:
        with self.assertRaises(ValueError):
            encode_domain_name("a" * 64 + ".com")
        with self.assertRaises(ValueError):
            encode_domain_name("foo..bar.com")

    def test_decode_compression_loop_raises(self) -> None:
        # 0xC000 kendi başına işaretçi döngüsü
        with self.assertRaises(ValueError):
            decode_domain_name(b"\xc0\x00", 0)

    def test_decode_out_of_bounds_pointer_raises(self) -> None:
        # 0xC0FF paket sınırının dışında
        with self.assertRaises(ValueError):
            decode_domain_name(b"\xc0\xff", 0)

    def test_parse_compressed_dns_response(self) -> None:
        txid, query = build_dns_query("neverssl.com", qtype=DNS_TYPE_A, txid=0x1234)
        header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
        question = query[12:]
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", DNS_TYPE_A, DNS_CLASS_IN, 60, 4)
            + socket.inet_aton("10.10.0.1")
        )
        packet = header + question + answer

        res = parse_dns_response(packet, txid, "neverssl.com", "192.168.1.1")
        self.assertIsNone(res.error)
        self.assertEqual(res.ipv4_addresses, ["10.10.0.1"])
        self.assertTrue(res.has_private_ip)

    def test_parse_cname_and_a_records(self) -> None:
        txid, query = build_dns_query("portal.example.com", qtype=DNS_TYPE_A, txid=0x4321)
        header = struct.pack("!HHHHHH", txid, 0x8180, 1, 2, 0, 0)
        question = query[12:]
        cname_rdata = encode_domain_name("login.example.com")
        ans_cname = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", DNS_TYPE_CNAME, DNS_CLASS_IN, 60, len(cname_rdata))
            + cname_rdata
        )
        ans_a = (
            encode_domain_name("login.example.com")
            + struct.pack("!HHIH", DNS_TYPE_A, DNS_CLASS_IN, 60, 4)
            + socket.inet_aton("100.64.1.5")
        )
        packet = header + question + ans_cname + ans_a

        res = parse_dns_response(packet, txid, "portal.example.com", "192.168.1.1")
        self.assertIsNone(res.error)
        self.assertEqual(res.cnames, ["login.example.com"])
        self.assertEqual(res.ipv4_addresses, ["100.64.1.5"])
        self.assertTrue(res.has_private_ip)  # CGNAT 100.64.0.0/10

    def test_parse_rejects_query_packet_without_qr_bit(self) -> None:
        txid, query = build_dns_query("example.com", txid=0x1111)
        res = parse_dns_response(query, txid, "example.com", "192.168.1.1")
        self.assertIsNotNone(res.error)
        self.assertIn("QR=1", res.error or "")

    def test_parse_mismatched_txid(self) -> None:
        _txid, query = build_dns_query("example.com", txid=0x1111)
        res = parse_dns_response(query, 0x2222, "example.com", "192.168.1.1")
        self.assertIsNotNone(res.error)

    def test_parse_nxdomain_rcode(self) -> None:
        txid, query = build_dns_query("nonexistent.local", txid=0x5555)
        header = struct.pack("!HHHHHH", txid, 0x8183, 1, 0, 0, 0)  # RCODE=3 (NXDOMAIN)
        res = parse_dns_response(header + query[12:], txid, "nonexistent.local", "192.168.1.1")
        self.assertEqual(res.rcode, 3)
        self.assertEqual(res.error, "DNS RCODE=3")
        self.assertEqual(res.ipv4_addresses, [])

    def test_has_private_ip_public_vs_private(self) -> None:
        public_res = DnsLookupResult("example.com", "1.1.1.1", ipv4_addresses=["93.184.216.34"])
        self.assertFalse(public_res.has_private_ip)
        cgnat_res = DnsLookupResult("portal.local", "10.0.0.1", ipv4_addresses=["100.64.0.1"])
        self.assertTrue(cgnat_res.has_private_ip)

    def test_query_dns_server_against_local_udp_mock(self) -> None:
        port, thread = _start_mock_udp_dns_server("192.168.50.1")
        res = query_dns_server("neverssl.com", "127.0.0.1", timeout=2.0, port=port)
        thread.join(timeout=2.0)
        self.assertIsNone(res.error)
        self.assertEqual(res.ipv4_addresses, ["192.168.50.1"])
        self.assertTrue(res.has_private_ip)

    def test_resolve_with_dhcp_dns_ip_literal_bypasses_network(self) -> None:
        res = resolve_with_dhcp_dns("192.168.1.1", ["10.0.0.1"], allow_system_fallback=False)
        self.assertEqual(res.first_ip, "192.168.1.1")
        self.assertIsNone(res.server_used)

    def test_query_dns_server_returns_error_on_invalid_hostname(self) -> None:
        for bad_host in ["a" * 64 + ".com", "foo..bar.com", "..bad.."]:
            with self.subTest(bad_host=bad_host):
                res = query_dns_server(bad_host, "192.168.1.1", timeout=0.5)
                self.assertIsNone(res.first_ip)
                self.assertIsNotNone(res.error)

    def test_resolve_with_dhcp_dns_handles_invalid_hostname_without_raising(self) -> None:
        res = resolve_with_dhcp_dns(
            "a" * 64 + ".invalid",
            ["192.168.1.1"],
            timeout=0.5,
            allow_system_fallback=True,
        )
        self.assertIsNone(res.first_ip)
        self.assertIsNotNone(res.error)


if __name__ == "__main__":
    unittest.main()
