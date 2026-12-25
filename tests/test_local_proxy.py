"""Yerel DHCP-DNS HTTP/CONNECT proxy birim ve entegrasyon testleri."""

from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import threading
import time
import unittest
from unittest.mock import patch

from ortakag.core.dns_client import DnsLookupResult
from ortakag.core.local_proxy import LocalDhcpDnsProxy, _is_loopback_target, _split_host_port


class _DummyHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"OK:{self.path}:{self.headers.get('Host', '')}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_dummy_http_server() -> tuple[HTTPServer, int, threading.Thread]:
    server = HTTPServer(("127.0.0.1", 0), _DummyHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


class TestLocalProxy(unittest.TestCase):
    def test_split_host_port_variants(self) -> None:
        self.assertEqual(_split_host_port("example.com:8080", 80), ("example.com", 8080))
        self.assertEqual(_split_host_port("example.com", 443), ("example.com", 443))
        self.assertEqual(_split_host_port("[2001:db8::1]:8443", 443), ("2001:db8::1", 8443))
        self.assertEqual(_split_host_port("[::1]", 443), ("::1", 443))
        with self.assertRaises(ValueError):
            _split_host_port("example.com:notaport", 80)
        with self.assertRaises(ValueError):
            _split_host_port("[2001:db8::1:8443", 443)

    def test_proxy_starts_and_blocks_loopback(self) -> None:
        proxy = LocalDhcpDnsProxy(dns_servers=[], use_dhcp_dns=False)
        port = proxy.start()
        try:
            self.assertGreater(port, 0)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
            conn.request("GET", "http://127.0.0.1:80/", headers={"Host": "127.0.0.1"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 403)
            conn.close()
        finally:
            proxy.stop()

    def test_proxy_blocks_dns_rebinding_to_loopback(self) -> None:
        proxy = LocalDhcpDnsProxy(dns_servers=["192.168.1.1"], use_dhcp_dns=True)
        port = proxy.start()
        try:
            with patch.object(proxy, "_resolve_host", return_value=("127.0.0.1", "dhcp")):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                conn.request("GET", "http://evil-portal.local/", headers={"Host": "evil-portal.local"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 403)
                conn.close()
        finally:
            proxy.stop()

    def test_proxy_forwards_http_request(self) -> None:
        server, srv_port, _srv_thread = _start_dummy_http_server()
        proxy = LocalDhcpDnsProxy(dns_servers=[], use_dhcp_dns=False, allow_loopback=True)
        proxy_port = proxy.start()
        try:
            with patch.object(proxy, "_resolve_host", return_value=("127.0.0.1", "mock-dhcp")):
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=3.0)
                conn.request(
                    "GET",
                    f"http://portal.test:{srv_port}/login?next=1",
                    headers={"Host": f"portal.test:{srv_port}"},
                )
                resp = conn.getresponse()
                body = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertEqual(body, f"OK:/login?next=1:portal.test:{srv_port}")
                conn.close()
        finally:
            proxy.stop()
            server.shutdown()
            server.server_close()

    def test_proxy_connect_tunnel_handles_client_half_close(self) -> None:
        # Basit echo sunucusu: istemci SHUT_WR gönderdikten sonra veriyi geri yazar
        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(1)
        echo_port = echo_srv.getsockname()[1]

        def _echo_worker() -> None:
            try:
                cli, _ = echo_srv.accept()
                with cli:
                    chunks = []
                    while True:
                        data = cli.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                    cli.sendall(b"ECHO:" + b"".join(chunks))
            except OSError:
                pass
            finally:
                echo_srv.close()

        t = threading.Thread(target=_echo_worker, daemon=True)
        t.start()

        proxy = LocalDhcpDnsProxy(dns_servers=[], use_dhcp_dns=False, allow_loopback=True)
        proxy_port = proxy.start()
        try:
            with patch.object(proxy, "_resolve_host", return_value=("127.0.0.1", "mock-dhcp")):
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=3.0) as s:
                    s.sendall(f"CONNECT tunnel.test:{echo_port} HTTP/1.1\r\nHost: tunnel.test:{echo_port}\r\n\r\n".encode("ascii"))
                    resp = s.recv(4096)
                    self.assertIn(b"200 Connection Established", resp)
                    s.sendall(b"hello-portal")
                    s.shutdown(socket.SHUT_WR)  # Half-close: yanıt yine de gelmeli!
                    received = bytearray()
                    while True:
                        part = s.recv(4096)
                        if not part:
                            break
                        received.extend(part)
                    self.assertEqual(bytes(received), b"ECHO:hello-portal")
        finally:
            proxy.stop()
            t.join(timeout=2.0)

    def test_proxy_rejects_invalid_connect_port(self) -> None:
        proxy = LocalDhcpDnsProxy(dns_servers=[], use_dhcp_dns=False)
        proxy_port = proxy.start()
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=3.0) as s:
                s.sendall(b"CONNECT example.com:notaport HTTP/1.1\r\nHost: example.com\r\n\r\n")
                resp = s.recv(4096)
                self.assertIn(b"400 ", resp)
        finally:
            proxy.stop()

    def test_is_loopback_target_blocks_unspecified_and_ipv4_mapped(self) -> None:
        blocked = [
            "127.0.0.1",
            "127.0.0.53",
            "::1",
            "[::1]",
            "localhost",
            "LOCALHOST.",
            "0.0.0.0",
            "::",
            "[::]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::ffff:0.0.0.0",
            "[::ffff:0.0.0.0]",
        ]
        for target in blocked:
            with self.subTest(target=target):
                self.assertTrue(_is_loopback_target(target))

        self.assertFalse(_is_loopback_target("192.168.1.1"))
        self.assertFalse(_is_loopback_target("93.184.216.34"))
        self.assertFalse(_is_loopback_target("portal.example.com"))

    def test_proxy_blocks_unspecified_and_mapped_loopback_requests(self) -> None:
        proxy = LocalDhcpDnsProxy(dns_servers=[], use_dhcp_dns=False)
        port = proxy.start()
        try:
            for target_url, host_hdr in [
                ("http://0.0.0.0:80/", "0.0.0.0"),
                ("http://[::]:80/", "[::]"),
                ("http://[::ffff:127.0.0.1]:80/", "[::ffff:127.0.0.1]"),
            ]:
                with self.subTest(target_url=target_url):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                    conn.request("GET", target_url, headers={"Host": host_hdr})
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 403)
                    conn.close()

            with patch.object(proxy, "_resolve_host", return_value=("0.0.0.0", "dhcp")):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                conn.request("GET", "http://rebind.local/", headers={"Host": "rebind.local"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 403)
                conn.close()
        finally:
            proxy.stop()

    def test_send_error_uses_fixed_status_reason_and_escapes_html(self) -> None:
        left, right = socket.socketpair()
        try:
            LocalDhcpDnsProxy._send_error(
                left,
                502,
                "DNS failed for <script>alert(1)</script>\r\nSet-Cookie: evil=1",
            )
            left.close()
            raw = right.recv(4096)
        finally:
            right.close()

        head, body = raw.split(b"\r\n\r\n", 1)
        head_text = head.decode("ascii")
        body_text = body.decode("utf-8")
        self.assertTrue(head_text.startswith("HTTP/1.1 502 Bad Gateway\r\n"))
        self.assertNotIn("Set-Cookie", head_text)
        self.assertNotIn("<script>", body_text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body_text)

    def test_dns_cache_hits_expires_and_clears_on_server_update(self) -> None:
        proxy = LocalDhcpDnsProxy(
            dns_servers=["192.168.1.1"],
            use_dhcp_dns=True,
            dns_cache_ttl=0.2,
        )
        fake_res = DnsLookupResult("portal.example", "192.168.1.1", ipv4_addresses=["10.0.0.5"])

        with patch("ortakag.core.local_proxy.resolve_with_dhcp_dns", return_value=fake_res) as mock_dns:
            ip1, src1 = proxy._resolve_host("portal.example")
            ip2, src2 = proxy._resolve_host("PORTAL.EXAMPLE")
            self.assertEqual((ip1, src1), ("10.0.0.5", "192.168.1.1"))
            self.assertEqual((ip2, src2), ("10.0.0.5", "192.168.1.1"))
            self.assertEqual(mock_dns.call_count, 1)

            # Sunucu listesi güncellenince önbellek temizlenmeli
            proxy.update_dns_servers(["192.168.1.2"])
            proxy._resolve_host("portal.example")
            self.assertEqual(mock_dns.call_count, 2)

            # TTL dolunca tekrar sorgulanmalı
            time.sleep(0.25)
            proxy._resolve_host("portal.example")
            self.assertEqual(mock_dns.call_count, 3)

    def test_proxy_manages_bounded_executor_lifecycle(self) -> None:
        proxy = LocalDhcpDnsProxy(dns_servers=[], use_dhcp_dns=False, max_workers=8)
        self.assertIsNone(proxy._executor)
        proxy.start()
        try:
            self.assertIsNotNone(proxy._executor)
            self.assertEqual(proxy._executor._max_workers, 8)
        finally:
            proxy.stop()
        self.assertIsNone(proxy._executor)


if __name__ == "__main__":
    unittest.main()
