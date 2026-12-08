"""Yerel DHCP-DNS HTTP/CONNECT proxy birim ve entegrasyon testleri."""

from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import threading
import unittest
from unittest.mock import patch

from ortakag.core.local_proxy import LocalDhcpDnsProxy, _split_host_port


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


if __name__ == "__main__":
    unittest.main()
