#!/usr/bin/env python3
"""Ev ortamında Captive Portal (Kafe / Belediye / Otel Wi-Fi) Simülatörü.

Saf Python (ek paket gerektirmez). Hem birim/entegrasyon testlerinde hem de
evde `ip netns` (veya yerel portlar) üzerinden OrtakAğ'ı canlı test etmek için
kullanılabilir.

Desteklenen portal modları:
  - 302          : Klasik HTTP 302 -> /login yönlendirmesi
  - meta-refresh : HTTP 200 içinde <meta http-equiv="refresh"> yönlendirmesi
  - 511          : HTTP 511 Network Authentication Required (RFC 6585)
  - rfc8908      : /api/capport JSON API (RFC 8908) + HTTP 302

Örnek kullanım (rootsuz yerel test):
    python3 scripts/simulate_captive_portal.py --bind 127.0.0.1 --http-port 8080 --dns-port 5353

Örnek kullanım (ip netns içinde gerçekçi port 80/53 testi):
    sudo python3 scripts/simulate_captive_portal.py --bind 10.99.0.1 --http-port 80 --dns-port 53 --mode 302
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import signal
import socket
import struct
import sys
import threading
import time
from typing import Literal

PortalMode = Literal["302", "meta-refresh", "511", "rfc8908"]


class _DnsHijackServer:
    """Giriş öncesi tüm DNS A sorgularını portal IP'sine yönlendiren mini UDP DNS sunucusu."""

    def __init__(
        self,
        bind_ip: str,
        port: int,
        hijack_ip: str,
        online_ip: str,
        is_authenticated_fn,
    ) -> None:
        self.bind_ip = bind_ip
        self.port = port
        self.hijack_ip = hijack_ip
        self.online_ip = online_ip
        self._is_authenticated = is_authenticated_fn
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_ip, self.port))
        sock.settimeout(0.5)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._running = True
        self._thread = threading.Thread(
            target=self._loop,
            name="ortakag-sim-dns",
            daemon=True,
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _loop(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(data) < 12:
                continue
            txid = struct.unpack("!H", data[:2])[0]
            question = data[12:]
            target_ip = self.online_ip if self._is_authenticated() else self.hijack_ip
            header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
            answer = (
                b"\xc0\x0c"
                + struct.pack("!HHIH", 1, 1, 30, 4)  # A, IN, TTL=30
                + socket.inet_aton(target_ip)
            )
            try:
                self._sock.sendto(header + question + answer, addr)
            except OSError:
                pass


class CaptivePortalSimulator:
    """İnteraktif HTTP Captive Portal + isteğe bağlı UDP DNS Hijack simülatörü."""

    def __init__(
        self,
        bind_ip: str = "127.0.0.1",
        http_port: int = 0,
        dns_port: int | None = 0,
        mode: PortalMode = "302",
        hijack_ip: str | None = None,
        online_ip: str = "93.184.216.34",
        portal_host: str | None = None,
        quiet: bool = True,
    ) -> None:
        self.bind_ip = bind_ip
        self.http_port = http_port
        self.dns_port = dns_port
        self.mode: PortalMode = mode
        self.hijack_ip = hijack_ip or bind_ip
        self.online_ip = online_ip
        self.portal_host = portal_host or bind_ip
        self.quiet = quiet

        self._lock = threading.Lock()
        self._authenticated = False
        self._http_server: ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self._dns_server: _DnsHijackServer | None = None

    @property
    def authenticated(self) -> bool:
        with self._lock:
            return self._authenticated

    @authenticated.setter
    def authenticated(self, value: bool) -> None:
        with self._lock:
            self._authenticated = bool(value)

    @property
    def base_portal_url(self) -> str:
        port_suffix = "" if self.http_port == 80 else f":{self.http_port}"
        return f"http://{self.portal_host}{port_suffix}"

    @property
    def login_url(self) -> str:
        return f"{self.base_portal_url}/login"

    @property
    def rfc8908_api_url(self) -> str:
        return f"{self.base_portal_url}/api/capport"

    def start(self) -> tuple[int, int | None]:
        sim = self

        class _PortalHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                if not sim.quiet:
                    super().log_message(format, *args)

            def _send_html(self, status: int, body_html: str) -> None:
                data = body_html.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def _send_json(self, status: int, payload: dict) -> None:
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/captive+json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]

                # RFC 8908 Captive Portal JSON API
                if path == "/api/capport":
                    if sim.authenticated:
                        self._send_json(200, {"captive": False})
                    else:
                        self._send_json(
                            200,
                            {
                                "captive": True,
                                "user-portal-url": sim.login_url,
                                "seconds-remaining": 3600,
                            },
                        )
                    return

                # Portal giriş sayfası
                if path == "/login":
                    status_txt = (
                        "Bağlı — İnternet erişiminiz açık!"
                        if sim.authenticated
                        else "İnternet erişimi için aşağıdaki düğmeye tıklayın."
                    )
                    action_btn = (
                        '<form method="POST" action="/logout"><button type="submit">Oturumu Kapat (Testi Sıfırla)</button></form>'
                        if sim.authenticated
                        else '<form method="POST" action="/login"><button type="submit">Giriş Yap / İnternete Bağlan</button></form>'
                    )
                    self._send_html(
                        200,
                        f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><title>OrtakAğ Simüle Wi-Fi Portalı</title></head>
<body style="font-family:sans-serif;max-width:520px;margin:60px auto;padding:24px;border:1px solid #cbd5e1;border-radius:10px;">
  <h2>Belediye / Kafe Ortak Wi-Fi Giriş Ekranı</h2>
  <p>{status_txt}</p>
  {action_btn}
</body></html>""",
                    )
                    return

                # Giriş yapıldıysa bilinen bağlantı kontrol uç noktalarına çevrimiçi yanıt ver
                if sim.authenticated:
                    if path == "/generate_204":
                        self.send_response(204)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if path == "/success.txt":
                        body = b"success\n"
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if path == "/canonical.html":
                        self._send_html(200, '<meta http-equiv="refresh" content="0;url=https://support.mozilla.org/kb/captive-portal"/>')
                        return
                    if path == "/check_network_status.txt":
                        body = b"NetworkManager is online\n"
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if path == "/hotspot-detect.html":
                        self._send_html(200, "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>")
                        return
                    self._send_html(200, "<html><body><h1>NeverSSL — İnternet Bağlantısı Aktif</h1></body></html>")
                    return

                # Giriş yapılmadıysa seçili portal moduna göre yanıt ver
                if sim.mode == "meta-refresh":
                    self._send_html(
                        200,
                        f'<html><head><meta content="0;url={sim.login_url}" http-equiv="refresh"></head>'
                        f'<body>Yönlendiriliyor: <a href="{sim.login_url}">Giriş</a></body></html>',
                    )
                elif sim.mode == "511":
                    self._send_html(
                        511,
                        f'<html><head><meta http-equiv="refresh" content="0;url={sim.login_url}"></head>'
                        f'<body>511 Network Authentication Required</body></html>',
                    )
                else:
                    # "302" veya "rfc8908" (HTTP probe gelirse yine 302 döner)
                    self.send_response(302)
                    self.send_header("Location", sim.login_url)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    self.rfile.read(length)
                if path == "/login":
                    sim.authenticated = True
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path == "/logout":
                    sim.authenticated = False
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        self._http_server = ThreadingHTTPServer((self.bind_ip, self.http_port), _PortalHandler)
        self.http_port = self._http_server.server_address[1]
        self._http_thread = threading.Thread(
            target=self._http_server.serve_forever,
            name="ortakag-sim-http",
            daemon=True,
        )
        self._http_thread.start()

        actual_dns_port: int | None = None
        if self.dns_port is not None:
            self._dns_server = _DnsHijackServer(
                bind_ip=self.bind_ip,
                port=self.dns_port,
                hijack_ip=self.hijack_ip,
                online_ip=self.online_ip,
                is_authenticated_fn=lambda: self.authenticated,
            )
            actual_dns_port = self._dns_server.start()
            self.dns_port = actual_dns_port

        return self.http_port, actual_dns_port

    def stop(self) -> None:
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
        if self._http_thread is not None:
            self._http_thread.join(timeout=2.0)
            self._http_thread = None
        if self._dns_server is not None:
            self._dns_server.stop()
            self._dns_server = None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="OrtakAğ Ev Ortamı Captive Portal (HTTP + DNS Hijack) Simülatörü"
    )
    parser.add_argument("--bind", default="127.0.0.1", help="Dinlenecek IP adresi (varsayılan: 127.0.0.1)")
    parser.add_argument("--http-port", type=int, default=8080, help="HTTP portal portu (ip netns için 80)")
    parser.add_argument(
        "--dns-port",
        type=int,
        default=5353,
        help="UDP DNS hijack portu (ip netns için 53, kapatmak için -1)",
    )
    parser.add_argument(
        "--mode",
        choices=("302", "meta-refresh", "511", "rfc8908"),
        default="302",
        help="Captive portal yönlendirme modu",
    )
    parser.add_argument(
        "--hijack-ip",
        default="",
        help="Giriş öncesi DNS yanıtında dönülecek özel IP (varsayılan: --bind IP'si)",
    )
    args = parser.parse_args(argv)

    sim = CaptivePortalSimulator(
        bind_ip=args.bind,
        http_port=args.http_port,
        dns_port=None if args.dns_port < 0 else args.dns_port,
        mode=args.mode,
        hijack_ip=args.hijack_ip or args.bind,
        quiet=False,
    )

    try:
        http_port, dns_port = sim.start()
    except OSError as exc:
        print(f"HATA: Simülatör başlatılamadı: {exc}", file=sys.stderr)
        return 1

    print("=== OrtakAğ Captive Portal Simülatörü Çalışıyor ===")
    print(f"  Mod            : {sim.mode}")
    print(f"  HTTP Portal    : {sim.login_url} (dinleme: {args.bind}:{http_port})")
    print(f"  RFC 8908 API   : {sim.rfc8908_api_url}")
    if dns_port is not None:
        print(f"  UDP DNS Hijack : {args.bind}:{dns_port} -> {sim.hijack_ip}")
    print("  Durdurmak için Ctrl+C'ye basın.\n")

    stop_event = threading.Event()

    def _handle_sig(_signum, _frame) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        while not stop_event.is_set():
            time.sleep(0.2)
    finally:
        sim.stop()
        print("\nSimülatör durduruldu.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
