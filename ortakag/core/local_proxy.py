"""Yerel DHCP-DNS HTTP/HTTPS(CONNECT) Proxy Sunucusu.

Yalnızca 127.0.0.1 üzerinde rastgele bir yerel portta dinler.
Gömülü Captive Portal tarayıcısının (veya geçici harici tarayıcının)
sistem DNS'ini (1.1.1.1, DoT, DoH, DNSSEC) atlayarak doğrudan Wi-Fi
DHCP DNS sunucusu üzerinden portal sayfalarına erişmesini sağlar.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import html
import http
import ipaddress
import logging
import selectors
import socket
import threading
import time
import urllib.parse
from typing import Callable

from ortakag.core.dns_client import is_ip_literal, resolve_with_dhcp_dns

logger = logging.getLogger("ortakag.proxy")

_DNS_CACHE_TTL_SECS = 45.0
_DNS_CACHE_MAX_ENTRIES = 256
_MAX_PROXY_WORKERS = 32

_HOP_BY_HOP_HEADERS = {
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "connection",
    "keep-alive",
    "te",
    "trailers",
    "upgrade",
}


def _is_loopback_target(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]")
    if cleaned.rstrip(".") in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
        if ip.is_loopback or ip.is_unspecified:
            return True
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and (mapped.is_loopback or mapped.is_unspecified):
            return True
        return False
    except ValueError:
        return False


def _split_host_port(raw: str, default_port: int) -> tuple[str, int]:
    """`host:port`, `[ipv6]:port`, `[ipv6]` veya `host` biçimini ayrıştırır."""
    text = raw.strip()
    if not text:
        return "", default_port
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket == -1:
            raise ValueError("Geçersiz IPv6 adresi")
        host = text[1:end_bracket]
        rest = text[end_bracket + 1 :]
        if not rest:
            return host, default_port
        if rest.startswith(":"):
            port = int(rest[1:])
            if not (1 <= port <= 65535):
                raise ValueError("Port aralığı geçersiz")
            return host, port
        raise ValueError("Geçersiz IPv6 port biçimi")
    if ":" in text:
        host, port_str = text.rsplit(":", 1)
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError("Port aralığı geçersiz")
        return host, port
    return text, default_port


class LocalDhcpDnsProxy:
    """127.0.0.1 üzerinde çalışan çok iş parçacıklı HTTP/CONNECT proxy."""

    def __init__(
        self,
        dns_servers: list[str] | None = None,
        use_dhcp_dns: bool = True,
        on_log: Callable[[str], None] | None = None,
        allow_loopback: bool = False,
        dns_cache_ttl: float = _DNS_CACHE_TTL_SECS,
        max_workers: int = _MAX_PROXY_WORKERS,
    ) -> None:
        self._lock = threading.Lock()
        self._dns_servers: list[str] = list(dns_servers or [])
        self._use_dhcp_dns: bool = use_dhcp_dns
        self._on_log = on_log
        self._allow_loopback = allow_loopback
        self._dns_cache_ttl = max(0.0, float(dns_cache_ttl))
        self._max_workers = max(1, int(max_workers))
        self._dns_cache: dict[tuple[str, bool], tuple[float, str, str]] = {}

        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._running = False
        self.host = "127.0.0.1"
        self.port = 0

    @property
    def proxy_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def use_dhcp_dns(self) -> bool:
        with self._lock:
            return self._use_dhcp_dns

    @use_dhcp_dns.setter
    def use_dhcp_dns(self, value: bool) -> None:
        with self._lock:
            self._use_dhcp_dns = bool(value)
            self._dns_cache.clear()

    @property
    def dns_servers(self) -> list[str]:
        with self._lock:
            return list(self._dns_servers)

    def update_dns_servers(self, dns_servers: list[str]) -> None:
        with self._lock:
            self._dns_servers = [s.strip() for s in dns_servers if s and s.strip()]
            self._dns_cache.clear()

    def start(self) -> int:
        if self._running and self.port:
            return self.port

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, 0))
        sock.listen(64)
        sock.settimeout(1.0)
        self._server_sock = sock
        self.port = sock.getsockname()[1]
        self._running = True
        self._executor = ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="ortakag-proxy-worker",
        )

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="ortakag-local-proxy",
            daemon=True,
        )
        self._accept_thread.start()
        self._log(f"Yerel DHCP-DNS proxy başlatıldı: {self.proxy_url}")
        return self.port

    def stop(self) -> None:
        self._running = False
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def _log(self, message: str) -> None:
        logger.debug(message)
        if self._on_log:
            try:
                self._on_log(message)
            except Exception:
                pass

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while self._running:
            try:
                client_sock, _addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            executor = self._executor
            if executor is None or not self._running:
                try:
                    client_sock.close()
                except OSError:
                    pass
                break

            try:
                executor.submit(self._handle_client, client_sock)
            except RuntimeError:
                try:
                    client_sock.close()
                except OSError:
                    pass
                break

    def _resolve_host(self, host: str) -> tuple[str | None, str]:
        cleaned = host.strip().strip("[]")
        if is_ip_literal(cleaned):
            return cleaned, "direct-ip"

        now = time.monotonic()
        with self._lock:
            use_dhcp = self._use_dhcp_dns
            servers = list(self._dns_servers)
            cache_key = (cleaned.lower(), use_dhcp)
            if self._dns_cache_ttl > 0:
                cached = self._dns_cache.get(cache_key)
                if cached is not None:
                    expires_at, cached_ip, cached_src = cached
                    if expires_at > now:
                        return cached_ip, cached_src
                    self._dns_cache.pop(cache_key, None)

        resolved_ip: str | None = None
        resolved_src = "Adres çözümlenemedi"

        if use_dhcp and servers:
            res = resolve_with_dhcp_dns(
                cleaned,
                servers,
                timeout=2.0,
                allow_system_fallback=True,
            )
            if res.first_ip:
                resolved_ip = res.first_ip
                resolved_src = res.server_used or "dhcp"
            else:
                return None, res.error or "DNS hatası"
        else:
            try:
                infos = socket.getaddrinfo(cleaned, None, socket.AF_INET, socket.SOCK_STREAM)
                if infos:
                    resolved_ip = infos[0][4][0]
                    resolved_src = "system"
            except (OSError, UnicodeError) as exc:
                return None, str(exc)

        if resolved_ip and self._dns_cache_ttl > 0:
            expires_at = time.monotonic() + self._dns_cache_ttl
            with self._lock:
                # Sunucu listesi veya mod çözümleme sırasında değişmediyse önbelleğe al
                if self._use_dhcp_dns == use_dhcp and self._dns_servers == servers:
                    if len(self._dns_cache) >= _DNS_CACHE_MAX_ENTRIES:
                        cutoff = time.monotonic()
                        expired_keys = [
                            k for k, (exp, _ip, _s) in self._dns_cache.items() if exp <= cutoff
                        ]
                        for k in expired_keys:
                            self._dns_cache.pop(k, None)
                        if len(self._dns_cache) >= _DNS_CACHE_MAX_ENTRIES:
                            oldest_key = min(self._dns_cache, key=lambda k: self._dns_cache[k][0])
                            self._dns_cache.pop(oldest_key, None)
                    self._dns_cache[cache_key] = (expires_at, resolved_ip, resolved_src)

        if resolved_ip:
            return resolved_ip, resolved_src
        return None, resolved_src

    def _read_http_head(self, sock: socket.socket) -> tuple[bytes, bytes]:
        sock.settimeout(10.0)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > 65536:
                raise ValueError("HTTP başlığı çok büyük.")
        raw = bytes(buf)
        if b"\r\n\r\n" not in raw:
            return raw, b""
        head, rest = raw.split(b"\r\n\r\n", 1)
        return head, rest

    def _handle_client(self, client_sock: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            head_bytes, initial_body = self._read_http_head(client_sock)
            if not head_bytes:
                return

            lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
            if not lines:
                return

            request_parts = lines[0].split(" ", 2)
            if len(request_parts) != 3:
                self._send_error(client_sock, 400, "Bad Request")
                return

            method, target, version = request_parts

            if method.upper() == "CONNECT":
                upstream = self._handle_connect(client_sock, target, initial_body)
            else:
                upstream = self._handle_http(
                    client_sock, method, target, version, lines[1:], initial_body
                )
        except Exception as exc:
            logger.debug("Proxy istemci hatası: %s", exc)
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                client_sock.close()
            except OSError:
                pass

    def _handle_connect(
        self,
        client_sock: socket.socket,
        target: str,
        initial_body: bytes,
    ) -> socket.socket | None:
        try:
            host, port = _split_host_port(target, 443)
        except ValueError:
            self._send_error(client_sock, 400, "Invalid CONNECT target")
            return None

        if not host:
            self._send_error(client_sock, 400, "Missing CONNECT host")
            return None

        if not self._allow_loopback and _is_loopback_target(host):
            self._send_error(client_sock, 403, "Loopback blocked")
            return None

        resolved_ip, source = self._resolve_host(host)
        if not resolved_ip:
            self._log(f"CONNECT DNS başarısız: {host} ({source})")
            self._send_error(client_sock, 502, f"DNS resolution failed for {host}")
            return None

        if not self._allow_loopback and _is_loopback_target(resolved_ip):
            self._log(f"CONNECT loopback DNS engellendi: {host} -> {resolved_ip}")
            self._send_error(client_sock, 403, "Loopback blocked")
            return None

        try:
            upstream = socket.create_connection((resolved_ip, port), timeout=10.0)
        except OSError as exc:
            self._log(f"CONNECT bağlantı hatası {host} ({resolved_ip}:{port}): {exc}")
            self._send_error(client_sock, 502, "Upstream connection failed")
            return None

        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if initial_body:
            upstream.sendall(initial_body)

        self._relay_bidirectional(client_sock, upstream)
        return upstream

    def _handle_http(
        self,
        client_sock: socket.socket,
        method: str,
        target: str,
        version: str,
        header_lines: list[str],
        initial_body: bytes,
    ) -> socket.socket | None:
        parsed = urllib.parse.urlsplit(target)
        host = parsed.hostname or ""
        try:
            port = parsed.port or 80
        except ValueError:
            self._send_error(client_sock, 400, "Invalid Port")
            return None

        # Başlıklardan Host çek (gerekirse)
        host_header_val = ""
        for hline in header_lines:
            if ":" in hline:
                k, v = hline.split(":", 1)
                if k.strip().lower() == "host":
                    host_header_val = v.strip()
                    break

        if not host and host_header_val:
            try:
                host, port = _split_host_port(host_header_val, 80)
            except ValueError:
                self._send_error(client_sock, 400, "Invalid Host header")
                return None

        if not host:
            self._send_error(client_sock, 400, "Missing Host")
            return None

        if not self._allow_loopback and _is_loopback_target(host):
            self._send_error(client_sock, 403, "Loopback blocked")
            return None

        resolved_ip, source = self._resolve_host(host)
        if not resolved_ip:
            self._log(f"HTTP DNS başarısız: {host} ({source})")
            self._send_error(client_sock, 502, f"DNS resolution failed for {host}")
            return None

        if not self._allow_loopback and _is_loopback_target(resolved_ip):
            self._log(f"HTTP loopback DNS engellendi: {host} -> {resolved_ip}")
            self._send_error(client_sock, 403, "Loopback blocked")
            return None

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        # İstek satırını origin-form olarak yeniden yaz ve hop-by-hop başlıkları temizle
        rebuilt_lines = [f"{method} {path} {version}"]
        has_host = False
        for hline in header_lines:
            if not hline.strip() or ":" not in hline:
                continue
            k, v = hline.split(":", 1)
            kl = k.strip().lower()
            if kl in _HOP_BY_HOP_HEADERS:
                continue
            if kl == "host":
                has_host = True
            rebuilt_lines.append(f"{k.strip()}: {v.strip()}")

        if not has_host:
            host_hdr = f"{host}:{port}" if port != 80 else host
            rebuilt_lines.append(f"Host: {host_hdr}")
        rebuilt_lines.append("Connection: close")

        outbound = ("\r\n".join(rebuilt_lines) + "\r\n\r\n").encode("iso-8859-1") + initial_body

        try:
            upstream = socket.create_connection((resolved_ip, port), timeout=10.0)
        except OSError as exc:
            self._log(f"HTTP bağlantı hatası {host} ({resolved_ip}:{port}): {exc}")
            self._send_error(client_sock, 502, "Upstream connection failed")
            return None

        upstream.sendall(outbound)
        self._relay_bidirectional(client_sock, upstream)
        return upstream

    def _relay_bidirectional(self, client_sock: socket.socket, upstream: socket.socket) -> None:
        client_sock.setblocking(False)
        upstream.setblocking(False)
        sel = selectors.DefaultSelector()
        try:
            sel.register(client_sock, selectors.EVENT_READ, data=upstream)
            sel.register(upstream, selectors.EVENT_READ, data=client_sock)
            idle_deadline = time.monotonic() + 60.0

            while self._running and sel.get_map():
                remaining = idle_deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    events = sel.select(timeout=min(1.0, remaining))
                except (OSError, ValueError):
                    break

                if not events:
                    continue

                idle_deadline = time.monotonic() + 60.0
                for key, _mask in events:
                    sock: socket.socket = key.fileobj  # type: ignore[assignment]
                    other: socket.socket = key.data
                    try:
                        data = sock.recv(16384)
                    except BlockingIOError:
                        continue
                    except OSError:
                        return
                    if not data:
                        try:
                            sel.unregister(sock)
                        except (KeyError, ValueError):
                            pass
                        try:
                            other.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    try:
                        other.setblocking(True)
                        other.settimeout(10.0)
                        other.sendall(data)
                        other.setblocking(False)
                    except OSError:
                        return
        finally:
            sel.close()

    @staticmethod
    def _send_error(sock: socket.socket, code: int, message: str) -> None:
        try:
            reason = http.HTTPStatus(code).phrase
        except ValueError:
            reason = "Error"
        safe_message = html.escape(message, quote=True)
        body = (
            f"<html><body><h3>OrtakAg Yerel Proxy ({code})</h3>"
            f"<p>{safe_message}</p></body></html>"
        ).encode("utf-8")
        resp = (
            f"HTTP/1.1 {code} {reason}\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        try:
            sock.sendall(resp)
        except OSError:
            pass
