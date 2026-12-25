"""Çoklu uç nokta Captive Portal ve İnternet Bağlantı Dedektörü.

Sistem DNS'ini ve tarayıcı HTTPS/HSTS yönlendirmelerini atlayarak doğrudan
DHCP DNS + saf HTTP (port 80) ile captive portal giriş sayfasını tespit eder.
"""

from __future__ import annotations

import concurrent.futures
from concurrent.futures import Future, ThreadPoolExecutor
import enum
import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import urllib.parse
from dataclasses import dataclass, field

from ortakag.core.dns_client import resolve_with_dhcp_dns
from ortakag.core.network_info import NetworkSnapshot
from ortakag.core.url_utils import is_safe_http_url, sanitize_portal_url


class ConnectivityStatus(enum.Enum):
    NO_NETWORK = "no_network"
    ONLINE = "online"
    PORTAL_REQUIRED = "portal_required"
    LIMITED_OR_DNS_ERROR = "limited"


@dataclass(slots=True)
class ProbeEndpoint:
    name: str
    host: str
    path: str
    expected_status: int
    expected_body_substring: str = ""

    @property
    def url(self) -> str:
        return f"http://{self.host}{self.path}"


# Captive portal tespiti için güvenilir, HSTS'siz saf HTTP uç noktaları
DEFAULT_PROBES: list[ProbeEndpoint] = [
    ProbeEndpoint(
        name="Google 204",
        host="connectivitycheck.gstatic.com",
        path="/generate_204",
        expected_status=204,
    ),
    ProbeEndpoint(
        name="Firefox Portal",
        host="detectportal.firefox.com",
        path="/success.txt",
        expected_status=200,
        expected_body_substring="success",
    ),
    ProbeEndpoint(
        name="GNOME/NM Check",
        host="nmcheck.gnome.org",
        path="/check_network_status.txt",
        expected_status=200,
        expected_body_substring="NetworkManager is online",
    ),
    ProbeEndpoint(
        name="Apple Hotspot",
        host="captive.apple.com",
        path="/hotspot-detect.html",
        expected_status=200,
        expected_body_substring="Success",
    ),
    ProbeEndpoint(
        name="NeverSSL",
        host="neverssl.com",
        path="/",
        expected_status=200,
        expected_body_substring="NeverSSL",
    ),
]


@dataclass(slots=True)
class ProbeAttempt:
    endpoint_name: str
    url: str
    resolved_ip: str = ""
    dns_server_used: str = ""
    dns_hijacked: bool = False
    http_status: int | None = None
    redirect_location: str = ""
    portal_detected: bool = False
    online_confirmed: bool = False
    error: str = ""


@dataclass(slots=True)
class PortalDetectionResult:
    status: ConnectivityStatus
    portal_url: str = ""
    reason: str = ""
    rfc8908_api_used: bool = False
    dns_hijack_detected: bool = False
    system_dns_ok: bool | None = None
    system_dns_error: str = ""
    attempts: list[ProbeAttempt] = field(default_factory=list)


_SYSTEM_DNS_EXECUTOR = ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix="ortakag-sysdns",
)
_SYSDNS_LOCK = threading.Lock()
_sysdns_inflight: tuple[str, Future[tuple[list[str], str]]] | None = None


def _resolve_system_ipv4(hostname: str) -> tuple[list[str], str]:
    try:
        infos = socket.getaddrinfo(hostname, 80, socket.AF_INET, socket.SOCK_STREAM)
        ips = list(dict.fromkeys(info[4][0] for info in infos if info and info[4]))
        return ips, ""
    except (OSError, UnicodeError) as exc:
        return [], str(exc)


def _check_system_dns_works(
    hostname: str = "connectivitycheck.gstatic.com",
    timeout: float = 2.5,
) -> tuple[bool, str]:
    """Sistem DNS çözücüsünün (systemd-resolved / /etc/resolv.conf) gerçekten çalışıp çalışmadığını test eder."""
    global _sysdns_inflight

    fut: Future[tuple[list[str], str]] | None = None
    with _SYSDNS_LOCK:
        if _sysdns_inflight is not None:
            inflight_host, inflight_fut = _sysdns_inflight
            if inflight_fut.done():
                _sysdns_inflight = None
            elif inflight_host == hostname:
                fut = inflight_fut
            else:
                return False, f"Sistem DNS zaman aşımına uğradı ({timeout:.1f} sn)."

        if fut is None:
            fut = _SYSTEM_DNS_EXECUTOR.submit(_resolve_system_ipv4, hostname)
            _sysdns_inflight = (hostname, fut)

    try:
        ips, err = fut.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        return False, f"Sistem DNS zaman aşımına uğradı ({timeout:.1f} sn)."
    finally:
        with _SYSDNS_LOCK:
            if _sysdns_inflight is not None and _sysdns_inflight[1] is fut and fut.done():
                _sysdns_inflight = None

    if err:
        return False, err

    if not ips:
        return False, "Sistem DNS IPv4 adresi döndürmedi."

    for ip_str in ips:
        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.is_global and not ip.is_multicast:
                return True, ""
        except ValueError:
            continue

    return False, f"Sistem DNS özel/yönlendirilmiş IP döndürdü ({', '.join(ips)})."


_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\'][^"\']*url\s*=\s*["\']?([^"\';>\s]+)',
    re.IGNORECASE,
)
_META_REFRESH_REV_RE = re.compile(
    r'<meta[^>]+content=["\'][^"\']*url\s*=\s*["\']?([^"\';>\s]+)[^>]+http-equiv=["\']?refresh["\']?',
    re.IGNORECASE,
)
_JS_LOCATION_RE = re.compile(
    r'(?:window\.)?location(?:\.href)?\s*=\s*["\']((?:https?://|/)[^"\']+)["\']',
    re.IGNORECASE,
)
_JS_REPLACE_RE = re.compile(
    r'location\.replace\(\s*["\']((?:https?://|/)[^"\']+)["\']\s*\)',
    re.IGNORECASE,
)


def extract_embedded_redirect_url(html_body: str, base_url: str) -> str:
    """HTML içindeki meta-refresh veya JavaScript yönlendirme URL'sini çıkarır."""
    for pattern in (_META_REFRESH_RE, _META_REFRESH_REV_RE, _JS_LOCATION_RE, _JS_REPLACE_RE):
        match = pattern.search(html_body)
        if match:
            raw = match.group(1).strip().strip("'\"")
            safe = sanitize_portal_url(raw, base_url=base_url)
            if safe:
                return safe
    return ""


def _http_get_to_ip(
    target_ip: str,
    host_header: str,
    path: str,
    port: int = 80,
    timeout: float = 3.5,
) -> tuple[int, dict[str, str], str]:
    """Belirtilen IP'ye doğrudan saf HTTP/1.1 GET isteği gönderir (yönlendirme izlemez)."""
    conn = http.client.HTTPConnection(target_ip, port=port, timeout=timeout)
    try:
        headers = {
            "Host": host_header,
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) OrtakAg/0.1",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "Connection": "close",
        }
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        # Captive portal HTML'i için ilk 16 KB yeterli
        raw_body = resp.read(16384)
        body = raw_body.decode("utf-8", errors="ignore")
        return status, resp_headers, body
    finally:
        conn.close()


def _https_get_to_ip(
    target_ip: str,
    hostname: str,
    host_header: str,
    path: str,
    port: int = 443,
    timeout: float = 3.5,
    verify_tls: bool = True,
) -> tuple[int, dict[str, str], str]:
    """Belirtilen IP'ye SNI ile HTTPS GET isteği gönderir (RFC 8908 API için)."""
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    raw_sock = socket.create_connection((target_ip, port), timeout=timeout)
    try:
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
    except Exception:
        raw_sock.close()
        raise

    conn = http.client.HTTPSConnection(hostname, port=port, timeout=timeout, context=ctx)
    conn.sock = tls_sock
    try:
        headers = {
            "Host": host_header,
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) OrtakAg/0.1",
            "Accept": "application/captive+json, application/json",
            "Cache-Control": "no-cache",
            "Connection": "close",
        }
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        raw_body = resp.read(16384)
        body = raw_body.decode("utf-8", errors="ignore")
        return status, resp_headers, body
    finally:
        conn.close()


def _query_rfc8908_api(uri: str, dns_servers: list[str], timeout: float = 3.0) -> tuple[bool, str]:
    """RFC 8908 Captive Portal JSON API'sini sorgular.

    Dönen değer: (captive_boolean, user_portal_url)
    """
    if not is_safe_http_url(uri):
        return False, ""

    parsed = urllib.parse.urlsplit(uri.strip())
    if not parsed.hostname:
        return False, ""

    dns_res = resolve_with_dhcp_dns(parsed.hostname, dns_servers, timeout=2.0)
    if not dns_res.first_ip:
        return False, ""

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        if parsed.scheme.lower() == "https":
            status, _headers, body = _https_get_to_ip(
                dns_res.first_ip,
                parsed.hostname,
                parsed.netloc,
                path,
                port=port,
                timeout=timeout,
            )
        else:
            status, _headers, body = _http_get_to_ip(
                dns_res.first_ip,
                parsed.netloc,
                path,
                port=port,
                timeout=timeout,
            )
        if status == 200:
            data = json.loads(body)
            if isinstance(data, dict) and data.get("captive") is True:
                raw_portal_url = str(data.get("user-portal-url", "")).strip()
                portal_url = sanitize_portal_url(raw_portal_url)
                return True, portal_url
            if isinstance(data, dict) and data.get("captive") is False:
                return False, ""
    except (OSError, ssl.SSLError, http.client.HTTPException, json.JSONDecodeError, ValueError):
        pass
    return False, ""


def evaluate_probe_response(
    probe: ProbeEndpoint,
    status: int,
    headers: dict[str, str],
    body: str,
    dns_hijacked: bool = False,
) -> tuple[bool, bool, str]:
    """Tek bir HTTP probe yanıtını değerlendirir.

    Dönen değer: (online_confirmed, portal_detected, detected_portal_url)
    """
    location = headers.get("location", "").strip()

    # 1. HTTP yönlendirmesi (301/302/303/307/308) -> kesin captive portal
    if status in (301, 302, 303, 307, 308) and location:
        full_url = sanitize_portal_url(location, base_url=probe.url)
        return False, True, full_url or probe.url

    # 2. HTTP 511 Network Authentication Required (RFC 6585)
    if status == 511:
        embedded = extract_embedded_redirect_url(body, probe.url)
        return False, True, embedded or probe.url

    # 3. Beklenen çevrimiçi yanıtla tam eşleşme (DNS hijack yoksa!)
    if not dns_hijacked and status == probe.expected_status:
        if not probe.expected_body_substring:
            # Örn. Google 204: gövde boş olmalı
            if len(body.strip()) == 0:
                return True, False, ""
        elif probe.expected_body_substring.lower() in body.lower():
            return True, False, ""

    # 4. Beklenmeyen 200 OK veya başka yanıt (muhtemelen satır içi portal sayfası veya meta-refresh)
    if status == 200 or dns_hijacked:
        embedded = extract_embedded_redirect_url(body, probe.url)
        return False, True, embedded or probe.url

    return False, False, ""


def _execute_probe(
    probe: ProbeEndpoint,
    dns_servers: list[str],
    timeout: float,
) -> tuple[ProbeAttempt, bool, bool, str]:
    """Tek bir HTTP probe ucunu DNS çözümleme + HTTP GET ile test eder."""
    attempt = ProbeAttempt(endpoint_name=probe.name, url=probe.url)
    dns_res = resolve_with_dhcp_dns(
        probe.host,
        dns_servers,
        timeout=min(2.0, timeout),
        allow_system_fallback=True,
    )
    attempt.dns_server_used = dns_res.server_used or ""

    if not dns_res.first_ip:
        attempt.error = dns_res.error or "DNS çözümlenemedi."
        return attempt, False, False, ""

    attempt.resolved_ip = dns_res.first_ip
    attempt.dns_hijacked = dns_res.has_private_ip

    try:
        status, headers, body = _http_get_to_ip(
            dns_res.first_ip,
            probe.host,
            probe.path,
            port=80,
            timeout=timeout,
        )
        attempt.http_status = status
        attempt.redirect_location = headers.get("location", "")

        is_online, is_portal, found_url = evaluate_probe_response(
            probe,
            status,
            headers,
            body,
            dns_hijacked=attempt.dns_hijacked,
        )
        attempt.online_confirmed = is_online
        attempt.portal_detected = is_portal
        return attempt, is_online, is_portal, found_url
    except (OSError, http.client.HTTPException, socket.timeout) as exc:
        attempt.error = str(exc)
        return attempt, False, False, ""


def detect_captive_portal(
    snapshot: NetworkSnapshot,
    probes: list[ProbeEndpoint] | None = None,
    timeout: float = 3.0,
) -> PortalDetectionResult:
    """Aktif ağda internet erişimi mi var yoksa captive portal mı gerekli tespit eder."""
    if not snapshot.is_connected_to_network:
        return PortalDetectionResult(
            status=ConnectivityStatus.NO_NETWORK,
            reason="Aktif bir Wi-Fi veya kablolu ağ bağlantısı bulunamadı.",
        )

    dns_servers = snapshot.preferred_portal_dns_servers
    attempts: list[ProbeAttempt] = []

    # 1. RFC 8908 DHCP Option 114 kontrolü (varsa en temiz ve resmi yol)
    if snapshot.dhcp_captive_portal_uri:
        captive, user_portal_url = _query_rfc8908_api(
            snapshot.dhcp_captive_portal_uri, dns_servers, timeout=timeout
        )
        if captive and user_portal_url:
            return PortalDetectionResult(
                status=ConnectivityStatus.PORTAL_REQUIRED,
                portal_url=user_portal_url,
                reason="Ağ, DHCP Seçenek 114 (RFC 8908) ile captive portal giriş adresi bildirdi.",
                rfc8908_api_used=True,
            )

    probe_list = probes if probes is not None else DEFAULT_PROBES
    online_votes = 0
    online_host = ""
    dns_hijack_seen = False

    # 2. Çoklu HTTP probe kontrolleri (doğrudan DHCP DNS üzerinden, paralel)
    indexed_attempts: list[tuple[int, ProbeAttempt]] = []
    if len(probe_list) == 1:
        probe = probe_list[0]
        attempt, is_online, is_portal, found_url = _execute_probe(probe, dns_servers, timeout)
        indexed_attempts.append((0, attempt))
        if attempt.dns_hijacked:
            dns_hijack_seen = True
        if is_portal:
            portal_url_found = sanitize_portal_url(found_url) or probe.url
            return PortalDetectionResult(
                status=ConnectivityStatus.PORTAL_REQUIRED,
                portal_url=portal_url_found,
                reason=(
                    f"{probe.name} isteği captive portal tarafından yakalandı "
                    f"(HTTP {attempt.http_status}"
                    f"{', DNS yönlendirmeli' if attempt.dns_hijacked else ''})."
                ),
                dns_hijack_detected=dns_hijack_seen,
                attempts=[attempt],
            )
        if is_online:
            online_votes = 1
            online_host = probe.host
    elif len(probe_list) > 1:
        executor = ThreadPoolExecutor(
            max_workers=min(len(probe_list), 5),
            thread_name_prefix="ortakag-probe",
        )
        future_to_probe = {
            executor.submit(_execute_probe, probe, dns_servers, timeout): (idx, probe)
            for idx, probe in enumerate(probe_list)
        }
        try:
            for fut in concurrent.futures.as_completed(future_to_probe):
                idx, probe = future_to_probe[fut]
                try:
                    attempt, is_online, is_portal, found_url = fut.result()
                except Exception as exc:
                    attempt = ProbeAttempt(
                        endpoint_name=probe.name,
                        url=probe.url,
                        error=str(exc),
                    )
                    is_online = False
                    is_portal = False
                    found_url = ""

                indexed_attempts.append((idx, attempt))
                if attempt.dns_hijacked:
                    dns_hijack_seen = True

                if is_portal:
                    for pending in future_to_probe:
                        pending.cancel()
                    ordered = [a for _, a in sorted(indexed_attempts, key=lambda pair: pair[0])]
                    portal_url_found = sanitize_portal_url(found_url) or probe.url
                    return PortalDetectionResult(
                        status=ConnectivityStatus.PORTAL_REQUIRED,
                        portal_url=portal_url_found,
                        reason=(
                            f"{probe.name} isteği captive portal tarafından yakalandı "
                            f"(HTTP {attempt.http_status}"
                            f"{', DNS yönlendirmeli' if attempt.dns_hijacked else ''})."
                        ),
                        dns_hijack_detected=dns_hijack_seen,
                        attempts=ordered,
                    )

                if is_online:
                    online_votes += 1
                    if not online_host:
                        online_host = probe.host
                    # İlk 2 probe hızlıca çevrimiçi diyorsa yeterlidir (hızlı yanıt)
                    if online_votes >= 2:
                        for pending in future_to_probe:
                            pending.cancel()
                        ordered = [a for _, a in sorted(indexed_attempts, key=lambda pair: pair[0])]
                        sys_dns_ok, sys_dns_err = _check_system_dns_works(online_host)
                        reason = (
                            "İnternet erişimi doğrulandı."
                            if sys_dns_ok
                            else (
                                "Captive portal geçildi ancak sistem DNS çözümlemesi başarısız "
                                "(diğer uygulamalar internete çıkamayabilir)."
                            )
                        )
                        return PortalDetectionResult(
                            status=ConnectivityStatus.ONLINE,
                            reason=reason,
                            system_dns_ok=sys_dns_ok,
                            system_dns_error=sys_dns_err,
                            attempts=ordered,
                        )
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    attempts = [a for _, a in sorted(indexed_attempts, key=lambda pair: pair[0])]

    if online_votes >= 1:
        sys_dns_ok, sys_dns_err = _check_system_dns_works(
            online_host or "connectivitycheck.gstatic.com"
        )
        reason = (
            "İnternet erişimi doğrulandı."
            if sys_dns_ok
            else (
                "Captive portal geçildi ancak sistem DNS çözümlemesi başarısız "
                "(diğer uygulamalar internete çıkamayabilir)."
            )
        )
        return PortalDetectionResult(
            status=ConnectivityStatus.ONLINE,
            reason=reason,
            system_dns_ok=sys_dns_ok,
            system_dns_error=sys_dns_err,
            attempts=attempts,
        )

    # 3. Son çare: Varsayılan ağ geçidine (gateway) doğrudan HTTP GET dene
    if snapshot.gateway:
        gw_url = f"http://{snapshot.gateway}/"
        gw_attempt = ProbeAttempt(
            endpoint_name="Ağ Geçidi",
            url=gw_url,
            resolved_ip=snapshot.gateway,
        )
        try:
            status, headers, body = _http_get_to_ip(
                snapshot.gateway,
                snapshot.gateway,
                "/",
                port=80,
                timeout=timeout,
            )
            gw_attempt.http_status = status
            gw_attempt.redirect_location = headers.get("location", "")
            attempts.append(gw_attempt)
            if status in (200, 301, 302, 303, 307, 308):
                loc = headers.get("location", "").strip()
                target = sanitize_portal_url(loc, base_url=gw_url) if loc else gw_url
                if not target:
                    target = gw_url
                embedded = extract_embedded_redirect_url(body, target) if status == 200 else ""
                return PortalDetectionResult(
                    status=ConnectivityStatus.PORTAL_REQUIRED,
                    portal_url=embedded or target,
                    reason=(
                        "İnternet testleri başarısız oldu ancak ağ geçidi HTTP yanıtı veriyor; "
                        "giriş sayfası olabilir."
                    ),
                    dns_hijack_detected=dns_hijack_seen,
                    attempts=attempts,
                )
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            gw_attempt.error = str(exc)
            attempts.append(gw_attempt)

    # DNS hijack görüldü ama HTTP bağlantısı kurulamadıysa yine portal adresi öner
    if dns_hijack_seen:
        return PortalDetectionResult(
            status=ConnectivityStatus.PORTAL_REQUIRED,
            portal_url="http://neverssl.com/",
            reason="Yerel DNS özel bir IP adresine yönlendiriyor (captive portal belirtisi).",
            dns_hijack_detected=True,
            attempts=attempts,
        )

    return PortalDetectionResult(
        status=ConnectivityStatus.LIMITED_OR_DNS_ERROR,
        portal_url=f"http://{snapshot.gateway}/" if snapshot.gateway else "http://neverssl.com/",
        reason=(
            "Ağa bağlı görünüyorsunuz ancak internet erişimi doğrulanamadı "
            "(DNS, VPN, güvenlik duvarı veya yanıt vermeyen portal olabilir)."
        ),
        attempts=attempts,
    )
