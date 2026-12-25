"""Portal URL doğrulama ve temizleme yardımcıları.

Captive portal yönlendirmelerinden (RFC 8908, HTTP Location, HTML meta-refresh,
JavaScript yönlendirmesi) gelen URL'lerin yalnızca güvenli `http://` / `https://`
adresleri olmasını sağlar; komut satırı argüman enjeksiyonu (`-` ile başlayan
değerler), kontrol karakterleri ve `file://`, `javascript:` gibi tehlikeli
şemaları engeller.
"""

from __future__ import annotations

import urllib.parse


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def is_safe_http_url(url: str) -> bool:
    """Verilen metnin yalnızca geçerli ve güvenli bir `http`/`https` URL'si olup olmadığını döner."""
    if not isinstance(url, str):
        return False
    if "\x00" in url or "\r" in url or "\n" in url:
        return False
    cleaned = url.strip()
    if not cleaned or cleaned.startswith("-") or _has_control_chars(cleaned):
        return False

    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return False

    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if not cleaned.lower().startswith(("http://", "https://")):
        return False

    hostname = parsed.hostname
    if not hostname or any(ch.isspace() for ch in hostname) or _has_control_chars(hostname):
        return False

    try:
        _ = parsed.port
    except ValueError:
        return False

    return True


def sanitize_portal_url(url: str, base_url: str = "") -> str:
    """Ham portal URL'sini (gerekirse `base_url` ile birleştirerek) doğrular ve döner.

    Geçersiz veya güvenli olmayan URL'ler için boş dize (`""`) döner.
    """
    if not isinstance(url, str):
        return ""
    if "\x00" in url or "\r" in url or "\n" in url:
        return ""
    cleaned = url.strip()
    if not cleaned or cleaned.startswith("-") or _has_control_chars(cleaned):
        return ""

    candidate = urllib.parse.urljoin(base_url, cleaned) if base_url else cleaned
    if is_safe_http_url(candidate):
        return candidate
    return ""
