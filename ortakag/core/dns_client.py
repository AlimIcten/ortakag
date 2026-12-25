"""Saf Python UDP DNS istemcisi (RFC 1035).

Sistem DNS'ini (1.1.1.1, DoT, DoH, DNSSEC) atlayarak doğrudan Wi-Fi ağının
DHCP üzerinden verdiği DNS sunucusuna veya ağ geçidine sorgu gönderir.
Captive portal yönlendirmelerinin çözümlenmesi için temel bileşendir.
"""

from __future__ import annotations

import ipaddress
import random
import socket
import struct
from dataclasses import dataclass, field


DNS_TYPE_A = 1
DNS_TYPE_CNAME = 5
DNS_TYPE_AAAA = 28
DNS_CLASS_IN = 1


@dataclass(slots=True)
class DnsLookupResult:
    hostname: str
    server_used: str | None
    ipv4_addresses: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    rcode: int = 0
    error: str | None = None
    used_system_fallback: bool = False

    @property
    def first_ip(self) -> str | None:
        return self.ipv4_addresses[0] if self.ipv4_addresses else None

    @property
    def has_private_ip(self) -> bool:
        for ip_str in self.ipv4_addresses:
            try:
                ip = ipaddress.ip_address(ip_str)
                if ip.is_private or ip.is_link_local or ip.is_loopback or ip.is_reserved:
                    return True
                # CGNAT 100.64.0.0/10 (bazı otel/kampüs captive portalları kullanır)
                if ip in ipaddress.ip_network("100.64.0.0/10"):
                    return True
            except ValueError:
                continue
        return False


def is_ip_literal(host: str) -> bool:
    """Verilen host değerinin zaten bir IPv4/IPv6 adresi olup olmadığını döner."""
    cleaned = host.strip().strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def encode_domain_name(hostname: str) -> bytes:
    """Alan adını DNS wire-format etiket dizisine dönüştürür."""
    cleaned = hostname.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    parts = cleaned.encode("idna").split(b".")
    encoded = bytearray()
    for label in parts:
        if not label or len(label) > 63:
            raise ValueError(f"Geçersiz DNS etiketi: {hostname!r}")
        encoded.append(len(label))
        encoded.extend(label)
    encoded.append(0)
    return bytes(encoded)


def build_dns_query(
    hostname: str,
    qtype: int = DNS_TYPE_A,
    txid: int | None = None,
) -> tuple[int, bytes]:
    """Standart özyinelemeli (RD=1) DNS sorgu paketi oluşturur."""
    if txid is None:
        txid = random.randint(0, 0xFFFF)
    flags = 0x0100  # Standard query, Recursion Desired (RD=1), CD=0
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    question = encode_domain_name(hostname) + struct.pack("!HH", qtype, DNS_CLASS_IN)
    return txid, header + question


def decode_domain_name(packet: bytes, offset: int) -> tuple[str, int]:
    """DNS paketinden sıkıştırma (0xC0) destekli alan adını çözer.

    Dönen değer: (domain_name, next_offset_after_name)
    """
    labels: list[str] = []
    jumped = False
    original_next = offset
    visited_offsets: set[int] = set()
    packet_len = len(packet)

    while offset < packet_len:
        if offset in visited_offsets:
            raise ValueError("DNS paketinde sıkıştırma döngüsü tespit edildi.")
        visited_offsets.add(offset)

        length = packet[offset]
        if length == 0:
            if not jumped:
                original_next = offset + 1
            break

        # Sıkıştırma işaretçisi (üst 2 bit 11)
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= packet_len:
                raise ValueError("Eksik DNS sıkıştırma işaretçisi.")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer >= packet_len:
                raise ValueError("DNS sıkıştırma işaretçisi paket sınırını aşıyor.")
            if not jumped:
                original_next = offset + 2
                jumped = True
            offset = pointer
            continue

        if (length & 0xC0) != 0:
            raise ValueError(f"Desteklenmeyen DNS etiket bayrağı: {length:#x}")

        offset += 1
        end = offset + length
        if end > packet_len:
            raise ValueError("DNS etiket uzunluğu paket sınırını aşıyor.")
        labels.append(packet[offset:end].decode("ascii", errors="replace"))
        offset = end

    return ".".join(labels), original_next


def parse_dns_response(
    packet: bytes,
    expected_txid: int,
    hostname: str,
    server: str,
) -> DnsLookupResult:
    """Ham UDP DNS yanıt paketini ayrıştırır."""
    if len(packet) < 12:
        return DnsLookupResult(
            hostname=hostname,
            server_used=server,
            error="DNS yanıtı çok kısa (<12 bayt).",
        )

    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return DnsLookupResult(
            hostname=hostname,
            server_used=server,
            error=f"DNS işlem kimliği uyuşmuyor ({txid} != {expected_txid}).",
        )

    if (flags & 0x8000) == 0:
        return DnsLookupResult(
            hostname=hostname,
            server_used=server,
            error="DNS paketi yanıt bayrağı (QR=1) içermiyor.",
        )

    rcode = flags & 0x000F
    offset = 12

    try:
        # Question kayıtlarını atla
        for _ in range(qdcount):
            _, offset = decode_domain_name(packet, offset)
            if offset + 4 > len(packet):
                raise ValueError("DNS soru bölümü eksik.")
            offset += 4

        ipv4s: list[str] = []
        cnames: list[str] = []

        # Answer kayıtlarını oku
        for _ in range(ancount):
            if offset >= len(packet):
                break
            _, offset = decode_domain_name(packet, offset)
            if offset + 10 > len(packet):
                break
            rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
            offset += 10
            if offset + rdlength > len(packet):
                break
            rdata_offset = offset
            rdata = packet[offset : offset + rdlength]
            offset += rdlength

            if rclass != DNS_CLASS_IN:
                continue
            if rtype == DNS_TYPE_A and rdlength == 4:
                ip_str = socket.inet_ntoa(rdata)
                if ip_str not in ipv4s:
                    ipv4s.append(ip_str)
            elif rtype == DNS_TYPE_CNAME:
                cname, _ = decode_domain_name(packet, rdata_offset)
                if cname and cname not in cnames:
                    cnames.append(cname)
    except ValueError as exc:
        return DnsLookupResult(
            hostname=hostname,
            server_used=server,
            rcode=rcode,
            error=str(exc),
        )

    return DnsLookupResult(
        hostname=hostname,
        server_used=server,
        ipv4_addresses=ipv4s,
        cnames=cnames,
        rcode=rcode,
        error=None if rcode == 0 else f"DNS RCODE={rcode}",
    )


def query_dns_server(
    hostname: str,
    dns_server: str,
    timeout: float = 2.0,
    port: int = 53,
) -> DnsLookupResult:
    """Belirtilen DNS sunucusuna doğrudan UDP üzerinden A kaydı sorar."""
    cleaned = hostname.strip().strip("[]")
    if is_ip_literal(cleaned):
        return DnsLookupResult(
            hostname=cleaned,
            server_used=None,
            ipv4_addresses=[cleaned],
        )

    try:
        txid, query_packet = build_dns_query(cleaned, qtype=DNS_TYPE_A)
    except (ValueError, UnicodeError) as exc:
        return DnsLookupResult(
            hostname=cleaned,
            server_used=dns_server,
            error=f"Geçersiz alan adı ({cleaned}): {exc}",
        )

    family = socket.AF_INET6 if ":" in dns_server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query_packet, (dns_server, port))
            response_packet, _ = sock.recvfrom(4096)
    except OSError as exc:
        return DnsLookupResult(
            hostname=cleaned,
            server_used=dns_server,
            error=f"DNS sunucusuna ({dns_server}) ulaşılamadı: {exc}",
        )

    return parse_dns_response(response_packet, txid, cleaned, dns_server)


def resolve_with_dhcp_dns(
    hostname: str,
    dns_servers: list[str],
    timeout: float = 2.0,
    allow_system_fallback: bool = True,
) -> DnsLookupResult:
    """Sırasıyla DHCP DNS sunucularını dener; başarısızsa isteğe bağlı sistem DNS'ine düşer."""
    cleaned = hostname.strip().strip("[]")
    if is_ip_literal(cleaned):
        return DnsLookupResult(
            hostname=cleaned,
            server_used=None,
            ipv4_addresses=[cleaned],
        )

    last_error: str | None = None
    tried: set[str] = set()

    for server in dns_servers:
        server = server.strip()
        if not server or server in tried:
            continue
        tried.add(server)
        res = query_dns_server(cleaned, server, timeout=timeout)
        if res.ipv4_addresses:
            return res
        last_error = res.error or f"{server} yanıtında IPv4 kaydı yok."

    if allow_system_fallback:
        try:
            infos = socket.getaddrinfo(cleaned, None, socket.AF_INET, socket.SOCK_STREAM)
            ips = []
            for info in infos:
                ip = info[4][0]
                if ip not in ips:
                    ips.append(ip)
            if ips:
                return DnsLookupResult(
                    hostname=cleaned,
                    server_used="system",
                    ipv4_addresses=ips,
                    used_system_fallback=True,
                )
        except (OSError, UnicodeError) as exc:
            last_error = f"Sistem DNS hatası: {exc}"

    return DnsLookupResult(
        hostname=cleaned,
        server_used=dns_servers[0] if dns_servers else None,
        error=last_error or "DNS çözümlenemedi.",
    )
