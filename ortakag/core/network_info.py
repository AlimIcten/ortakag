"""Linux / CachyOS ağ, NetworkManager, DNS, VPN ve güvenlik duvarı durum okuyucu.

Tüm komutlar `nmcli`, `ip`, `resolvectl` gibi standart araçlarla çalışır;
eksik araçlarda hata fırlatmak yerine güvenli varsayılanlar döner.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


PUBLIC_DNS_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "208.67.222.222",
    "208.67.220.220",
    "45.90.28.0",
    "45.90.30.0",
}


def run_cmd(args: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    """Komutu güvenli şekilde çalıştırır; araç yoksa (-1, '', 'not found') döner.

    Türkçe veya diğer yerel ayarlarda (LANG=tr_TR.UTF-8) nmcli/resolvectl
    çıktılarının yerelleştirilip ayrıştırmayı bozmaması için C.UTF-8 kullanır.
    """
    if not args or shutil.which(args[0]) is None:
        return -1, "", f"Komut bulunamadı: {args[0] if args else ''}"
    env = os.environ.copy()
    env["LC_ALL"] = "C.UTF-8"
    env["LANG"] = "C.UTF-8"
    env.pop("LANGUAGE", None)
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return -2, "", "Komut zaman aşımına uğradı."
    except OSError as exc:
        return -3, "", str(exc)


def split_nmcli_terse(line: str) -> list[str]:
    """`nmcli -t` çıktısındaki kaçışlı (`\\:`) iki nokta üst üste ayırıcılarını çözer."""
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


@dataclass(slots=True)
class VpnInfo:
    name: str
    kind: str  # "nm-vpn", "wireguard", "tailscale", "mullvad", "warp", "tun"
    interface: str = ""
    can_pause_via_nm: bool = False


@dataclass(slots=True)
class FirewallInfo:
    ufw_active: bool = False
    firewalld_active: bool = False
    summary: str = "Bilinmiyor"


@dataclass(slots=True)
class ResolvedInfo:
    active: bool = False
    dnssec: str = "unknown"
    dns_over_tls: str = "unknown"
    current_dns: list[str] = field(default_factory=list)


@dataclass(slots=True)
class NetworkSnapshot:
    interface: str = ""
    device_type: str = ""  # wifi, ethernet, ...
    connection_name: str = ""
    connection_uuid: str = ""
    ssid: str = ""
    state: str = "disconnected"
    ipv4_address: str = ""
    gateway: str = ""
    mac_address: str = ""
    cloned_mac_setting: str = ""
    dhcp_dns_servers: list[str] = field(default_factory=list)
    active_dns_servers: list[str] = field(default_factory=list)
    system_resolv_dns: list[str] = field(default_factory=list)
    ignore_auto_dns: bool = False
    static_dns_configured: list[str] = field(default_factory=list)
    ipv6_method: str = ""
    dhcp_captive_portal_uri: str = ""
    nm_connectivity: str = "unknown"
    nm_connectivity_conf_present: bool = False
    resolved: ResolvedInfo = field(default_factory=ResolvedInfo)
    active_vpns: list[VpnInfo] = field(default_factory=list)
    firewall: FirewallInfo = field(default_factory=FirewallInfo)
    wifi_available: bool = False

    @property
    def is_connected_to_network(self) -> bool:
        return bool(self.interface and self.ipv4_address)

    @property
    def preferred_portal_dns_servers(self) -> list[str]:
        """Captive portal çözümlemesi için öncelikli yerel DNS listesi.

        Sıra:
        1. DHCP'nin verdiği özel/yerel DNS sunucuları
        2. Ağ geçidi IP'si (çoğu otel/kafe/KYK yönlendiricisi 53. porttan DNS sunar)
        3. DHCP'nin verdiği diğer DNS sunucuları
        4. Arayüzün aktif IP4.DNS listesi
        """
        candidates: list[str] = []

        def _add(ip_str: str) -> None:
            cleaned = ip_str.strip()
            if cleaned and cleaned not in candidates and not cleaned.startswith("127."):
                candidates.append(cleaned)

        # Önce özel ağ IP'li DHCP DNS'ler
        for ip_str in self.dhcp_dns_servers:
            if _is_private_ipv4(ip_str):
                _add(ip_str)

        # Ardından ağ geçidi
        if self.gateway:
            _add(self.gateway)

        # Kalan DHCP DNS'ler
        for ip_str in self.dhcp_dns_servers:
            _add(ip_str)

        # Arayüz aktif DNS'leri (eğer kamusal değilse öncelikli)
        for ip_str in self.active_dns_servers:
            if ip_str not in PUBLIC_DNS_IPS:
                _add(ip_str)
        for ip_str in self.active_dns_servers:
            _add(ip_str)

        return candidates

    @property
    def fingerprint(self) -> str:
        """Ağ değişikliğini algılamak için kısa özet imza."""
        return (
            f"{self.interface}|{self.connection_uuid}|{self.ssid}|"
            f"{self.ipv4_address}|{self.gateway}|{','.join(self.dhcp_dns_servers)}"
        )


def _is_private_ipv4(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.version != 4:
            return False
        if ip.is_private or ip.is_link_local:
            return True
        return ip in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def _parse_resolv_conf() -> list[str]:
    servers: list[str] = []
    path = Path("/etc/resolv.conf")
    if not path.exists():
        return servers
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line.startswith("nameserver"):
                parts = line.split()
                if len(parts) >= 2 and parts[1] not in servers:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def _inspect_resolved(interface: str) -> ResolvedInfo:
    info = ResolvedInfo()
    rc, out, _ = run_cmd(["systemctl", "is-active", "systemd-resolved"], timeout=2.0)
    if rc != 0 or out != "active":
        return info
    info.active = True

    cmd = ["resolvectl", "status"]
    if interface:
        cmd.append(interface)
    rc, out, _ = run_cmd(cmd, timeout=3.0)
    if rc != 0:
        return info

    for line in out.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if "dnssec setting:" in lower:
            info.dnssec = stripped.split(":", 1)[1].strip()
        elif "dnssec=" in lower and info.dnssec == "unknown":
            m = re.search(r"DNSSEC=([^\s]+)", stripped)
            if m:
                info.dnssec = m.group(1)
        elif "dnsovertls setting:" in lower:
            info.dns_over_tls = stripped.split(":", 1)[1].strip()
        elif "dnsovertls=" in lower and info.dns_over_tls == "unknown":
            m = re.search(r"DNSOverTLS=([^\s]+)", stripped)
            if m:
                info.dns_over_tls = m.group(1)
        elif stripped.startswith("Current DNS Server:") or stripped.startswith("DNS Servers:"):
            raw = stripped.split(":", 1)[1].strip()
            for token in raw.split():
                ip_part = token.split("#")[0].split("%")[0]
                if ip_part and ip_part not in info.current_dns:
                    info.current_dns.append(ip_part)

    return info


def _inspect_vpns() -> list[VpnInfo]:
    vpns: list[VpnInfo] = []
    seen_names: set[str] = set()

    # 1. NetworkManager aktif VPN / WireGuard bağlantıları
    rc, out, _ = run_cmd(
        ["nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
        timeout=3.0,
    )
    if rc == 0 and out:
        for line in out.splitlines():
            parts = split_nmcli_terse(line)
            if len(parts) < 3:
                continue
            name, ctype, dev = parts[0], parts[1], parts[2]
            if ctype in ("vpn", "wireguard"):
                vpns.append(
                    VpnInfo(
                        name=name,
                        kind="nm-vpn" if ctype == "vpn" else "wireguard",
                        interface=dev,
                        can_pause_via_nm=True,
                    )
                )
                seen_names.add(dev or name)

    # 2. Çekirdek arayüzleri (tun0, wg0, tailscale0, mullvad*, CloudflareWARP)
    rc, out, _ = run_cmd(["ip", "-o", "link", "show", "up"], timeout=2.0)
    if rc == 0 and out:
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+([^:@]+)", line)
            if not m:
                continue
            iface = m.group(1).strip()
            if iface in seen_names:
                continue
            lower = iface.lower()
            if lower.startswith("tailscale"):
                vpns.append(VpnInfo(name="Tailscale", kind="tailscale", interface=iface))
            elif lower.startswith("wg") or "mullvad" in lower or "proton" in lower:
                vpns.append(VpnInfo(name=f"WireGuard ({iface})", kind="wireguard", interface=iface))
            elif "warp" in lower:
                vpns.append(VpnInfo(name="Cloudflare WARP", kind="warp", interface=iface))
            elif lower.startswith(("tun", "tap", "ppp")):
                vpns.append(VpnInfo(name=f"VPN Tüneli ({iface})", kind="tun", interface=iface))

    return vpns


def _inspect_firewall() -> FirewallInfo:
    fw = FirewallInfo()
    rc, out, _ = run_cmd(["systemctl", "is-active", "ufw"], timeout=2.0)
    if rc == 0 and out == "active":
        fw.ufw_active = True
    rc2, out2, _ = run_cmd(["systemctl", "is-active", "firewalld"], timeout=2.0)
    if rc2 == 0 and out2 == "active":
        fw.firewalld_active = True

    active_names = []
    if fw.ufw_active:
        active_names.append("UFW")
    if fw.firewalld_active:
        active_names.append("firewalld")
    fw.summary = ", ".join(active_names) if active_names else "Aktif servis tespit edilmedi"
    return fw


def _check_nm_connectivity_conf() -> bool:
    conf_dir = Path("/etc/NetworkManager/conf.d")
    if not conf_dir.exists():
        return False
    try:
        for path in conf_dir.glob("*.conf"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "[connectivity]" in text and "uri=" in text:
                return True
    except OSError:
        pass
    return False


def _fallback_default_route() -> tuple[str, str, str]:
    """nmcli yoksa `ip route` ve `ip addr` üzerinden varsayılan arayüz, geçit ve IPv4'ü okur."""
    rc, out, _ = run_cmd(["ip", "-4", "route", "show", "default"], timeout=2.0)
    if rc != 0 or not out:
        return "", "", ""
    first_line = out.splitlines()[0]
    gw_match = re.search(r"via\s+([\d.]+)", first_line)
    dev_match = re.search(r"dev\s+([^\s]+)", first_line)
    dev = dev_match.group(1) if dev_match else ""
    gw = gw_match.group(1) if gw_match else ""
    ipv4 = ""
    if dev:
        rc2, addr_out, _ = run_cmd(["ip", "-4", "-o", "addr", "show", "dev", dev], timeout=2.0)
        if rc2 == 0 and addr_out:
            ip_match = re.search(r"inet\s+([\d.]+)/\d+", addr_out)
            if ip_match:
                ipv4 = ip_match.group(1)
    return dev, gw, ipv4


def collect_network_snapshot(check_nm_connectivity: bool = False) -> NetworkSnapshot:
    """Mevcut aktif ağ bağlantısının kapsamlı anlık görüntüsünü toplar."""
    snap = NetworkSnapshot()
    snap.system_resolv_dns = _parse_resolv_conf()
    snap.nm_connectivity_conf_present = _check_nm_connectivity_conf()
    snap.active_vpns = _inspect_vpns()
    snap.firewall = _inspect_firewall()

    # 1. Aktif Wi-Fi veya Ethernet cihazını bul (Wi-Fi öncelikli)
    rc, out, _ = run_cmd(
        ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
        timeout=3.0,
    )
    selected_dev = ""
    selected_type = ""
    selected_state = "disconnected"
    selected_conn = ""

    if rc == 0 and out:
        wifi_candidate = None
        eth_candidate = None
        for line in out.splitlines():
            parts = split_nmcli_terse(line)
            if len(parts) < 4:
                continue
            dev, dtype, state, conn = parts[0], parts[1], parts[2], parts[3]
            if dtype == "wifi":
                snap.wifi_available = True
                if state.startswith("connected"):
                    wifi_candidate = (dev, dtype, state, conn)
                elif state.startswith("connecting") and wifi_candidate is None:
                    wifi_candidate = (dev, dtype, state, conn)
            elif dtype == "ethernet" and state.startswith("connected"):
                eth_candidate = (dev, dtype, state, conn)

        chosen = wifi_candidate or eth_candidate
        if chosen:
            selected_dev, selected_type, selected_state, selected_conn = chosen
    else:
        # nmcli yoksa ip route yedeği
        dev, gw, ipv4 = _fallback_default_route()
        selected_dev = dev
        snap.gateway = gw
        snap.ipv4_address = ipv4
        if dev:
            selected_state = "connected"
            selected_type = "wifi" if dev.startswith(("wl", "wlan")) else "ethernet"

    snap.interface = selected_dev
    snap.device_type = selected_type
    snap.state = selected_state
    snap.connection_name = selected_conn

    # 2. Cihaz ayrıntıları: IP, Gateway, DHCP DNS, RFC 8908 Captive Portal URI
    if selected_dev:
        rc, dev_out, _ = run_cmd(["nmcli", "-t", "device", "show", selected_dev], timeout=3.0)
        if rc == 0 and dev_out:
            for line in dev_out.splitlines():
                parts = split_nmcli_terse(line)
                if len(parts) < 2:
                    continue
                key = parts[0]
                val = ":".join(parts[1:]).strip()
                if not val:
                    continue
                if key == "GENERAL.HWADDR" and not snap.mac_address:
                    snap.mac_address = val
                elif key == "GENERAL.CONNECTION" and not snap.connection_name:
                    snap.connection_name = val
                elif key.startswith("IP4.ADDRESS[") and not snap.ipv4_address:
                    snap.ipv4_address = val.split("/")[0]
                elif key == "IP4.GATEWAY" and val != "--":
                    snap.gateway = val
                elif key.startswith("IP4.DNS["):
                    if val not in snap.active_dns_servers:
                        snap.active_dns_servers.append(val)
                elif key.startswith("DHCP4.OPTION["):
                    # Örn: "domain_name_servers = 192.168.1.1 192.168.1.2"
                    if "domain_name_servers" in val and "=" in val:
                        dns_list = val.split("=", 1)[1].strip().split()
                        for ip in dns_list:
                            if ip not in snap.dhcp_dns_servers:
                                snap.dhcp_dns_servers.append(ip)
                    # RFC 8908 DHCP Option 114
                    elif "captive_portal" in val.lower() and "=" in val:
                        uri = val.split("=", 1)[1].strip().strip('"')
                        if uri.startswith(("http://", "https://")):
                            snap.dhcp_captive_portal_uri = uri

    # 3. NetworkManager profil ayarları: SSID, MAC rastgeleleştirme, ignore-auto-dns, IPv6
    if snap.connection_name and snap.connection_name != "--":
        fields = (
            "connection.uuid,"
            "802-11-wireless.ssid,"
            "802-11-wireless.cloned-mac-address,"
            "ipv4.ignore-auto-dns,"
            "ipv4.dns,"
            "ipv6.method"
        )
        rc, con_out, _ = run_cmd(
            ["nmcli", "-t", "-f", fields, "connection", "show", snap.connection_name],
            timeout=3.0,
        )
        if rc == 0 and con_out:
            for line in con_out.splitlines():
                parts = split_nmcli_terse(line)
                if len(parts) < 2:
                    continue
                key = parts[0]
                val = ":".join(parts[1:]).strip()
                if key == "connection.uuid":
                    snap.connection_uuid = val
                elif key == "802-11-wireless.ssid" and val and val != "--":
                    snap.ssid = val
                elif key == "802-11-wireless.cloned-mac-address":
                    snap.cloned_mac_setting = val
                elif key == "ipv4.ignore-auto-dns":
                    snap.ignore_auto_dns = val.lower() == "yes"
                elif key == "ipv4.dns" and val and val != "--":
                    for item in re.split(r"[\s,]+", val):
                        if item and item not in snap.static_dns_configured:
                            snap.static_dns_configured.append(item)
                elif key == "ipv6.method":
                    snap.ipv6_method = val

    if not snap.ssid and snap.device_type == "wifi" and snap.connection_name:
        snap.ssid = snap.connection_name

    # 4. systemd-resolved incelemesi
    snap.resolved = _inspect_resolved(snap.interface)

    # 5. İsteğe bağlı NetworkManager connectivity kontrolü
    if check_nm_connectivity:
        rc, conn_out, _ = run_cmd(["nmcli", "networking", "connectivity", "check"], timeout=4.0)
        if rc == 0 and conn_out:
            snap.nm_connectivity = conn_out.strip()
    else:
        rc, conn_out, _ = run_cmd(["nmcli", "networking", "connectivity"], timeout=2.0)
        if rc == 0 and conn_out:
            snap.nm_connectivity = conn_out.strip()

    return snap


def list_wifi_networks() -> list[dict[str, str]]:
    """Yakındaki Wi-Fi ağlarını listeler."""
    rc, out, _ = run_cmd(
        ["nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "device", "wifi", "list"],
        timeout=6.0,
    )
    if rc != 0 or not out:
        return []
    seen: set[str] = set()
    results: list[dict[str, str]] = []
    for line in out.splitlines():
        parts = split_nmcli_terse(line)
        if len(parts) < 4:
            continue
        in_use, ssid, signal, security = parts[0], parts[1], parts[2], parts[3]
        if not ssid or ssid in seen:
            continue
        seen.add(ssid)
        results.append(
            {
                "in_use": "*" if in_use.strip() == "*" else "",
                "ssid": ssid,
                "signal": signal,
                "security": security or "Açık",
            }
        )
    return results
