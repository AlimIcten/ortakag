"""Ortak ağ / Captive Portal sorun analizi ve öneri motoru.

CachyOS / Arch Linux üzerinde captive portal sayfalarının açılmasını engelleyen
yaygın nedenleri (özel DNS, DNSSEC/DoT, aktif VPN, MAC rastgeleleştirme, IPv6,
NetworkManager connectivity ayarı vb.) otomatik tespit eder.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass

from ortakag.core.network_info import PUBLIC_DNS_IPS, NetworkSnapshot
from ortakag.core.portal_detector import ConnectivityStatus, PortalDetectionResult


class Severity(enum.Enum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"
    OK = "ok"


@dataclass(slots=True)
class DiagnosticIssue:
    code: str
    severity: Severity
    title: str
    description: str
    fix_id: str = ""
    fix_label: str = ""


def analyze_network(
    snapshot: NetworkSnapshot,
    portal_result: PortalDetectionResult,
) -> list[DiagnosticIssue]:
    """Ağ durumunu analiz eder ve öncelik sırasına göre bulguları döner."""
    issues: list[DiagnosticIssue] = []

    if not snapshot.is_connected_to_network:
        issues.append(
            DiagnosticIssue(
                code="NO_NETWORK",
                severity=Severity.CRITICAL,
                title="Aktif ağ bağlantısı yok",
                description=(
                    "Önce KDE Plasma ağ yöneticisinden veya OrtakAğ üzerinden "
                    "halka açık Wi-Fi ağına bağlanın."
                ),
            )
        )
        return issues

    # 1. Captive Portal durumu
    if portal_result.status == ConnectivityStatus.PORTAL_REQUIRED:
        issues.append(
            DiagnosticIssue(
                code="PORTAL_REQUIRED",
                severity=Severity.WARNING,
                title="Captive portal girişi gerekiyor",
                description=(
                    f"{portal_result.reason} "
                    f"Tespit edilen adres: {portal_result.portal_url or 'Otomatik algılandı'}"
                ),
                fix_id="open_portal",
                fix_label="Giriş Sayfasını Aç",
            )
        )
    elif portal_result.status == ConnectivityStatus.ONLINE:
        if portal_result.system_dns_ok is False:
            err_detail = (
                f" ({portal_result.system_dns_error})" if portal_result.system_dns_error else ""
            )
            issues.append(
                DiagnosticIssue(
                    code="SYSTEM_DNS_BROKEN",
                    severity=Severity.CRITICAL,
                    title="İnternet sadece OrtakAğ tarayıcısında çalışıyor — sistem DNS engelli",
                    description=(
                        "Captive portal girişi tamamlandı ve Wi-Fi DHCP DNS çalışıyor; ancak "
                        f"sistem DNS çözümlemesi başarısız oldu{err_detail}. "
                        "Bu nedenle normal tarayıcınız ve diğer uygulamalar (ör. Antigravity, "
                        "terminal) internete çıkamıyor. Bu ağ için DNS-over-TLS/özel DNS'i "
                        "geçici olarak kapatıp yerel DHCP DNS'e geçerek tüm uygulamaları düzeltebilirsiniz."
                    ),
                    fix_id="enable_temp_dhcp_dns" if snapshot.connection_name else "",
                    fix_label="Sistem DNS'ini Bu Ağ İçin Düzelt" if snapshot.connection_name else "",
                )
            )
        else:
            issues.append(
                DiagnosticIssue(
                    code="ONLINE_OK",
                    severity=Severity.OK,
                    title="İnternet bağlantısı aktif",
                    description="Çoklu bağlantı kontrolleri başarılı; ağa tam erişiminiz var.",
                )
            )
    else:
        issues.append(
            DiagnosticIssue(
                code="LIMITED_CONN",
                severity=Severity.CRITICAL,
                title="Ağa bağlı ancak internet erişimi doğrulanamadı",
                description=portal_result.reason,
                fix_id="renew_dhcp",
                fix_label="Bağlantıyı Yenile",
            )
        )

    # 2. Aktif VPN / Kill-Switch kontrolü
    if snapshot.active_vpns:
        vpn_names = ", ".join(v.name for v in snapshot.active_vpns)
        has_nm_vpn = any(v.can_pause_via_nm for v in snapshot.active_vpns)
        issues.append(
            DiagnosticIssue(
                code="VPN_ACTIVE",
                severity=(
                    Severity.CRITICAL
                    if portal_result.status != ConnectivityStatus.ONLINE
                    else Severity.INFO
                ),
                title=f"Aktif VPN tespit edildi: {vpn_names}",
                description=(
                    "VPN veya Kill-Switch etkin olduğunda yerel ağ geçidine ve "
                    "captive portal giriş sayfasına erişim engellenebilir. "
                    "Giriş yaparken VPN'i geçici olarak duraklatmanız önerilir."
                ),
                fix_id="pause_nm_vpns" if has_nm_vpn else "",
                fix_label="NM VPN'leri Geçici Duraklat" if has_nm_vpn else "",
            )
        )

    # 3. Statik / Harici DNS, sistem geneli public DNS veya ignore-auto-dns kontrolü
    uses_public_dns = any(ip in PUBLIC_DNS_IPS for ip in snapshot.active_dns_servers)
    system_public_dns = [
        ip
        for ip in dict.fromkeys(snapshot.resolved.current_dns + snapshot.system_resolv_dns)
        if ip in PUBLIC_DNS_IPS
    ]
    if snapshot.ignore_auto_dns or (snapshot.static_dns_configured and uses_public_dns):
        dns_txt = ", ".join(snapshot.active_dns_servers or snapshot.static_dns_configured)
        issues.append(
            DiagnosticIssue(
                code="CUSTOM_DNS_OVERRIDE",
                severity=Severity.WARNING,
                title=f"Özel DNS ayarlı ({dns_txt}) — DHCP DNS devre dışı olabilir",
                description=(
                    "Halka açık Wi-Fi portalları kendi yerel DNS sunucuları üzerinden yönlendirme yapar. "
                    "OrtakAğ'ın gömülü tarayıcısı bunu otomatik aşar; ancak sistem genelinde de "
                    "sorun yaşıyorsanız bu bağlantı için geçici DHCP DNS modunu açabilirsiniz."
                ),
                fix_id="enable_temp_dhcp_dns",
                fix_label="Geçici DHCP DNS Modunu Aç",
            )
        )
    elif system_public_dns and "~." not in snapshot.ipv4_dns_search:
        dns_txt = ", ".join(system_public_dns)
        issues.append(
            DiagnosticIssue(
                code="CUSTOM_DNS_OVERRIDE",
                severity=Severity.WARNING,
                title=f"Sistem genelinde harici DNS etkin ({dns_txt})",
                description=(
                    "systemd-resolved veya /etc/resolv.conf üzerinde kamusal DNS sunucusu tanımlı. "
                    "Ortak ağlar harici DNS'i engellediğinde normal tarayıcı ve diğer uygulamalar "
                    "internete çıkamayabilir. Bu Wi-Fi bağlantısı için yerel DHCP DNS yönlendirmesini "
                    "açabilirsiniz (/etc/systemd/resolved.conf değiştirilmez)."
                ),
                fix_id=(
                    "enable_temp_dhcp_dns"
                    if snapshot.connection_name
                    else ("flush_dns" if snapshot.resolved.active else "")
                ),
                fix_label=(
                    "Bu Ağda DHCP DNS'e Geç"
                    if snapshot.connection_name
                    else ("DNS Önbelleğini Temizle" if snapshot.resolved.active else "")
                ),
            )
        )

    # 4. systemd-resolved DNSSEC / DNSOverTLS kontrolü
    if snapshot.resolved.active:
        dnssec_val = snapshot.resolved.dnssec.lower()
        dot_val = snapshot.resolved.dns_over_tls.lower()
        dnssec_strict = dnssec_val in ("yes", "true", "strict") or dnssec_val.startswith("yes/")
        dot_strict = dot_val in ("yes", "true", "strict")
        if dnssec_strict or dot_strict:
            flags = []
            if dnssec_strict:
                flags.append(f"DNSSEC={snapshot.resolved.dnssec}")
            if dot_strict:
                flags.append(f"DNSOverTLS={snapshot.resolved.dns_over_tls}")
            issues.append(
                DiagnosticIssue(
                    code="RESOLVED_STRICT_DNS",
                    severity=Severity.WARNING,
                    title=f"systemd-resolved katı güvenlik modu etkin ({', '.join(flags)})",
                    description=(
                        "Ortak Wi-Fi yönlendiricileri DNS-over-TLS (port 853) desteklemez ve çoğu "
                        "belediye/kafe/kampüs ağı port 853'ü engeller. Bu mod açıkken portal geçilse "
                        "bile normal tarayıcı ve diğer uygulamalar DNS çözümleyemez. "
                        "Bu Wi-Fi profili için geçici olarak kapatabilirsiniz."
                    ),
                    fix_id="enable_temp_dhcp_dns" if snapshot.connection_name else "flush_dns",
                    fix_label=(
                        "Bu Ağda DoT/DNSSEC Kapat (DHCP DNS)"
                        if snapshot.connection_name
                        else "DNS Önbelleğini Temizle"
                    ),
                )
            )

    # 5. MAC Adresi Rastgeleleştirme (oturum kopmasının en sık nedeni)
    mac_mode = snapshot.cloned_mac_setting.lower()
    if snapshot.device_type == "wifi" and mac_mode == "random":
        issues.append(
            DiagnosticIssue(
                code="MAC_RANDOMIZED",
                severity=Severity.WARNING,
                title="Bu Wi-Fi ağında rastgele MAC adresi etkin",
                description=(
                    "Otel, kafe, üniversite ve KYK ağları oturumu MAC adresinize bağlar. "
                    "MAC rastgeleleştirme açıkken yeniden bağlandığınızda giriş ekranı sürekli "
                    "tekrar sorulabilir veya bağlantı kopabilir."
                ),
                fix_id="pin_mac_permanent",
                fix_label="Bu Ağda MAC Sabitle",
            )
        )

    # 6. IPv6 çakışma riski (sadece bağlantı sorunluysa uyar)
    if (
        portal_result.status != ConnectivityStatus.ONLINE
        and snapshot.ipv6_method.lower() in ("auto", "dhcp", "")
        and snapshot.connection_name
    ):
        issues.append(
            DiagnosticIssue(
                code="IPV6_MAY_INTERFERE",
                severity=Severity.INFO,
                title="IPv6 etkin (bazı ortak ağ portalları yalnızca IPv4 destekler)",
                description=(
                    "Portal sayfası yüklenirken zaman aşımı yaşanıyorsa bu Wi-Fi profili için "
                    "IPv6'yı geçici olarak devre dışı bırakmak sorunu çözebilir."
                ),
                fix_id="disable_ipv6_temp",
                fix_label="Bu Ağda IPv6'yı Kapat",
            )
        )

    # 7. Güvenlik duvarı bilgisi (bağlantı sınırlıysa)
    if portal_result.status == ConnectivityStatus.LIMITED_OR_DNS_ERROR and (
        snapshot.firewall.ufw_active or snapshot.firewall.firewalld_active
    ):
        issues.append(
            DiagnosticIssue(
                code="FIREWALL_ACTIVE",
                severity=Severity.INFO,
                title=f"Güvenlik duvarı aktif ({snapshot.firewall.summary})",
                description=(
                    "Giden trafik veya DHCP/DNS (53, 67, 68, 80, 443) kuralları sıkıysa "
                    "portal bağlantısı engelleniyor olabilir."
                ),
            )
        )

    # 8. CachyOS / Arch NetworkManager connectivity ayarı eksikse bilgi ver
    if not snapshot.nm_connectivity_conf_present:
        issues.append(
            DiagnosticIssue(
                code="NM_CONNECTIVITY_MISSING",
                severity=Severity.INFO,
                title="NetworkManager captive portal kontrol yapılandırması yok",
                description=(
                    "CachyOS/Arch kurulumlarında `/etc/NetworkManager/conf.d/` altında bağlantı "
                    "kontrol dosyası yoksa KDE Plasma captive portal bildirimini tetiklemeyebilir."
                ),
                fix_id="install_nm_connectivity",
                fix_label="NM Portal Desteğini Kur",
            )
        )

    # Önem derecesine göre sırala
    order = {
        Severity.CRITICAL: 0,
        Severity.WARNING: 1,
        Severity.INFO: 2,
        Severity.OK: 3,
    }
    issues.sort(key=lambda x: order[x.severity])
    return issues
