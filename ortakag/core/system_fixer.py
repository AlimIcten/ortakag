"""Güvenli ve geri alınabilir CachyOS / NetworkManager onarım motoru.

Yapılan her geçici bağlantı değişikliği `~/.config/ortakag/backup_state.json`
dosyasına kaydedilir; böylece kullanıcı tek tıkla eski ayarlarına dönebilir.
"""

from __future__ import annotations

import json
import shlex
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ortakag.core.network_info import NetworkSnapshot, run_cmd


CONFIG_DIR = Path.home() / ".config" / "ortakag"
BACKUP_FILE = CONFIG_DIR / "backup_state.json"
AUTOSTART_FILE = Path.home() / ".config" / "autostart" / "ortakag.desktop"
NM_CONNECTIVITY_TARGET = Path("/etc/NetworkManager/conf.d/20-ortakag-connectivity.conf")

NM_CONNECTIVITY_CONTENT = """# OrtakAg tarafindan olusturuldu - CachyOS/Arch Captive Portal tespiti
[connectivity]
uri=http://nmcheck.gnome.org/check_network_status.txt
response=NetworkManager is online
interval=300
"""


@dataclass(slots=True)
class ActionResult:
    ok: bool
    message: str
    changed_backup: bool = False


class SystemFixer:
    """NetworkManager ve sistem ağ ayarları için güvenli onarım sınıfı."""

    def __init__(self, backup_path: Path | None = None) -> None:
        self.backup_path = backup_path or BACKUP_FILE

    def _load_backup(self) -> dict:
        if not self.backup_path.exists():
            return {"connections": {}, "paused_vpns": []}
        try:
            data = json.loads(self.backup_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("connections", {})
                data.setdefault("paused_vpns", [])
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {"connections": {}, "paused_vpns": []}

    def _save_backup(self, data: dict) -> None:
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)
        self.backup_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def has_pending_backups(self) -> bool:
        data = self._load_backup()
        return bool(data.get("connections") or data.get("paused_vpns"))

    def backup_summary(self) -> str:
        data = self._load_backup()
        parts: list[str] = []
        conns = data.get("connections", {})
        if conns:
            parts.append(f"{len(conns)} bağlantı ayarı")
        vpns = data.get("paused_vpns", [])
        if vpns:
            parts.append(f"{len(vpns)} duraklatılmış VPN")
        return ", ".join(parts)

    @staticmethod
    def _conn_selector(conn_name: str, conn_uuid: str = "") -> list[str]:
        """`nmcli connection ...` komutları için güvenli `uuid`/`id` seçici döner."""
        cleaned_uuid = conn_uuid.strip()
        if cleaned_uuid and cleaned_uuid != "--":
            return ["uuid", cleaned_uuid]
        return ["id", conn_name]

    def _record_conn_original(
        self,
        conn_name: str,
        key: str,
        original_value: str,
        conn_uuid: str = "",
    ) -> None:
        data = self._load_backup()
        conns = data.setdefault("connections", {})
        entry = conns.setdefault(conn_name, {})
        changed = False
        cleaned_uuid = conn_uuid.strip()
        if cleaned_uuid and cleaned_uuid != "--":
            uuids = data.setdefault("connection_uuids", {})
            if uuids.get(conn_name) != cleaned_uuid:
                uuids[conn_name] = cleaned_uuid
                changed = True
        # İlk orijinal değeri koru, üzerine yazma; nmcli '--' değerini boş string'e çevir
        cleaned = "" if original_value.strip() == "--" else original_value
        if key not in entry:
            entry[key] = cleaned
            changed = True
        if changed:
            self._save_backup(data)

    def flush_dns_cache(self) -> ActionResult:
        """systemd-resolved / nscd DNS önbelleğini temizler."""
        if shutil.which("resolvectl"):
            rc, _out, err = run_cmd(["resolvectl", "flush-caches"], timeout=4.0)
            if rc == 0:
                return ActionResult(True, "DNS önbelleği temizlendi (resolvectl).")
            # Yetki gerekirse pkexec ile dene
            if shutil.which("pkexec"):
                rc2, _, err2 = run_cmd(["pkexec", "resolvectl", "flush-caches"], timeout=15.0)
                if rc2 == 0:
                    return ActionResult(True, "DNS önbelleği yönetici izniyle temizlendi.")
                return ActionResult(False, f"DNS temizleme başarısız: {err2 or err}")
            return ActionResult(False, f"DNS temizleme başarısız: {err}")
        return ActionResult(
            False,
            "systemd-resolved (resolvectl) kurulu değil; yerel DHCP-DNS proxy bunu zaten bypass eder.",
        )

    def enable_temp_dhcp_dns(self, snapshot: NetworkSnapshot) -> ActionResult:
        """Aktif bağlantıda geçici olarak yerel DHCP DNS'i etkinleştirir (DoT/DNSSEC kapatarak, yedekli).

        `/etc/systemd/resolved.conf` dosyasına dokunmadan yalnızca aktif NetworkManager
        profilinde `connection.dns-over-tls=0`, `connection.dnssec=0` ve `ipv4.dns-search=~.`
        uygular; böylece normal tarayıcı ve tüm masaüstü uygulamaları ağın DHCP DNS'i üzerinden
        internete çıkabilir.
        """
        conn = snapshot.connection_name
        if not conn:
            return ActionResult(False, "Aktif NetworkManager bağlantısı bulunamadı.")

        selector = self._conn_selector(conn, snapshot.connection_uuid)
        rc, _out, err = run_cmd(
            [
                "nmcli",
                "connection",
                "modify",
                *selector,
                "ipv4.ignore-auto-dns",
                "no",
                "ipv4.dns",
                "",
                "connection.dns-over-tls",
                "0",
                "connection.dnssec",
                "0",
                "ipv4.dns-search",
                "~.",
            ],
            timeout=5.0,
        )
        if rc != 0:
            return ActionResult(False, f"DNS ayarı değiştirilemedi: {err}")

        self._record_conn_original(
            conn,
            "ipv4.ignore-auto-dns",
            "yes" if snapshot.ignore_auto_dns else "no",
            conn_uuid=snapshot.connection_uuid,
        )
        self._record_conn_original(
            conn,
            "ipv4.dns",
            " ".join(snapshot.static_dns_configured),
            conn_uuid=snapshot.connection_uuid,
        )
        self._record_conn_original(
            conn,
            "connection.dns-over-tls",
            snapshot.dns_over_tls_setting or "-1",
            conn_uuid=snapshot.connection_uuid,
        )
        self._record_conn_original(
            conn,
            "connection.dnssec",
            snapshot.dnssec_setting or "-1",
            conn_uuid=snapshot.connection_uuid,
        )
        self._record_conn_original(
            conn,
            "ipv4.dns-search",
            " ".join(snapshot.ipv4_dns_search),
            conn_uuid=snapshot.connection_uuid,
        )

        # Önce bağlantıyı koparmadan (portal oturumunu düşürmeden) canlı uygula
        applied = False
        apply_err = ""
        if snapshot.interface:
            rc_reapply, _out_r, err_r = run_cmd(
                ["nmcli", "device", "reapply", snapshot.interface],
                timeout=8.0,
            )
            if rc_reapply == 0:
                applied = True
            else:
                apply_err = err_r

        if not applied:
            rc2, _out2, err2 = run_cmd(["nmcli", "connection", "up", *selector], timeout=12.0)
            if rc2 != 0:
                return ActionResult(
                    False,
                    f"DNS güncellendi ancak bağlantı yenilenemedi: {err2 or apply_err}",
                    changed_backup=True,
                )

        # systemd-resolved önbelleğini ve eski TLS durumunu sıfırla (best-effort)
        if shutil.which("resolvectl"):
            run_cmd(["resolvectl", "flush-caches"], timeout=3.0)
            run_cmd(["resolvectl", "reset-server-features"], timeout=3.0)

        return ActionResult(
            True,
            f"'{conn}' için geçici DHCP DNS modu açıldı (DoT/DNSSEC bu ağda kapatıldı). "
            "Artık tüm uygulamalar internete çıkabilmeli; işiniz bitince 'Değişiklikleri Geri Al' ile eski ayarlara dönebilirsiniz.",
            changed_backup=True,
        )

    def pin_mac_permanent(self, snapshot: NetworkSnapshot) -> ActionResult:
        """Aktif Wi-Fi profilinde MAC adresini sabitler (oturum düşmesini önler)."""
        conn = snapshot.connection_name
        if not conn or snapshot.device_type != "wifi":
            return ActionResult(False, "Aktif bir Wi-Fi bağlantısı bulunamadı.")

        selector = self._conn_selector(conn, snapshot.connection_uuid)
        rc, _out, err = run_cmd(
            [
                "nmcli",
                "connection",
                "modify",
                *selector,
                "802-11-wireless.cloned-mac-address",
                "permanent",
            ],
            timeout=5.0,
        )
        if rc != 0:
            return ActionResult(False, f"MAC ayarı değiştirilemedi: {err}")

        self._record_conn_original(
            conn,
            "802-11-wireless.cloned-mac-address",
            snapshot.cloned_mac_setting or "",
            conn_uuid=snapshot.connection_uuid,
        )

        run_cmd(["nmcli", "connection", "down", *selector], timeout=8.0)
        rc2, _out2, err2 = run_cmd(["nmcli", "connection", "up", *selector], timeout=12.0)
        if rc2 != 0:
            return ActionResult(
                False,
                f"MAC kalıcı yapıldı ancak yeniden bağlanırken hata oluştu: {err2}",
                changed_backup=True,
            )
        return ActionResult(
            True,
            f"'{conn}' ağında MAC adresi sabitlendi (permanent) ve yeniden bağlanıldı.",
            changed_backup=True,
        )

    def disable_ipv6_temp(self, snapshot: NetworkSnapshot) -> ActionResult:
        """Aktif bağlantıda IPv6'yı geçici olarak devre dışı bırakır."""
        conn = snapshot.connection_name
        if not conn:
            return ActionResult(False, "Aktif bağlantı bulunamadı.")

        selector = self._conn_selector(conn, snapshot.connection_uuid)
        rc, _out, err = run_cmd(
            ["nmcli", "connection", "modify", *selector, "ipv6.method", "disabled"],
            timeout=5.0,
        )
        if rc != 0:
            return ActionResult(False, f"IPv6 kapatılamadı: {err}")

        self._record_conn_original(
            conn,
            "ipv6.method",
            snapshot.ipv6_method or "auto",
            conn_uuid=snapshot.connection_uuid,
        )

        rc2, _out2, err2 = run_cmd(["nmcli", "connection", "up", *selector], timeout=12.0)
        if rc2 != 0:
            return ActionResult(
                False,
                f"IPv6 kapatıldı ancak bağlantı yenilenemedi: {err2}",
                changed_backup=True,
            )
        return ActionResult(
            True,
            f"'{conn}' için IPv6 geçici olarak kapatıldı.",
            changed_backup=True,
        )

    def pause_nm_vpns(self, snapshot: NetworkSnapshot) -> ActionResult:
        """Aktif NetworkManager VPN bağlantılarını geçici olarak duraklatır."""
        nm_vpns = [v for v in snapshot.active_vpns if v.can_pause_via_nm]
        if not nm_vpns:
            return ActionResult(
                False,
                "NetworkManager üzerinden duraklatılabilecek aktif VPN bulunamadı "
                "(üçüncü parti VPN istemcinizi manuel duraklatın).",
            )

        data = self._load_backup()
        paused = data.setdefault("paused_vpns", [])
        stopped: list[str] = []
        errors: list[str] = []

        for vpn in nm_vpns:
            rc, _out, err = run_cmd(["nmcli", "connection", "down", "id", vpn.name], timeout=8.0)
            if rc == 0:
                stopped.append(vpn.name)
                if vpn.name not in paused:
                    paused.append(vpn.name)
            else:
                errors.append(f"{vpn.name}: {err}")

        self._save_backup(data)
        if stopped:
            return ActionResult(
                True,
                f"VPN geçici olarak duraklatıldı: {', '.join(stopped)}. "
                "Giriş yaptıktan sonra 'Geri Al' ile tekrar açabilirsiniz.",
                changed_backup=True,
            )
        return ActionResult(False, "VPN duraklatılamadı: " + "; ".join(errors))

    def renew_dhcp_connection(self, snapshot: NetworkSnapshot) -> ActionResult:
        """Aktif bağlantıyı kapatıp yeniden açarak DHCP kiralamasını yeniler."""
        conn = snapshot.connection_name
        if not conn:
            return ActionResult(False, "Yenilenecek aktif bağlantı bulunamadı.")

        selector = self._conn_selector(conn, snapshot.connection_uuid)
        run_cmd(["nmcli", "connection", "down", *selector], timeout=8.0)
        rc, _out, err = run_cmd(["nmcli", "connection", "up", *selector], timeout=15.0)
        if rc != 0:
            return ActionResult(False, f"Bağlantı yenilenemedi: {err}")
        return ActionResult(True, f"'{conn}' bağlantısı ve DHCP kiralaması yenilendi.")

    def install_nm_connectivity_conf(self) -> ActionResult:
        """CachyOS/Arch için `/etc/NetworkManager/conf.d/20-ortakag-connectivity.conf` kurar."""
        if not shutil.which("pkexec"):
            return ActionResult(
                False,
                "pkexec bulunamadı. Lütfen `packaging/20-ortakag-connectivity.conf` dosyasını "
                "elle `/etc/NetworkManager/conf.d/` içine kopyalayın.",
            )

        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", suffix=".conf", delete=False
            ) as tmp:
                tmp.write(NM_CONNECTIVITY_CONTENT)
                tmp_path = Path(tmp.name)
        except OSError as exc:
            return ActionResult(False, f"Geçici dosya oluşturulamadı: {exc}")

        try:
            cmd_str = (
                f"install -Dm644 {shlex.quote(str(tmp_path))} "
                f"{shlex.quote(str(NM_CONNECTIVITY_TARGET))} && "
                "nmcli general reload conf"
            )
            rc, _out, err = run_cmd(["pkexec", "sh", "-c", cmd_str], timeout=30.0)
            if rc != 0:
                return ActionResult(
                    False,
                    f"Yapılandırma kurulamadı (yetki reddedilmiş olabilir): {err}",
                )
            return ActionResult(
                True,
                "NetworkManager captive portal kontrol yapılandırması kuruldu ve yeniden yüklendi.",
            )
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def restore_all_backups(self) -> ActionResult:
        """Geçici olarak değiştirilen tüm ağ ayarlarını ve duraklatılan VPN'leri geri yükler."""
        data = self._load_backup()
        conns: dict[str, dict[str, str]] = data.get("connections", {})
        conn_uuids: dict[str, str] = data.get("connection_uuids", {})
        vpns: list[str] = data.get("paused_vpns", [])

        if not conns and not vpns:
            return ActionResult(True, "Geri alınacak kayıtlı bir değişiklik yok.")

        restored_items: list[str] = []
        errors: list[str] = []

        for conn_name, props in list(conns.items()):
            if not props:
                conns.pop(conn_name, None)
                conn_uuids.pop(conn_name, None)
                continue
            selector = self._conn_selector(conn_name, conn_uuids.get(conn_name, ""))
            cmd = ["nmcli", "connection", "modify", *selector]
            for key, val in props.items():
                cmd.extend([key, val])
            rc, _out, err = run_cmd(cmd, timeout=6.0)
            if rc == 0:
                run_cmd(["nmcli", "connection", "up", *selector], timeout=12.0)
                restored_items.append(conn_name)
                conns.pop(conn_name, None)
                conn_uuids.pop(conn_name, None)
            else:
                errors.append(f"{conn_name}: {err}")

        remaining_vpns: list[str] = []
        for vpn_name in vpns:
            rc, _out, err = run_cmd(["nmcli", "connection", "up", "id", vpn_name], timeout=12.0)
            if rc == 0:
                restored_items.append(f"VPN:{vpn_name}")
            else:
                remaining_vpns.append(vpn_name)
                errors.append(f"VPN {vpn_name}: {err}")

        data["connections"] = conns
        if conn_uuids:
            data["connection_uuids"] = conn_uuids
        else:
            data.pop("connection_uuids", None)
        data["paused_vpns"] = remaining_vpns
        self._save_backup(data)

        if restored_items and shutil.which("resolvectl"):
            run_cmd(["resolvectl", "flush-caches"], timeout=3.0)
            run_cmd(["resolvectl", "reset-server-features"], timeout=3.0)

        if errors:
            return ActionResult(
                False,
                f"Kısmen geri alındı ({', '.join(restored_items)}). Hatalar: {'; '.join(errors)}",
                changed_backup=True,
            )
        return ActionResult(
            True,
            f"Tüm geçici değişiklikler geri alındı: {', '.join(restored_items)}.",
            changed_backup=True,
        )


def is_autostart_enabled() -> bool:
    return AUTOSTART_FILE.exists()


def resolve_autostart_exec() -> str:
    """KDE oturum başlangıcı için tam çalıştırılabilir komut yolunu bulur."""
    found = shutil.which("ortakag")
    if found:
        return f"{shlex.quote(found)} --tray"
    local_bin = Path.home() / ".local" / "bin" / "ortakag"
    if local_bin.exists():
        return f"{shlex.quote(str(local_bin))} --tray"
    return f"{shlex.quote(sys.executable)} -m ortakag --tray"


def set_autostart_enabled(enabled: bool, exec_cmd: str | None = None) -> ActionResult:
    """KDE Plasma oturum başlangıcında arka planda başlatma ayarını yönetir."""
    if not enabled:
        try:
            AUTOSTART_FILE.unlink(missing_ok=True)
            return ActionResult(True, "Sistem başlangıcında otomatik başlatma kapatıldı.")
        except OSError as exc:
            return ActionResult(False, f"Autostart dosyası silinemedi: {exc}")

    resolved_exec = exec_cmd or resolve_autostart_exec()
    desktop_entry = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=OrtakAğ\n"
        "Comment=Halka açık Wi-Fi ve Captive Portal Yardımcısı\n"
        f"Exec={resolved_exec}\n"
        "Icon=ortakag\n"
        "Terminal=false\n"
        "Categories=Network;System;\n"
        "X-KDE-autostart-after=panel\n"
    )
    try:
        AUTOSTART_FILE.parent.mkdir(parents=True, exist_ok=True)
        AUTOSTART_FILE.write_text(desktop_entry, encoding="utf-8")
        return ActionResult(True, "Sistem başlangıcında otomatik başlatma etkinleştirildi.")
    except OSError as exc:
        return ActionResult(False, f"Autostart dosyası yazılamadı: {exc}")
