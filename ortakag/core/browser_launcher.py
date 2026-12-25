"""Harici temiz profilli tarayıcı başlatıcı.

Qt6 WebEngine kurulu değilse veya kullanıcı kendi tarayıcısını tercih ediyorsa,
mevcut tarayıcı profiline dokunmadan DoH ve HTTPS-Only kapalı, yerel DHCP-DNS
proxy'ye bağlı geçici bir tarayıcı oturumu başlatır.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

from ortakag.core.url_utils import sanitize_portal_url


CHROMIUM_CANDIDATES = [
    "chromium",
    "brave",
    "brave-browser",
    "google-chrome-stable",
    "google-chrome",
    "vivaldi-stable",
    "vivaldi",
    "microsoft-edge-stable",
]

FIREFOX_CANDIDATES = [
    "cachy-browser",
    "firefox",
    "librewolf",
    "waterfox",
]


def detect_available_external_browser() -> tuple[str, str] | None:
    """Sistemde kurulu uygun harici tarayıcıyı (tur, komut) olarak döner."""
    for cmd in CHROMIUM_CANDIDATES:
        path = shutil.which(cmd)
        if path:
            return ("chromium", path)
    for cmd in FIREFOX_CANDIDATES:
        path = shutil.which(cmd)
        if path:
            return ("firefox", path)
    xdg = shutil.which("xdg-open")
    if xdg:
        return ("xdg", xdg)
    return None


def _schedule_profile_cleanup(proc: subprocess.Popen | None, profile_dir: str | Path) -> None:
    """Harici tarayıcı kapandığında geçici profil dizinini arka planda temizler."""
    if proc is None:
        return

    def _wait_and_remove() -> None:
        try:
            proc.wait()
        except Exception:
            pass
        shutil.rmtree(profile_dir, ignore_errors=True)

    threading.Thread(
        target=_wait_and_remove,
        name="ortakag-profile-cleanup",
        daemon=True,
    ).start()


def launch_clean_external_browser(
    url: str,
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 0,
    ignore_cert_errors: bool = False,
) -> tuple[bool, str]:
    """Geçici temiz profille harici tarayıcıda captive portal URL'sini açar."""
    safe_url = sanitize_portal_url(url)
    if not safe_url:
        return False, "Geçersiz veya güvenli olmayan portal URL'si reddedildi."

    found = detect_available_external_browser()
    if not found:
        return False, "Sistemde başlatılabilecek bir web tarayıcısı bulunamadı."

    kind, binary = found
    try:
        if kind == "chromium":
            profile_dir = tempfile.mkdtemp(prefix="ortakag-chromium-")
            args = [
                binary,
                f"--user-data-dir={profile_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-features=DnsOverHttps,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
                "--new-window",
            ]
            if proxy_port:
                args.append(f"--proxy-server=http://{proxy_host}:{proxy_port}")
            if ignore_cert_errors:
                args.append("--ignore-certificate-errors")
            args.extend(["--", safe_url])
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _schedule_profile_cleanup(proc, profile_dir)
            return True, f"Temiz profille başlatıldı: {Path(binary).name}"

        if kind == "firefox":
            profile_dir = Path(tempfile.mkdtemp(prefix="ortakag-firefox-"))
            prefs = [
                'user_pref("network.trr.mode", 5);',  # DoH devre dışı
                'user_pref("dom.security.https_only_mode", false);',
                'user_pref("dom.security.https_first", false);',
                'user_pref("browser.shell.checkDefaultBrowser", false);',
                'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);',
            ]
            if proxy_port:
                prefs.extend(
                    [
                        'user_pref("network.proxy.type", 1);',
                        f'user_pref("network.proxy.http", "{proxy_host}");',
                        f'user_pref("network.proxy.http_port", {proxy_port});',
                        f'user_pref("network.proxy.ssl", "{proxy_host}");',
                        f'user_pref("network.proxy.ssl_port", {proxy_port});',
                        'user_pref("network.proxy.share_proxy_settings", true);',
                        'user_pref("network.proxy.socks_remote_dns", true);',
                    ]
                )
            (profile_dir / "user.js").write_text("\n".join(prefs) + "\n", encoding="utf-8")
            args = [
                binary,
                "--no-remote",
                "--new-instance",
                "--profile",
                str(profile_dir),
                "--",
                safe_url,
            ]
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _schedule_profile_cleanup(proc, profile_dir)
            return True, f"Temiz profille başlatıldı: {Path(binary).name}"

        # Son çare: xdg-open (`--` seçeneğini desteklemez; safe_url şema doğrulaması ile http(s):// başlar)
        subprocess.Popen([binary, safe_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, "Varsayılan tarayıcıda açıldı (xdg-open)."
    except OSError as exc:
        return False, f"Tarayıcı başlatılamadı: {exc}"
