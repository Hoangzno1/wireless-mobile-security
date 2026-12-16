"""Bộ quét mạng WiFi trực tiếp trên Windows (netsh) và bộ kịch bản mô phỏng.

Chức năng chính:
1. Thực thi lệnh `netsh wlan show networks mode=bssid` để thu thập danh sách Access Point.
2. Phân tích cú pháp (parse) đầu ra văn bản thành danh sách đối tượng `WiFiNetwork`.
3. Cung cấp các kịch bản mô phỏng đa dạng (bao gồm Evil Twin) để kiểm thử và demo.
"""

from __future__ import annotations

import platform
import re
import subprocess
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

from config.security_rules import (
    normalize_auth,
    normalize_encryption,
    normalize_pmf,
    normalize_wps,
)


@dataclass
class WiFiNetwork:
    """Thông tin chuẩn hóa của một Access Point (một BSSID cụ thể)."""

    ssid: str
    bssid: str
    authentication: str
    encryption: str
    signal_percent: int
    rssi_dbm: int
    radio_type: str = "Unknown"
    band: str = "Unknown"
    channel: int = 0
    pmf_status: str = "Unknown"
    wps_status: str = "Unknown"
    source: str = "live_netsh"
    wps_advertised: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def signal_percent_to_dbm(signal_percent: int) -> int:
    """Quy đổi phần trăm tín hiệu Windows (0–100%) sang xấp xỉ RSSI (dBm)."""
    pct = max(0, min(100, int(signal_percent)))
    if pct <= 0:
        return -100
    if pct >= 100:
        return -50
    return int(round((pct / 2.0) - 100.0))


def infer_band_from_channel(channel: int) -> str:
    """Suy diễn băng tần (2.4 GHz / 5 GHz / 6 GHz) từ số kênh WiFi."""
    if 1 <= channel <= 14:
        return "2.4 GHz"
    if 32 <= channel <= 177:
        return "5 GHz"
    if channel > 177:
        return "6 GHz"
    return "Unknown"


def parse_netsh_output(raw_output: str) -> List[WiFiNetwork]:
    """Phân tích đầu ra từ lệnh `netsh wlan show networks mode=bssid`.

    Hỗ trợ nhiều BSSID trong cùng một SSID, SSID ẩn và sai khác định dạng khoảng trắng.
    """
    networks: List[WiFiNetwork] = []
    if not raw_output:
        return networks

    current_ssid: Optional[str] = None
    current_auth: str = "Unknown"
    current_enc: str = "Unknown"
    current_bssid_data: Optional[Dict[str, Any]] = None

    def flush_bssid() -> None:
        nonlocal current_bssid_data
        if current_ssid is None or current_bssid_data is None:
            return
        auth_norm = normalize_auth(current_auth)
        enc_norm = normalize_encryption(current_enc)

        sig_pct = int(current_bssid_data.get("signal_percent", 0))
        ch = int(current_bssid_data.get("channel", 0))
        band = current_bssid_data.get("band") or infer_band_from_channel(ch)

        networks.append(
            WiFiNetwork(
                ssid=current_ssid,
                bssid=current_bssid_data.get("bssid", "00:00:00:00:00:00"),
                authentication=auth_norm,
                encryption=enc_norm,
                signal_percent=sig_pct,
                rssi_dbm=signal_percent_to_dbm(sig_pct),
                radio_type=current_bssid_data.get("radio_type", "Unknown"),
                band=band,
                channel=ch,
                source="live_netsh",
            )
        )
        current_bssid_data = None

    ssid_re = re.compile(r"^SSID\s+\d+\s*:\s*(.*)$", re.IGNORECASE)
    bssid_re = re.compile(r"^BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})\s*$", re.IGNORECASE)
    auth_re = re.compile(r"^(?:Authentication|Xác thực)\s*:\s*(.+)$", re.IGNORECASE)
    enc_re = re.compile(r"^(?:Encryption|Mã hóa)\s*:\s*(.+)$", re.IGNORECASE)
    signal_re = re.compile(r"^(?:Signal|Tín hiệu)\s*:\s*(\d+)\s*%", re.IGNORECASE)
    radio_re = re.compile(r"^(?:Radio type|Loại radio)\s*:\s*(.+)$", re.IGNORECASE)
    band_re = re.compile(r"^(?:Band|Băng tần)\s*:\s*(.+)$", re.IGNORECASE)
    channel_re = re.compile(r"^(?:Channel|Kênh)\s*:\s*(\d+)", re.IGNORECASE)

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        m_ssid = ssid_re.match(line)
        if m_ssid:
            flush_bssid()
            name = m_ssid.group(1).strip()
            current_ssid = name if name else "<Hidden SSID>"
            current_auth = "Unknown"
            current_enc = "Unknown"
            continue

        m_auth = auth_re.match(line)
        if m_auth and current_ssid is not None:
            current_auth = m_auth.group(1).strip()
            continue

        m_enc = enc_re.match(line)
        if m_enc and current_ssid is not None:
            current_enc = m_enc.group(1).strip()
            continue

        m_bssid = bssid_re.match(line)
        if m_bssid and current_ssid is not None:
            flush_bssid()
            current_bssid_data = {
                "bssid": m_bssid.group(1).lower(),
                "signal_percent": 0,
                "radio_type": "Unknown",
                "band": "",
                "channel": 0,
            }
            continue

        if current_bssid_data is not None:
            m_sig = signal_re.match(line)
            if m_sig:
                current_bssid_data["signal_percent"] = int(m_sig.group(1))
                continue

            m_radio = radio_re.match(line)
            if m_radio:
                current_bssid_data["radio_type"] = m_radio.group(1).strip()
                continue

            m_band = band_re.match(line)
            if m_band:
                current_bssid_data["band"] = m_band.group(1).strip()
                continue

            m_ch = channel_re.match(line)
            if m_ch:
                current_bssid_data["channel"] = int(m_ch.group(1))
                continue

    flush_bssid()
    return networks


def scan_wifi_windows_with_status(timeout: int = 10) -> Tuple[List[WiFiNetwork], Optional[str], Optional[str]]:
    """Return networks, a read error and a separate Windows refresh warning."""
    from core.windows_refresh import refresh_wifi_windows
    from core.windows_bss import read_security

    warning = refresh_wifi_windows()
    networks, error = _read_windows_networks(timeout)
    if networks:
        records, bss_warning = read_security()
        for ap in networks:
            info = records.get(ap.bssid.lower())
            if info:
                ap.pmf_status, ap.wps_status, ap.wps_advertised = info
        if bss_warning:
            warning = " ".join(filter(None, (warning, bss_warning)))
    return networks, error, warning


def scan_wifi_windows(timeout: int = 10) -> Tuple[List[WiFiNetwork], Optional[str]]:
    """Request a fresh scan while preserving the original two-value API."""
    import warnings

    networks, error, warning = scan_wifi_windows_with_status(timeout)
    if warning and not error:
        warnings.warn(warning + " Danh sách có thể chưa cập nhật.", RuntimeWarning, stacklevel=2)
    return networks, error


def _read_windows_networks(timeout: int = 10) -> Tuple[List[WiFiNetwork], Optional[str]]:
    """Quét WiFi trực tiếp trên Windows bằng `netsh wlan show networks mode=bssid`.

    Returns:
        Tuple[List[WiFiNetwork], Optional[str]]:
            - Danh sách các Access Point quét được.
            - Thông báo lỗi (None nếu thành công).
    """
    if platform.system().lower() != "windows":
        return [], "Chức năng quét trực tiếp qua `netsh` chỉ hỗ trợ hệ điều hành Windows."

    try:
        completed = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return [], "Không tìm thấy lệnh `netsh` trên hệ thống."
    except subprocess.TimeoutExpired:
        return [], f"Quá thời gian chờ ({timeout}s) khi thực thi lệnh quét WiFi."
    except Exception as exc:
        return [], f"Lỗi khi quét WiFi: {exc}"

    output = completed.stdout or ""
    stderr = (completed.stderr or "").strip()

    if completed.returncode != 0:
        detail = stderr or output.strip() or f"Mã lỗi {completed.returncode}"
        return [], f"Không thể quét WiFi (kiểm tra card WiFi / quyền Location trên Windows): {detail}"

    networks = parse_netsh_output(output)
    if not networks:
        hint = (
            "Không tìm thấy mạng WiFi nào. Hãy đảm bảo card WiFi đang bật và "
            "Windows đã cấp quyền Location (Cài đặt > Privacy & security > Location)."
        )
        return [], hint

    return networks, None


# ---------------------------------------------------------------------------
# Bộ kịch bản mô phỏng để kiểm thử & demo
# ---------------------------------------------------------------------------
SIMULATED_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "mixed_campus": {
        "name": "Kịch bản hỗn hợp (Trường học / Quán cà phê + Evil Twin)",
        "description": (
            "Bao gồm mạng doanh nghiệp WPA3 an toàn, mạng gia đình bật WPS, mạng cũ WEP/TKIP, "
            "WiFi công cộng Open và một Access Point giả mạo Evil Twin trùng tên `Campus_WiFi`."
        ),
        "networks": [
            {
                "ssid": "Campus_WiFi",
                "bssid": "a4:2b:8c:10:21:01",
                "authentication": "WPA2-Enterprise",
                "encryption": "CCMP/AES",
                "signal_percent": 76,
                "radio_type": "802.11ax",
                "band": "5 GHz",
                "channel": 36,
                "pmf_status": "Required",
                "wps_status": "Disabled",
            },
            {
                # AP giả mạo Evil Twin: trùng SSID Campus_WiFi nhưng hạ cấp xuống Open & phát sóng rất mạnh
                "ssid": "Campus_WiFi",
                "bssid": "de:ad:be:ef:13:37",
                "authentication": "Open",
                "encryption": "None",
                "signal_percent": 96,
                "radio_type": "802.11n",
                "band": "2.4 GHz",
                "channel": 6,
                "pmf_status": "Disabled",
                "wps_status": "Disabled",
            },
            {
                "ssid": "Lab_Security_5G",
                "bssid": "b8:27:eb:44:55:66",
                "authentication": "WPA3-Personal",
                "encryption": "GCMP",
                "signal_percent": 82,
                "radio_type": "802.11ax",
                "band": "5 GHz",
                "channel": 149,
                "pmf_status": "Required",
                "wps_status": "Disabled",
            },
            {
                "ssid": "Home_Router_2.4G",
                "bssid": "c0:25:e9:88:11:22",
                "authentication": "WPA2-Personal",
                "encryption": "CCMP/AES",
                "signal_percent": 68,
                "radio_type": "802.11n",
                "band": "2.4 GHz",
                "channel": 1,
                "pmf_status": "Disabled",
                "wps_status": "Enabled",
            },
            {
                "ssid": "Old_Printer_AP",
                "bssid": "00:1a:2b:3c:4d:5e",
                "authentication": "WEP",
                "encryption": "WEP",
                "signal_percent": 45,
                "radio_type": "802.11g",
                "band": "2.4 GHz",
                "channel": 11,
                "pmf_status": "Disabled",
                "wps_status": "Enabled",
            },
            {
                "ssid": "Coffee_Free_Guest",
                "bssid": "f4:f2:6d:99:aa:bb",
                "authentication": "Open",
                "encryption": "None",
                "signal_percent": 62,
                "radio_type": "802.11ac",
                "band": "2.4 GHz",
                "channel": 6,
                "pmf_status": "Disabled",
                "wps_status": "Disabled",
            },
        ],
    },
    "evil_twin_attack": {
        "name": "Kịch bản tấn công Evil Twin đa mục tiêu",
        "description": (
            "Mô phỏng kẻ tấn công dựng đồng thời 2 Rogue AP hạ cấp bảo mật từ WPA3 -> Open "
            "và từ WPA2-AES -> WPA-TKIP để đánh cắp thông tin đăng nhập."
        ),
        "networks": [
            {
                "ssid": "Corp_Internal",
                "bssid": "10:da:43:aa:11:01",
                "authentication": "WPA3-Enterprise",
                "encryption": "GCMP-256",
                "signal_percent": 70,
                "radio_type": "802.11ax",
                "band": "5 GHz",
                "channel": 44,
                "pmf_status": "Required",
                "wps_status": "Disabled",
            },
            {
                "ssid": "Corp_Internal",
                "bssid": "12:34:56:78:9a:bc",
                "authentication": "Open",
                "encryption": "None",
                "signal_percent": 95,
                "radio_type": "802.11n",
                "band": "2.4 GHz",
                "channel": 1,
                "pmf_status": "Disabled",
                "wps_status": "Disabled",
            },
            {
                "ssid": "Library_Students",
                "bssid": "34:60:f9:22:33:44",
                "authentication": "WPA2-Personal",
                "encryption": "CCMP/AES",
                "signal_percent": 64,
                "radio_type": "802.11ac",
                "band": "5 GHz",
                "channel": 48,
                "pmf_status": "Capable",
                "wps_status": "Disabled",
            },
            {
                "ssid": "Library_Students",
                "bssid": "fe:dc:ba:98:76:54",
                "authentication": "WPA-Personal",
                "encryption": "TKIP",
                "signal_percent": 88,
                "radio_type": "802.11n",
                "band": "2.4 GHz",
                "channel": 11,
                "pmf_status": "Disabled",
                "wps_status": "Enabled",
            },
        ],
    },
    "secure_enterprise": {
        "name": "Kịch bản mạng doanh nghiệp an toàn chuẩn 802.11",
        "description": (
            "Tất cả các Access Point đều cấu hình WPA3 hoặc WPA2/WPA3, mã hóa GCMP/CCMP, "
            "bật 802.11w PMF và tắt WPS, không có dấu hiệu Evil Twin."
        ),
        "networks": [
            {
                "ssid": "Enterprise_Core_6E",
                "bssid": "70:3a:cb:01:02:03",
                "authentication": "WPA3-Enterprise",
                "encryption": "GCMP-256",
                "signal_percent": 90,
                "radio_type": "802.11ax",
                "band": "6 GHz",
                "channel": 195,
                "pmf_status": "Required",
                "wps_status": "Disabled",
            },
            {
                "ssid": "Enterprise_Core_6E",
                "bssid": "70:3a:cb:01:02:04",
                "authentication": "WPA3-Enterprise",
                "encryption": "GCMP-256",
                "signal_percent": 74,
                "radio_type": "802.11ax",
                "band": "5 GHz",
                "channel": 36,
                "pmf_status": "Required",
                "wps_status": "Disabled",
            },
            {
                "ssid": "Enterprise_Staff",
                "bssid": "70:3a:cb:01:02:05",
                "authentication": "WPA2/WPA3",
                "encryption": "CCMP/AES",
                "signal_percent": 80,
                "radio_type": "802.11ax",
                "band": "5 GHz",
                "channel": 40,
                "pmf_status": "Capable",
                "wps_status": "Disabled",
            },
        ],
    },
    "missing_data": {
        "name": "Thiếu dữ liệu bảo mật",
        "description": "Một AP thiếu thông tin xác thực và mã hóa. Không thể xếp hạng.",
        "networks": [{"ssid": "Lab-Unknown", "bssid": "02:00:00:00:00:01", "channel": 6}],
    },
}


def get_simulated_scenarios() -> Dict[str, str]:
    """Trả về ánh xạ `scenario_key -> tên hiển thị` của các kịch bản mô phỏng."""
    return {key: data["name"] for key, data in SIMULATED_SCENARIOS.items()}


def load_simulated_networks(scenario_key: str = "mixed_campus") -> List[WiFiNetwork]:
    """Tải danh sách Access Point theo kịch bản mô phỏng được chọn."""
    scenario = SIMULATED_SCENARIOS.get(scenario_key, SIMULATED_SCENARIOS["mixed_campus"])
    result: List[WiFiNetwork] = []
    for item in scenario["networks"]:
        auth_norm = normalize_auth(item.get("authentication"))
        enc_norm = normalize_encryption(item.get("encryption"))
        pmf_norm = normalize_pmf(item.get("pmf_status"))
        wps_norm = normalize_wps(item.get("wps_status"))
        sig_pct = int(item.get("signal_percent", 50))
        ch = int(item.get("channel", 0))

        result.append(
            WiFiNetwork(
                ssid=item["ssid"],
                bssid=item["bssid"].lower(),
                authentication=auth_norm,
                encryption=enc_norm,
                signal_percent=sig_pct,
                rssi_dbm=signal_percent_to_dbm(sig_pct),
                radio_type=item.get("radio_type", "802.11ac"),
                band=item.get("band") or infer_band_from_channel(ch),
                channel=ch,
                pmf_status=pmf_norm,
                wps_status=wps_norm,
                source="simulation",
            )
        )
    return result
