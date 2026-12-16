"""Bộ quét mạng WiFi trực tiếp trên Windows (netsh) và bộ kịch bản mô phỏng.

Chức năng chính:
1. Thực thi lệnh `netsh wlan show networks mode=bssid` để thu thập danh sách Access Point.
2. Phân tích cú pháp (parse) đầu ra văn bản thành danh sách đối tượng `WiFiNetwork`.
3. Cung cấp các kịch bản mô phỏng đa dạng (bao gồm Evil Twin) để kiểm thử và demo.
"""

from __future__ import annotations

import json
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


def dbm_to_signal_percent(rssi_dbm: int) -> int:
    """Quy đổi RSSI thực tế (dBm, thường -100..-35) sang thang phần trăm 0–100%."""
    dbm = int(rssi_dbm)
    if dbm <= -100:
        return 0
    if dbm >= -50:
        return 100
    return max(0, min(100, int(round(2.0 * (dbm + 100.0)))))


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


# ---------------------------------------------------------------------------
# Quét trực tiếp trên macOS (SPAirPortDataType) & Cầu nối Beacon từ PCAP
# ---------------------------------------------------------------------------
_MACOS_SECURITY_MODE_MAP: Dict[str, Tuple[str, str]] = {
    "spairport_security_mode_none": ("Open", "None"),
    "none": ("Open", "None"),
    "spairport_security_mode_wep": ("WEP", "WEP"),
    "wep": ("WEP", "WEP"),
    "spairport_security_mode_wpa_personal": ("WPA-Personal", "TKIP"),
    "spairport_security_mode_wpa_enterprise": ("WPA-Enterprise", "TKIP"),
    "spairport_security_mode_wpa2_personal_mixed": ("WPA/WPA2-Personal", "TKIP/CCMP"),
    "spairport_security_mode_wpa_wpa2_personal": ("WPA/WPA2-Personal", "TKIP/CCMP"),
    "spairport_security_mode_wpa2_enterprise_mixed": ("WPA/WPA2-Enterprise", "TKIP/CCMP"),
    "spairport_security_mode_wpa2_personal": ("WPA2-Personal", "CCMP/AES"),
    "spairport_security_mode_wpa2_enterprise": ("WPA2-Enterprise", "CCMP/AES"),
    "spairport_security_mode_wpa3_transition": ("WPA2/WPA3-Transition", "CCMP/AES"),
    "spairport_security_mode_wpa3_personal": ("WPA3-Personal", "CCMP/AES"),
    "spairport_security_mode_wpa3_enterprise": ("WPA3-Enterprise", "GCMP-256"),
}


def _map_macos_security(raw_mode: Optional[str]) -> Tuple[str, str]:
    token = (raw_mode or "").strip().lower()
    if token in _MACOS_SECURITY_MODE_MAP:
        auth_raw, enc_raw = _MACOS_SECURITY_MODE_MAP[token]
        return normalize_auth(auth_raw), normalize_encryption(enc_raw)
    if "wpa3" in token and "wpa2" in token:
        return normalize_auth("WPA2/WPA3-Transition"), normalize_encryption("CCMP/AES")
    if "wpa3" in token and "enterprise" in token:
        return normalize_auth("WPA3-Enterprise"), normalize_encryption("GCMP-256")
    if "wpa3" in token:
        return normalize_auth("WPA3-Personal"), normalize_encryption("CCMP/AES")
    if "wpa2" in token and "mixed" in token:
        return normalize_auth("WPA/WPA2-Personal"), normalize_encryption("TKIP/CCMP")
    if "wpa2" in token and "enterprise" in token:
        return normalize_auth("WPA2-Enterprise"), normalize_encryption("CCMP/AES")
    if "wpa2" in token:
        return normalize_auth("WPA2-Personal"), normalize_encryption("CCMP/AES")
    if "wpa" in token:
        return normalize_auth("WPA-Personal"), normalize_encryption("TKIP")
    if "wep" in token:
        return normalize_auth("WEP"), normalize_encryption("WEP")
    if "none" in token or "open" in token:
        return normalize_auth("Open"), normalize_encryption("None")
    return "Unknown", "Unknown"


def parse_macos_airport_json(raw_json: str) -> Tuple[List[WiFiNetwork], bool]:
    """Phân tích JSON từ `system_profiler SPAirPortDataType -json` trên macOS.

    Trả về `(networks, has_redacted_ssid)`. Khi macOS bật Location Privacy ẩn tên mạng
    (`<redacted>`), mỗi AP được gán nhãn phân biệt `<SSID ẩn bởi macOS #k>` để giao diện
    vẫn chấm điểm chuẩn xác thực, mã hóa, kênh, băng tần và RSSI mà không báo nhầm Evil Twin.
    """
    if not raw_json or not raw_json.strip():
        return [], False
    payload = json.loads(raw_json)
    air_list = payload.get("SPAirPortDataType") or []
    if not air_list or not isinstance(air_list, list):
        return [], False

    interfaces = air_list[0].get("spairport_airport_interfaces") or []
    entries: List[Tuple[Dict[str, Any], bool]] = []
    for iface in interfaces:
        cur = iface.get("spairport_current_network_information")
        if isinstance(cur, dict) and cur:
            entries.append((cur, True))
        for item in iface.get("spairport_airport_other_local_wireless_networks") or []:
            if isinstance(item, dict) and item:
                entries.append((item, False))

    ch_re = re.compile(r"^\s*(\d+)")
    sig_re = re.compile(r"(-?\d+)\s*dBm")
    networks: List[WiFiNetwork] = []
    has_redacted = False

    for idx, (entry, is_current) in enumerate(entries, start=1):
        raw_name = str(entry.get("_name") or "").strip()
        if not raw_name:
            ssid = "<Hidden SSID>"
        elif raw_name == "<redacted>":
            has_redacted = True
            suffix = " (Đang kết nối)" if is_current else ""
            ssid = f"<SSID ẩn bởi macOS #{idx}{suffix}>"
        else:
            ssid = raw_name

        raw_bssid = str(entry.get("spairport_network_bssid") or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", raw_bssid):
            bssid = raw_bssid
        else:
            bssid = f"02:ca:fe:00:{(idx >> 8) & 0xff:02x}:{idx & 0xff:02x}"

        auth_norm, enc_norm = _map_macos_security(entry.get("spairport_security_mode"))

        raw_ch = str(entry.get("spairport_network_channel") or "")
        m_ch = ch_re.match(raw_ch)
        channel = int(m_ch.group(1)) if m_ch else 0
        if "6ghz" in raw_ch.lower():
            band = "6 GHz"
        elif "5ghz" in raw_ch.lower():
            band = "5 GHz"
        elif "2ghz" in raw_ch.lower() or "2.4ghz" in raw_ch.lower():
            band = "2.4 GHz"
        else:
            band = infer_band_from_channel(channel)

        raw_sig = str(entry.get("spairport_signal_noise") or "")
        m_sig = sig_re.search(raw_sig)
        rssi_dbm = int(m_sig.group(1)) if m_sig else -75
        sig_pct = dbm_to_signal_percent(rssi_dbm)
        phy = str(entry.get("spairport_network_phymode") or "Unknown").strip() or "Unknown"

        networks.append(
            WiFiNetwork(
                ssid=ssid,
                bssid=bssid,
                authentication=auth_norm,
                encryption=enc_norm,
                signal_percent=sig_pct,
                rssi_dbm=rssi_dbm,
                radio_type=phy,
                band=band,
                channel=channel,
                pmf_status="Unknown",
                wps_status="Unknown",
                source="live_macos",
            )
        )

    return networks, has_redacted


def scan_wifi_macos_with_status(timeout: int = 15) -> Tuple[List[WiFiNetwork], Optional[str], Optional[str]]:
    """Quét WiFi trực tiếp trên macOS qua `system_profiler SPAirPortDataType -json`."""
    if platform.system().lower() != "darwin":
        return [], "Chức năng quét trực tiếp macOS chỉ hỗ trợ hệ điều hành macOS.", None

    try:
        completed = subprocess.run(
            ["system_profiler", "SPAirPortDataType", "-json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return [], "Không tìm thấy công cụ `system_profiler` trên macOS.", None
    except subprocess.TimeoutExpired:
        return [], f"Quá thời gian chờ ({timeout}s) khi quét WiFi trên macOS.", None
    except Exception as exc:
        return [], f"Lỗi khi quét WiFi trên macOS: {exc}", None

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip() or f"Mã lỗi {completed.returncode}"
        return [], f"Không thể đọc dữ liệu WiFi macOS: {detail}", None

    try:
        networks, has_redacted = parse_macos_airport_json(completed.stdout)
    except Exception as exc:
        return [], f"Không thể phân tích dữ liệu WiFi macOS: {exc}", None

    if not networks:
        return [], "Không tìm thấy mạng WiFi nào quanh thiết bị. Hãy kiểm tra Wi-Fi đã bật trên macOS.", None

    warning = None
    if has_redacted:
        warning = (
            "macOS ẩn tên mạng/MAC qua Location Privacy (<redacted>). "
            "Hệ thống vẫn chấm điểm chuẩn xác thực, mã hóa, kênh và cường độ sóng thực tế; "
            "để lấy đủ SSID, BSSID thật, 802.11w PMF và WPS từ không gian sóng, hãy dùng chế độ "
            "'Bóc tách Beacon từ Mac Sniffer (.pcap)'."
        )
    return networks, None, warning


def networks_from_pcap_aps(
    pcap_aps: List[Dict[str, Any]],
    source: str = "pcap_beacon",
) -> List[WiFiNetwork]:
    """Chuyển danh sách AP giải mã từ khung 802.11 Beacon/Probe trong PCAP sang `WiFiNetwork` để chấm điểm 0–100."""
    networks: List[WiFiNetwork] = []
    for idx, rec in enumerate(pcap_aps, start=1):
        auth_norm = normalize_auth(rec.get("authentication"))
        enc_norm = normalize_encryption(rec.get("encryption"))
        pmf_norm = normalize_pmf(rec.get("pmf_status"))
        wps_norm = normalize_wps(rec.get("wps_status"))
        rssi_dbm = int(rec.get("rssi_dbm", -75))
        channel = int(rec.get("channel", 0))
        networks.append(
            WiFiNetwork(
                ssid=str(rec.get("ssid") or "<Hidden SSID>"),
                bssid=str(rec.get("bssid") or f"02:00:00:00:00:{idx:02x}").lower(),
                authentication=auth_norm,
                encryption=enc_norm,
                signal_percent=dbm_to_signal_percent(rssi_dbm),
                rssi_dbm=rssi_dbm,
                radio_type="802.11 Beacon",
                band=infer_band_from_channel(channel),
                channel=channel,
                pmf_status=pmf_norm,
                wps_status=wps_norm,
                source=source,
                wps_advertised=(wps_norm == "Enabled"),
            )
        )
    return networks


def scan_wifi_from_mac_sniffer() -> Tuple[List[WiFiNetwork], Optional[str], Optional[str]]:
    """Đọc tệp `.pcap` mới nhất từ macOS Wireless Diagnostics Sniffer và bóc tách đầy đủ SSID/BSSID/RSN/PMF/WPS."""
    from core.pcap_extractor import find_latest_macos_sniffer_capture, inspect_pcap_access_points

    try:
        pcap_path = find_latest_macos_sniffer_capture()
    except FileNotFoundError as exc:
        return [], str(exc), None

    try:
        pcap_aps = inspect_pcap_access_points(pcap_path)
    except Exception as exc:
        return [], f"Không đọc được khung Beacon từ tệp {pcap_path.name}: {exc}", None

    if not pcap_aps:
        return (
            [],
            f"Tệp {pcap_path.name} không chứa khung 802.11 Beacon/Probe Response nào. "
            "Hãy bắt sóng bằng Wireless Diagnostics -> Window -> Sniffer trong 15–20 giây.",
            None,
        )

    networks = networks_from_pcap_aps(pcap_aps, source="pcap_beacon")
    return networks, None, None
