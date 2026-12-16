"""Read nearby access points through Apple's CoreWLAN framework."""

from __future__ import annotations

import re
import sys
from typing import List, Optional, Tuple

from core.wifi_scanner import WiFiNetwork

_BSSID = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_LOCATION_HELP = (
    "macOS đang ẩn SSID/BSSID của các mạng WiFi. Bật Location Services cho ứng dụng "
    "đang chạy Python (ChatGPT/Codex nếu mở app từ cuộc trò chuyện này, hoặc Terminal/iTerm "
    "nếu tự chạy lệnh) trong System Settings > Privacy & Security > Location Services, "
    "rồi quét lại."
)


def _security(network, corewlan) -> str:
    """Use CoreWLAN's security classification without guessing a cipher."""
    choices = (
        ("kCWSecurityWPA3Transition", "WPA2/WPA3"),
        ("kCWSecurityWPA3Enterprise", "WPA3-Enterprise"),
        ("kCWSecurityWPA3Personal", "WPA3-Personal"),
        ("kCWSecurityWPA2Enterprise", "WPA2-Enterprise"),
        ("kCWSecurityWPA2Personal", "WPA2-Personal"),
        ("kCWSecurityWPAEnterprise", "WPA-Enterprise"),
        ("kCWSecurityWPAPersonal", "WPA-Personal"),
        ("kCWSecurityWEP", "WEP"),
        ("kCWSecurityNone", "Open"),
    )
    for constant, label in choices:
        value = getattr(corewlan, constant, None)
        if value is not None and network.supportsSecurity_(value):
            return label
    return "Unknown"  # OWE and future security types need their own scoring rules.


def _information_elements(network):
    """Read RSN and WPS only when their information elements are available."""
    from core.pcap_extractor import _parse_rsn_ie_with_warning
    from core.windows_bss import parse_security

    data = network.informationElementData()
    if data is None:
        return ("Unknown", "Unknown", "Unknown"), False, "Unknown", None
    raw = bytes(data)
    rsn = []
    pos = 0
    while pos + 2 <= len(raw):
        tag, length = raw[pos], raw[pos + 1]
        pos += 2
        if pos + length > len(raw):
            return ("Unknown", "Unknown", "Unknown"), False, "Unknown", "IE bị cắt ngắn."
        if tag == 48:
            rsn.append(raw[pos:pos + length])
        pos += length
    if pos != len(raw):
        return ("Unknown", "Unknown", "Unknown"), False, "Unknown", "IE bị cắt ngắn."
    security = parse_security(raw)
    if len(rsn) == 1:
        parsed, warning = _parse_rsn_ie_with_warning(rsn[0])
    else:
        parsed, warning = ("Unknown", "Unknown", "Unknown"), (
            "Có nhiều RSN IE không nhất quán." if rsn else ""
        )
    return parsed, security.advertised, security.wps, warning or None


def scan_wifi_macos_with_status() -> Tuple[List[WiFiNetwork], Optional[str], Optional[str]]:
    """Return networks, a fatal error, and a nonfatal data-quality warning."""
    if sys.platform != "darwin":
        return [], "Quét CoreWLAN chỉ hỗ trợ macOS.", None
    try:
        import CoreWLAN
    except ImportError:
        return [], "Thiếu CoreWLAN. Chạy `python -m pip install -r requirements.txt` trên macOS.", None

    try:
        interfaces = list(CoreWLAN.CWWiFiClient.sharedWiFiClient().interfaces() or [])
    except Exception as exc:
        return [], f"Không đọc được card WiFi qua CoreWLAN: {exc}", None
    if not interfaces:
        return [], "Không tìm thấy card WiFi trên máy Mac.", None

    found = {}
    redacted = 0
    scanned = 0
    warnings = []
    for interface in interfaces:
        try:
            if not interface.powerOn():
                warnings.append("Card WiFi đang tắt.")
                continue
            networks, error = interface.scanForNetworksWithName_error_(None, None)
            if error is not None:
                warnings.append(f"CoreWLAN không quét được: {error}")
                continue
            for network in networks or []:
                scanned += 1
                bssid = network.bssid()
                if not bssid or not _BSSID.fullmatch(str(bssid)):
                    redacted += 1
                    continue
                try:
                    channel = network.wlanChannel()
                    bands = {
                        getattr(CoreWLAN, "kCWChannelBand2GHz", None): "2.4 GHz",
                        getattr(CoreWLAN, "kCWChannelBand5GHz", None): "5 GHz",
                        getattr(CoreWLAN, "kCWChannelBand6GHz", None): "6 GHz",
                    }
                    band = bands.get(channel.channelBand(), "Unknown") if channel else "Unknown"
                    number = int(channel.channelNumber()) if channel else 0
                    auth = _security(network, CoreWLAN)
                    (rsn_auth, encryption, pmf), advertised, wps, ie_warning = _information_elements(network)
                    if ie_warning:
                        warnings.append(f"{bssid}: {ie_warning}")
                    if auth == "Unknown" and rsn_auth != "Unknown":
                        auth = rsn_auth
                    if auth == "Open":
                        encryption = "None"
                    elif auth == "WEP":
                        encryption = "WEP"
                    rssi = int(network.rssiValue())
                    ap = WiFiNetwork(
                        ssid=str(network.ssid() or "<Hidden SSID>"),
                        bssid=str(bssid).lower(), authentication=auth,
                        encryption=encryption, signal_percent=max(0, min(100, round(2 * (rssi + 100)))),
                        rssi_dbm=rssi, band=band, channel=number,
                        pmf_status=pmf, wps_status=wps, wps_advertised=advertised,
                        source="live_corewlan",
                    )
                    if ap.bssid not in found or ap.rssi_dbm > found[ap.bssid].rssi_dbm:
                        found[ap.bssid] = ap
                except (TypeError, ValueError, AttributeError) as exc:
                    warnings.append(f"Bỏ qua BSSID {bssid}: {exc}")
        except Exception as exc:
            warnings.append(f"CoreWLAN không quét được card WiFi: {exc}")

    if scanned and redacted == scanned:
        return [], _LOCATION_HELP, " ".join(warnings) or None
    if redacted:
        warnings.append(f"{redacted} AP thiếu BSSID đã được bỏ qua. Kiểm tra quyền Location.")
    if not scanned and warnings:
        return [], " ".join(warnings), None
    return list(found.values()), None, " ".join(warnings) or None
