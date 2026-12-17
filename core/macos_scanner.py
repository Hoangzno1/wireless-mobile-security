"""Read nearby access points through Apple's CoreWLAN framework."""

from __future__ import annotations

import re
import sys
import base64
import json
import subprocess
import tempfile
from pathlib import Path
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


def _information_elements(data):
    """Read RSN and WPS only when their information elements are available."""
    from core.pcap_extractor import _parse_rsn_ie_with_warning
    from core.windows_bss import parse_security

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


def _from_fields(ssid, bssid, rssi, band, channel, auth, ies):
    """Normalize one CoreWLAN record and return the AP plus any IE warning."""
    (rsn_auth, encryption, pmf), advertised, wps, warning = _information_elements(ies)
    if auth == "Unknown" and rsn_auth != "Unknown":
        auth = rsn_auth
    if auth == "Open":
        encryption = "None"
    elif auth == "WEP":
        encryption = "WEP"
    rssi = int(rssi)
    ap = WiFiNetwork(
        ssid=str(ssid or "<Hidden SSID>"), bssid=str(bssid).lower(),
        authentication=auth, encryption=encryption,
        signal_percent=max(0, min(100, round(2 * (rssi + 100)))),
        rssi_dbm=rssi, band=band, channel=int(channel),
        pmf_status=pmf, wps_status=wps, wps_advertised=advertised,
        source="live_corewlan",
    )
    return ap, warning


def _scan_app_bundle():
    """Launch the small native app so macOS can grant it Location authorization."""
    root = Path(__file__).resolve().parent.parent
    bundle = root / ".build" / "WMSWiFiScanner.app"
    if not bundle.exists():
        try:
            built = subprocess.run(
                [str(root / "scripts" / "build_macos_helper.sh")],
                capture_output=True, text=True, timeout=45, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, f"Không thể tạo app quét macOS: {exc}"
        if built.returncode or not bundle.exists():
            return None, f"Không thể tạo app quét macOS: {built.stderr.strip() or built.stdout.strip()}"

    try:
        with tempfile.TemporaryDirectory(prefix="wms-wifi-") as directory:
            output = Path(directory) / "scan.json"
            launched = subprocess.run(
                ["/usr/bin/open", "-W", "-n", "-a", str(bundle), "--args", str(output)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            if launched.returncode or not output.exists():
                return None, f"App quét macOS không trả kết quả: {launched.stderr.strip()}"
            result = json.loads(output.read_text())
            if not isinstance(result, dict):
                return None, "App quét macOS trả dữ liệu không hợp lệ."
            return result, None
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return None, f"Không đọc được kết quả quét macOS: {exc}"


def _scan_native_with_status():
    result, error = _scan_app_bundle()
    if result is None:
        return None, error, None
    if result.get("error"):
        return [], result["error"], None
    found = {}
    redacted = 0
    warnings = []
    labels = ((13, "WPA2/WPA3"), (12, "WPA3-Enterprise"),
              (11, "WPA3-Personal"), (9, "WPA2-Enterprise"),
              (4, "WPA2-Personal"), (7, "WPA-Enterprise"),
              (2, "WPA-Personal"), (1, "WEP"), (0, "Open"))
    for item in result.get("networks", []):
        if not isinstance(item, dict):
            warnings.append("Bỏ qua một bản ghi WiFi không hợp lệ.")
            continue
        bssid = item.get("bssid")
        if not isinstance(bssid, str) or not _BSSID.fullmatch(bssid):
            redacted += 1
            continue
        try:
            flags = set(item.get("security", []))
            auth = next((label for value, label in labels if value in flags), "Unknown")
            band = {1: "2.4 GHz", 2: "5 GHz", 3: "6 GHz"}.get(item.get("band"), "Unknown")
            ies = base64.b64decode(item["ies"], validate=True) if item.get("ies") else None
            ap, warning = _from_fields(
                item.get("ssid"), bssid, item["rssi"], band, item.get("channel", 0), auth, ies,
            )
            if warning:
                warnings.append(f"{bssid}: {warning}")
            if ap.bssid not in found or ap.rssi_dbm > found[ap.bssid].rssi_dbm:
                found[ap.bssid] = ap
        except (KeyError, TypeError, ValueError) as exc:
            warnings.append(f"Bỏ qua BSSID {bssid}: {exc}")
    if redacted and not found:
        return [], "macOS đang ẩn BSSID của WMS WiFi Scanner. Cấp Location Services cho app này.", None
    if redacted:
        warnings.append(f"{redacted} AP thiếu BSSID đã được bỏ qua.")
    return list(found.values()), None, " ".join(warnings) or None


def scan_wifi_macos_with_status() -> Tuple[List[WiFiNetwork], Optional[str], Optional[str]]:
    """Return networks, a fatal error, and a nonfatal data-quality warning."""
    if sys.platform != "darwin":
        return [], "Quét CoreWLAN chỉ hỗ trợ macOS.", None
    native, native_error, native_warning = _scan_native_with_status()
    if native is not None:
        return native, native_error, native_warning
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
                    ap, ie_warning = _from_fields(
                        network.ssid(), bssid, network.rssiValue(), band, number,
                        _security(network, CoreWLAN), network.informationElementData(),
                    )
                    if ie_warning:
                        warnings.append(f"{bssid}: {ie_warning}")
                    if ap.bssid not in found or ap.rssi_dbm > found[ap.bssid].rssi_dbm:
                        found[ap.bssid] = ap
                except (TypeError, ValueError, AttributeError) as exc:
                    warnings.append(f"Bỏ qua BSSID {bssid}: {exc}")
        except Exception as exc:
            warnings.append(f"CoreWLAN không quét được card WiFi: {exc}")

    if scanned and redacted == scanned:
        return [], _LOCATION_HELP, native_error or " ".join(warnings) or None
    if redacted:
        warnings.append(f"{redacted} AP thiếu BSSID đã được bỏ qua. Kiểm tra quyền Location.")
    if not scanned and warnings:
        return [], " ".join(warnings), None
    return list(found.values()), None, " ".join(warnings) or None
