"""Bộ bóc tách gói tin thực tế (.pcap / .pcapng / .cap / .wcap) sang đặc trưng cửa sổ 1 giây & cấu hình AP.

Hỗ trợ thực chiến cả 2 chế độ bắt gói:
1. **IEEE 802.11 Monitor Mode (`Dot11` / `RadioTap`)** — từ macOS *Wireless Diagnostics Sniffer*
   (`/var/tmp/*.pcap`, `*.wcap`), Wireshark Monitor Mode hoặc Linux `airodump-ng`:
   - Trích xuất đầy đủ 9 đặc trưng cửa sổ 1 giây (`packet_rate`, `deauth_ratio`, `beacon_ratio`,
     `eapol_ratio`, `arp_ratio`, `retry_ratio`, `rssi_std_dbm`, `seq_num_gap_avg`, `unique_bssid_count`).
   - Bóc tách byte-level thẻ **RSN IE (Tag 48)** và **WPS Vendor IE (Tag 221)** từ khung Beacon /
     Probe Response để lấy chính xác chuẩn xác thực (`WPA3`, `WPA2`, `WPA`, `WEP`, `Open`),
     mã hóa (`GCMP-256`, `CCMP/AES`, `TKIP`), **`802.11w PMF` (`Required`/`Capable`/`Disabled`)**
     và **`WPS` (`Enabled`/`Disabled`)** mà lệnh quét OS (`netsh`) không đọc được.
2. **Ethernet / Managed Mode (`Ether` — `tcpdump -i en0` / Wireshark chế độ thường)**:
   - Không trả rỗng khi người dùng bắt gói trên card mạng chưa bật Monitor Mode; trích xuất
     chính xác `packet_rate`, `arp_ratio`, `eapol_ratio` và gán `0.0` tường minh cho các trường
     khung quản lý thuần 802.11 kèm cảnh báo chế độ bắt gói.
"""

from __future__ import annotations

import struct
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Set, Tuple

import numpy as np
import pandas as pd
from scapy.layers.dot11 import (  # type: ignore[import-untyped]
    Dot11,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Disas,
    Dot11ProbeResp,
    RadioTap,
)
from scapy.layers.eap import EAPOL  # type: ignore[import-untyped]
from scapy.layers.l2 import ARP, Ether  # type: ignore[import-untyped]
import scapy.layers.ppi  # noqa: F401  # đăng ký bộ giải mã khung 802.11 PPI (DLT 192)
from scapy.utils import PcapNgReader, PcapReader  # type: ignore[import-untyped]

from ai_engine.feature_schema import (
    FEATURE_COLUMNS,
    METADATA_COLUMNS,
    WINDOW_DURATION_SEC,
    validate_traffic_csv_dataframe,
)

INVALID_MACS: Set[str] = {
    "",
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
}

FC_TO_DS: int = 0x01
FC_FROM_DS: int = 0x02
FC_RETRY: int = 0x08
FC_PROTECTED: int = 0x40

PCAPNG_MAGIC: bytes = b"\x0a\x0d\x0d\x0a"

CIPHER_SUITE_MAP: Dict[bytes, str] = {
    b"\x00\x0f\xac\x01": "WEP",
    b"\x00\x0f\xac\x02": "TKIP",
    b"\x00\x0f\xac\x04": "CCMP/AES",
    b"\x00\x0f\xac\x05": "WEP",
    b"\x00\x0f\xac\x08": "GCMP",
    b"\x00\x0f\xac\x09": "GCMP-256",
    b"\x00\x0f\xac\x0a": "CCMP/AES",
    b"\x00\x50\xf2\x02": "TKIP",
    b"\x00\x50\xf2\x04": "CCMP/AES",
}

AKM_SUITE_MAP: Dict[bytes, str] = {
    b"\x00\x0f\xac\x01": "WPA2-Enterprise",
    b"\x00\x0f\xac\x02": "WPA2-Personal",
    b"\x00\x0f\xac\x03": "WPA2-Enterprise",
    b"\x00\x0f\xac\x04": "WPA2-Personal",
    b"\x00\x0f\xac\x05": "WPA2-Enterprise",
    b"\x00\x0f\xac\x06": "WPA2-Personal",
    b"\x00\x0f\xac\x08": "WPA3-Personal",
    b"\x00\x0f\xac\x09": "WPA3-Personal",
    b"\x00\x0f\xac\x0b": "WPA3-Enterprise",
    b"\x00\x0f\xac\x0c": "WPA3-Enterprise",
    # OWE (suite 18) is encrypted open access, not WPA3-Personal/SAE.
    b"\x00\x50\xf2\x01": "WPA-Enterprise",
    b"\x00\x50\xf2\x02": "WPA-Personal",
}


def _open_packet_reader(source: str | Path | bytes | BinaryIO) -> Any:
    """Mở bộ đọc streaming tương thích cả libpcap (.pcap/.cap/.wcap) lẫn PCAP-NG (.pcapng)."""
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Không tìm thấy tệp bắt gói: {path}")
        with path.open("rb") as fh:
            magic = fh.read(4)
        if len(magic) < 4:
            raise ValueError("Tệp bắt gói rỗng hoặc quá ngắn.")
        if magic == PCAPNG_MAGIC:
            return PcapNgReader(str(path))
        return PcapReader(str(path))

    if isinstance(source, bytes):
        if len(source) < 4:
            raise ValueError("Dữ liệu tệp bắt gói rỗng hoặc quá ngắn.")
        bio = BytesIO(source)
        if source[:4] == PCAPNG_MAGIC:
            return PcapNgReader(bio)
        return PcapReader(bio)

    raw_bytes = source.read()
    return _open_packet_reader(raw_bytes)


def extract_bssid_80211(dot11: Any) -> Optional[str]:
    """Trích xuất địa chỉ BSSID từ header IEEE 802.11 dựa trên cờ ToDS và FromDS."""
    frame_type = int(getattr(dot11, "type", -1))
    if frame_type == 1:
        return None

    fc = int(getattr(dot11, "FCfield", 0))
    to_ds = bool(fc & FC_TO_DS)
    from_ds = bool(fc & FC_FROM_DS)

    if not to_ds and not from_ds:
        candidate = getattr(dot11, "addr3", None)
    elif not to_ds and from_ds:
        candidate = getattr(dot11, "addr2", None)
    elif to_ds and not from_ds:
        candidate = getattr(dot11, "addr1", None)
    else:
        candidate = getattr(dot11, "addr2", None)

    if not candidate:
        return None
    mac = str(candidate).strip().lower()
    if mac in INVALID_MACS or len(mac) != 17:
        return None
    return mac


def _is_multicast_or_invalid_mac(mac_raw: Any) -> bool:
    if not mac_raw:
        return True
    mac = str(mac_raw).strip().lower()
    if mac in INVALID_MACS or len(mac) != 17:
        return True
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x01)
    except ValueError:
        return True


def parse_rsn_ie(info: bytes) -> Tuple[str, str, str]:
    """Giải mã thẻ RSN Information Element (Tag 48 — IEEE 802.11-2020 mục 9.4.2.25).

    Trả về `(authentication, encryption, pmf_status)`.
    """
    result, _ = _parse_rsn_ie_with_warning(info)
    return result


def _parse_rsn_ie_with_warning(info: bytes) -> Tuple[Tuple[str, str, str], str]:
    unknown = ("Unknown", "Unknown", "Unknown")
    if len(info) < 8:
        return unknown, "RSN IE bị cắt ngắn trước danh sách cipher."
    if struct.unpack_from("<H", info)[0] != 1:
        return unknown, "Phiên bản RSN IE không được hỗ trợ."

    offset = 2
    group_suite = info[offset:offset + 4]
    offset += 4
    pairwise_count = struct.unpack_from("<H", info, offset)[0]
    offset += 2
    if pairwise_count == 0 or offset + 4 * pairwise_count + 2 > len(info):
        return unknown, "Danh sách pairwise cipher trong RSN IE bị thiếu hoặc cắt ngắn."
    cipher_suites = [info[offset + 4 * i:offset + 4 * (i + 1)] for i in range(pairwise_count)]
    offset += 4 * pairwise_count

    akm_count = struct.unpack_from("<H", info, offset)[0]
    offset += 2
    if akm_count == 0 or offset + 4 * akm_count > len(info):
        return unknown, "Danh sách AKM trong RSN IE bị thiếu hoặc cắt ngắn."
    akm_suites = [info[offset + 4 * i:offset + 4 * (i + 1)] for i in range(akm_count)]
    offset += 4 * akm_count

    if len(info) - offset == 1:
        return unknown, "RSN capabilities bị cắt ngắn."
    ciphers = [CIPHER_SUITE_MAP.get(suite, "Unknown") for suite in cipher_suites]
    akms = [AKM_SUITE_MAP.get(suite, "Unknown") for suite in akm_suites]
    warnings = []
    if group_suite not in CIPHER_SUITE_MAP:
        warnings.append("Group cipher chưa được nhận diện.")
    if "Unknown" in ciphers:
        warnings.append("Pairwise cipher chưa được nhận diện.")
    if "Unknown" in akms:
        warnings.append("AKM chưa được nhận diện.")

    group_cipher = CIPHER_SUITE_MAP.get(group_suite, "Unknown")
    if "Unknown" in ciphers or group_cipher == "Unknown":
        encryption = "Unknown"
    elif group_cipher == "WEP" or "WEP" in ciphers:
        encryption = "WEP"
    elif group_cipher == "TKIP" and any(c in ciphers for c in ("CCMP/AES", "GCMP", "GCMP-256")):
        encryption = "TKIP/CCMP"
    elif "TKIP" in ciphers and ("CCMP/AES" in ciphers or "GCMP" in ciphers or "GCMP-256" in ciphers):
        encryption = "TKIP/CCMP"
    elif "GCMP-256" in ciphers:
        encryption = "GCMP-256"
    elif "GCMP" in ciphers:
        encryption = "GCMP"
    elif "CCMP/AES" in ciphers:
        encryption = "CCMP/AES"
    elif "TKIP" in ciphers:
        encryption = "TKIP"
    else:
        encryption = "Unknown"

    has_wpa3 = any(a.startswith("WPA3") for a in akms)
    has_wpa2 = any(a.startswith("WPA2") for a in akms)
    if "Unknown" in akms:
        auth = "Unknown"
    elif has_wpa3 and has_wpa2:
        auth = "WPA2/WPA3"
    elif "WPA3-Enterprise" in akms:
        auth = "WPA3-Enterprise"
    elif has_wpa3:
        auth = "WPA3-Personal"
    elif "WPA2-Enterprise" in akms:
        auth = "WPA2-Enterprise"
    elif "WPA2-Personal" in akms:
        auth = "WPA2-Personal"
    else:
        auth = "Unknown"

    pmf_status = "Disabled"
    if offset + 2 <= len(info):
        rsn_cap = struct.unpack_from("<H", info, offset)[0]
        mfpr = bool(rsn_cap & 0x0040)  # Bit 6: Management Frame Protection Required
        mfpc = bool(rsn_cap & 0x0080)  # Bit 7: Management Frame Protection Capable
        if mfpr:
            pmf_status = "Required"
        elif mfpc:
            pmf_status = "Capable"

    return (auth, encryption, pmf_status), " ".join(warnings)


def _freq_to_channel(freq_mhz: int) -> int:
    """Quy đổi tần số Radiotap (MHz) sang kênh Wi-Fi IEEE 802.11."""
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5000 <= freq_mhz <= 5895:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    return 0


def inspect_pcap_access_points(source: str | Path | bytes | BinaryIO) -> List[Dict[str, Any]]:
    """Quét toàn bộ khung 802.11 Beacon / Probe Response trong tệp PCAP để kiểm toán cấu hình sâu của các AP."""
    aps: Dict[str, Dict[str, Any]] = {}

    with _open_packet_reader(source) as reader:
        for pkt in reader:
            if not pkt.haslayer(Dot11):
                continue
            if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
                continue

            dot11 = pkt[Dot11]
            bssid = extract_bssid_80211(dot11)
            if not bssid:
                continue

            ssid = "<Hidden SSID>"
            channel = 0
            has_rsn = False
            has_wpa1 = False
            wps_enabled = False
            rsn_warning = ""
            malformed_elements = False
            auth = "Open"
            enc = "None"
            pmf = "Disabled"

            # Kiểm tra cờ Privacy trong Fixed Parameters Capability Info
            cap_layer = pkt[Dot11Beacon] if pkt.haslayer(Dot11Beacon) else pkt[Dot11ProbeResp]
            privacy_bit = "privacy" in str(getattr(cap_layer, "cap", "")).lower()

            # Parse raw TLVs: Scapy may turn a truncated IE and all following
            # elements into Raw, hiding the RSN tag from getlayer(Dot11Elt).
            elements = bytes(cap_layer.payload)
            element_offset = 0
            while element_offset + 2 <= len(elements):
                tag_id = elements[element_offset]
                tag_len = elements[element_offset + 1]
                element_offset += 2
                if element_offset + tag_len > len(elements):
                    malformed_elements = True
                    if tag_id == 48:
                        has_rsn = True
                        auth = enc = pmf = "Unknown"
                        rsn_warning = "RSN IE bị cắt ngắn theo độ dài khai báo."
                    break
                info = elements[element_offset:element_offset + tag_len]
                element_offset += tag_len
                if tag_id == 0:  # SSID
                    decoded = info.decode("utf-8", errors="replace").strip("\x00").strip()
                    if decoded:
                        ssid = decoded
                elif tag_id == 3 and len(info) >= 1:  # DS Parameter Set (Channel)
                    channel = int(info[0])
                elif tag_id == 61 and len(info) >= 1 and channel == 0:  # HT Operation primary channel
                    channel = int(info[0])
                elif tag_id == 48:  # RSN IE (WPA2 / WPA3 / 802.11w PMF)
                    has_rsn = True
                    (auth, enc, pmf), rsn_warning = _parse_rsn_ie_with_warning(info)
                elif tag_id == 221 and len(info) >= 4:  # Vendor Specific IE
                    if info.startswith(b"\x00\x50\xf2\x01"):
                        has_wpa1 = True
                    elif info.startswith(b"\x00\x50\xf2\x04"):
                        wps_enabled = True
            if element_offset != len(elements):
                malformed_elements = True

            if not has_rsn:
                if malformed_elements:
                    auth, enc, pmf = ("Unknown", "Unknown", "Unknown")
                    rsn_warning = "Danh sách Information Element bị cắt ngắn; chưa xác minh bảo mật."
                elif has_wpa1:
                    auth, enc, pmf = ("WPA-Personal", "TKIP", "Disabled")
                elif privacy_bit:
                    auth, enc, pmf = ("WEP", "WEP", "Disabled")
                else:
                    auth, enc, pmf = ("Open", "None", "Disabled")

            rssi_val: Optional[float] = None
            if pkt.haslayer(RadioTap):
                rt = pkt[RadioTap]
                raw_sig = getattr(rt, "dBm_AntSignal", None)
                if raw_sig is not None:
                    try:
                        f_sig = float(raw_sig)
                        if -120.0 <= f_sig <= 0.0:
                            rssi_val = f_sig
                    except (TypeError, ValueError):
                        pass
                if channel == 0:
                    freq = getattr(rt, "ChannelFrequency", None)
                    if isinstance(freq, int) and freq > 0:
                        channel = _freq_to_channel(freq)

            rec = aps.setdefault(
                bssid,
                {
                    "ssid": ssid,
                    "bssid": bssid,
                    "authentication": auth,
                    "encryption": enc,
                    "pmf_status": pmf,
                    "rsn_warning": rsn_warning if has_rsn else "",
                    "wps_status": "Enabled" if wps_enabled else "Unknown",
                    "channel": channel,
                    "rssi_samples": [],
                    "beacon_count": 0,
                },
            )
            rec["beacon_count"] += 1
            if rec["ssid"] == "<Hidden SSID>" and ssid != "<Hidden SSID>":
                rec["ssid"] = ssid
            if has_rsn:
                rec["authentication"] = auth
                rec["encryption"] = enc
                rec["pmf_status"] = pmf
                if rsn_warning:
                    rec["rsn_warning"] = rsn_warning
            if wps_enabled:
                rec["wps_status"] = "Enabled"
            if rec["channel"] == 0 and channel > 0:
                rec["channel"] = channel
            if rssi_val is not None:
                rec["rssi_samples"].append(rssi_val)

    results: List[Dict[str, Any]] = []
    for bssid, rec in sorted(aps.items(), key=lambda item: (-len(item[1]["rssi_samples"]), item[0])):
        samples = rec.pop("rssi_samples")
        avg_rssi = int(round(float(np.mean(samples)))) if samples else -75
        results.append(
            {
                **rec,
                "rssi_dbm": avg_rssi,
            }
        )
    return results


class _WindowAccumulator:
    """Bộ tích lũy thống kê cho một cửa sổ thời gian 1 giây."""

    __slots__ = (
        "total_frames",
        "deauth_frames",
        "beacon_frames",
        "eapol_frames",
        "auth_frames",
        "auth_nonzero",
        "protected_data",
        "arp_frames",
        "retry_frames",
        "rssi_values",
        "last_seq_by_ta",
        "seq_gaps",
        "bssids",
    )

    def __init__(self) -> None:
        self.total_frames: int = 0
        self.deauth_frames: int = 0
        self.beacon_frames: int = 0
        self.eapol_frames: int = 0
        self.auth_frames = 0
        self.auth_nonzero = 0
        self.protected_data = 0
        self.arp_frames: int = 0
        self.retry_frames: int = 0
        self.rssi_values: List[float] = []
        self.last_seq_by_ta: Dict[str, int] = {}
        self.seq_gaps: List[int] = []
        self.bssids: Set[str] = set()

    def add_dot11_packet(self, pkt: Any) -> None:
        dot11 = pkt[Dot11]
        self.total_frames += 1

        fc = int(getattr(dot11, "FCfield", 0))
        if dot11.type == 0 and dot11.subtype == 11:
            self.auth_frames += 1
            status = getattr(dot11.payload, "status", None)
            if status is not None and int(status) != 0:
                self.auth_nonzero += 1
        if dot11.type == 2 and fc & FC_PROTECTED:
            self.protected_data += 1
        if fc & FC_RETRY:
            self.retry_frames += 1

        if pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            self.deauth_frames += 1
        if pkt.haslayer(Dot11Beacon):
            self.beacon_frames += 1
        if pkt.haslayer(EAPOL):
            self.eapol_frames += 1
        if pkt.haslayer(ARP):
            self.arp_frames += 1

        if pkt.haslayer(RadioTap):
            rssi = getattr(pkt[RadioTap], "dBm_AntSignal", None)
            if rssi is not None:
                try:
                    rssi_val = float(rssi)
                    if -120.0 <= rssi_val <= 0.0:
                        self.rssi_values.append(rssi_val)
                except (TypeError, ValueError):
                    pass

        sc = getattr(dot11, "SC", None)
        ta = getattr(dot11, "addr2", None)
        if sc is not None and ta:
            ta_norm = str(ta).strip().lower()
            if ta_norm not in INVALID_MACS:
                seq_num = (int(sc) >> 4) & 0x0FFF
                prev_seq = self.last_seq_by_ta.get(ta_norm)
                if prev_seq is not None:
                    gap = (seq_num - prev_seq) % 4096
                    self.seq_gaps.append(gap)
                self.last_seq_by_ta[ta_norm] = seq_num

        bssid = extract_bssid_80211(dot11)
        if bssid is not None:
            self.bssids.add(bssid)

    def add_ether_packet(self, pkt: Any) -> None:
        """Fallback cho tệp bắt gói ở chế độ Managed Mode (Ethernet DLT_EN10MB)."""
        self.total_frames += 1
        if pkt.haslayer(EAPOL):
            self.eapol_frames += 1
        if pkt.haslayer(ARP):
            self.arp_frames += 1
        eth = pkt[Ether]
        src = getattr(eth, "src", None)
        if not _is_multicast_or_invalid_mac(src):
            self.bssids.add(str(src).strip().lower())

    def to_feature_dict(self, window_sec: float) -> Tuple[Dict[str, float], Dict[str, int]]:
        total = self.total_frames
        denom = float(total) if total > 0 else 1.0

        rssi_std = float(np.std(self.rssi_values, ddof=0)) if len(self.rssi_values) >= 2 else 0.0
        seq_gap_avg = float(np.mean(self.seq_gaps)) if self.seq_gaps else 0.0

        features = {
            "packet_rate": round(float(total) / window_sec, 4),
            "deauth_ratio": round(float(self.deauth_frames) / denom, 6),
            "beacon_ratio": round(float(self.beacon_frames) / denom, 6),
            "eapol_ratio": round(float(self.eapol_frames) / denom, 6),
            "arp_ratio": round(float(self.arp_frames) / denom, 6),
            "retry_ratio": round(float(self.retry_frames) / denom, 6),
            "rssi_std_dbm": round(rssi_std, 4),
            "seq_num_gap_avg": round(seq_gap_avg, 4),
            "unique_bssid_count": float(len(self.bssids)),
        }
        raw_counts = {
            "total_frames": total,
            "deauth_frames": self.deauth_frames,
            "beacon_frames": self.beacon_frames,
            "eapol_frames": self.eapol_frames,
            "arp_frames": self.arp_frames,
            "retry_frames": self.retry_frames,
        }
        return features, raw_counts


def extract_windows_from_pcap(
    pcap_source: str | Path | bytes | BinaryIO,
    session_id: str,
    window_sec: float = WINDOW_DURATION_SEC,
    base_epoch_utc: Optional[datetime] = None,
    anonymize_timestamps: bool = False,
    include_raw_counts: bool = False,
) -> pd.DataFrame:
    """Đọc tệp `.pcap`/`.pcapng`/`.cap`/`.wcap` (hoặc bytes upload) và trích xuất bảng cửa sổ 1 giây.

    - Nếu `base_epoch_utc` được truyền vào hoặc `anonymize_timestamps=True`, dấu thời gian `window_start`
      sẽ được neo về mốc ẩn danh (`2026-01-01T00:00:00Z` mặc định) để bảo vệ quyền riêng tư khi xuất dataset.
    - Nếu `anonymize_timestamps=False` và `base_epoch_utc=None` (mặc định khi người dùng phân tích tệp bắt gói thực),
      `window_start` giữ nguyên thời gian UTC thực tế của gói tin.
    """
    if window_sec <= 0:
        raise ValueError("window_sec phải lớn hơn 0.")

    dot11_buckets: Dict[int, _WindowAccumulator] = defaultdict(_WindowAccumulator)
    ether_buckets: Dict[int, _WindowAccumulator] = defaultdict(_WindowAccumulator)
    first_dot11_ts: Optional[float] = None
    first_ether_ts: Optional[float] = None

    with _open_packet_reader(pcap_source) as reader:
        for pkt in reader:
            pkt_time = float(pkt.time)
            if pkt.haslayer(Dot11):
                if first_dot11_ts is None:
                    first_dot11_ts = pkt_time
                rel_sec = max(0.0, pkt_time - first_dot11_ts)
                win_idx = int(rel_sec // window_sec)
                dot11_buckets[win_idx].add_dot11_packet(pkt)
            elif pkt.haslayer(Ether):
                if first_ether_ts is None:
                    first_ether_ts = pkt_time
                rel_sec = max(0.0, pkt_time - first_ether_ts)
                win_idx = int(rel_sec // window_sec)
                ether_buckets[win_idx].add_ether_packet(pkt)

    # Ưu tiên khung 802.11 Monitor Mode nếu có; nếu tệp bắt ở Managed Mode thì dùng fallback Ethernet
    if dot11_buckets:
        buckets = dot11_buckets
        first_ts = first_dot11_ts or 0.0
        capture_mode = "802.11_monitor"
    elif ether_buckets:
        buckets = ether_buckets
        first_ts = first_ether_ts or 0.0
        capture_mode = "ethernet_managed"
    else:
        empty = pd.DataFrame(columns=METADATA_COLUMNS + FEATURE_COLUMNS)
        empty.attrs["capture_mode"] = "empty"
        return empty

    if base_epoch_utc is not None:
        anchor = base_epoch_utc
    elif anonymize_timestamps:
        anchor = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    else:
        anchor = datetime.fromtimestamp(int(first_ts), tz=timezone.utc)

    rows: List[Dict[str, Any]] = []
    for win_idx in sorted(buckets.keys()):
        acc = buckets[win_idx]
        if acc.total_frames == 0:
            continue
        win_dt = anchor + timedelta(seconds=win_idx * window_sec)
        win_iso = win_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        feats, counts = acc.to_feature_dict(window_sec=window_sec)
        row: Dict[str, Any] = {
            "session_id": session_id,
            "window_start": win_iso,
            **feats,
        }
        if include_raw_counts:
            row["_window_index"] = win_idx
            row["_total_frames"] = counts["total_frames"]
            row["_deauth_frames"] = counts["deauth_frames"]
            row["_eapol_frames"] = counts["eapol_frames"]
            row["_arp_frames"] = counts["arp_frames"]
        rows.append(row)

    df = pd.DataFrame(rows)
    validate_traffic_csv_dataframe(df[METADATA_COLUMNS + FEATURE_COLUMNS], require_label=False)
    df.attrs["capture_mode"] = capture_mode
    if capture_mode == "802.11_monitor":
        # Diagnostic counters only. Keep identifiers, payloads and labels out of the model.
        df.attrs["capture_coverage"] = {
            "frames": sum(b.total_frames for b in buckets.values()),
            "rssi_frames": sum(len(b.rssi_values) for b in buckets.values()),
            "protected_data": sum(b.protected_data for b in buckets.values()),
            "auth_frames": sum(b.auth_frames for b in buckets.values()),
            "auth_nonzero": sum(b.auth_nonzero for b in buckets.values()),
            "eapol_frames": sum(b.eapol_frames for b in buckets.values()),
            "arp_frames": sum(b.arp_frames for b in buckets.values()),
        }
    return df


def find_latest_macos_sniffer_capture(
    search_dirs: Iterable[Path] = (Path("/var/tmp"), Path("/private/var/tmp")),
) -> Path:
    """Tìm tệp bắt gói 802.11 Monitor Mode mới nhất do macOS Wireless Diagnostics Sniffer tạo ra."""
    candidates: List[Path] = []
    seen: Set[Path] = set()
    for d in search_dirs:
        if not d.exists():
            continue
        for pattern in ("*.pcap", "*.wcap", "*.pcapng", "*.cap"):
            for f in d.glob(pattern):
                resolved = f.resolve()
                if resolved not in seen and f.is_file() and f.stat().st_size > 24:
                    seen.add(resolved)
                    candidates.append(f)
    if not candidates:
        raise FileNotFoundError(
            "Chưa tìm thấy tệp bắt gói nào trong /var/tmp. "
            "Hãy mở 'Wireless Diagnostics.app' -> Menu 'Window' -> 'Sniffer', bấm Start 15–20 giây rồi bấm Stop."
        )
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def main() -> None:
    """CLI bóc tách đặc trưng cửa sổ 1 giây và kiểm toán cấu hình AP sâu từ tệp .pcap/.pcapng/.wcap."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Trích xuất đặc trưng cửa sổ 1 giây IEEE 802.11 & thông tin bảo mật AP từ tệp PCAP."
    )
    parser.add_argument("pcap", type=Path, nargs="?", default=None, help="Đường dẫn tệp .pcap/.pcapng/.cap/.wcap.")
    parser.add_argument(
        "--latest-mac-sniffer",
        action="store_true",
        help="Tự động lấy tệp bắt gói 802.11 Monitor Mode mới nhất trong /var/tmp của macOS Wireless Diagnostics.",
    )
    parser.add_argument("-o", "--output", type=Path, required=True, help="Đường dẫn tệp .csv đầu ra.")
    parser.add_argument(
        "--session-id",
        type=str,
        default="live_capture_01",
        help="Mã phiên gán cho cột session_id (mặc định: live_capture_01).",
    )
    parser.add_argument(
        "--anonymize",
        action="store_true",
        help="Ẩn danh mốc thời gian về 2026-01-01T00:00:00Z.",
    )
    parser.add_argument(
        "--inspect-aps",
        action="store_true",
        help="In thêm bảng cấu hình bảo mật thực tế (RSN/WPA3/WPA2, 802.11w PMF, WPS) của các AP bắt được.",
    )
    args = parser.parse_args()

    if args.latest_mac_sniffer:
        pcap_path = find_latest_macos_sniffer_capture()
        print(f"Đã tìm thấy tệp Sniffer macOS mới nhất: {pcap_path} ({pcap_path.stat().st_size:,} bytes)")
    elif args.pcap is not None:
        pcap_path = args.pcap
    else:
        parser.error("Cần truyền đường dẫn tệp PCAP hoặc dùng cờ --latest-mac-sniffer.")

    if args.inspect_aps:
        aps = inspect_pcap_access_points(pcap_path)
        print(f"\nPhát hiện {len(aps)} Access Point từ khung 802.11 Beacon / Probe Response:")
        if aps:
            ap_df = pd.DataFrame(aps)
            print(ap_df.to_string(index=False))

    extracted = extract_windows_from_pcap(
        pcap_source=pcap_path,
        session_id=args.session_id,
        anonymize_timestamps=args.anonymize,
    )
    mode = extracted.attrs.get("capture_mode", "unknown")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    extracted.to_csv(args.output, index=False)
    print(f"\nChế độ khung phát hiện: {mode}")
    print(f"Đã trích xuất {len(extracted)} cửa sổ (1s) ra tệp: {args.output}")


if __name__ == "__main__":
    main()
