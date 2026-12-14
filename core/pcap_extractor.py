"""Bộ trích xuất đặc trưng cửa sổ thời gian 1 giây từ tệp bắt gói IEEE 802.11 (.pcap/.cap).

Tuân thủ đúng lược đồ 9 đặc trưng trong `ai_engine/feature_schema.py`:
- Xử lý streaming bằng `Scapy PcapReader` để tiết kiệm bộ nhớ.
- Xác định đúng địa chỉ BSSID theo cặp cờ `ToDS` / `FromDS` của chuẩn IEEE 802.11.
- Tính khoảng nhảy `Sequence Number` 12-bit (modulo 4096) tách biệt cho từng MAC phát (`addr2`).
- Ẩn danh mốc thời gian bắt đầu phiên về gốc chuẩn hóa UTC để không lộ thời điểm thu thập thực.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
import pandas as pd
from scapy.layers.dot11 import (  # type: ignore[import-untyped]
    Dot11,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Disas,
    RadioTap,
)
from scapy.layers.eap import EAPOL  # type: ignore[import-untyped]
from scapy.layers.l2 import ARP  # type: ignore[import-untyped]
from scapy.utils import PcapReader  # type: ignore[import-untyped]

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


def extract_bssid_80211(dot11: Any) -> Optional[str]:
    """Trích xuất địa chỉ BSSID từ header IEEE 802.11 dựa trên cờ ToDS và FromDS.

    Theo đặc tả IEEE 802.11 MAC Header:
    - ToDS=0, FromDS=0 (Management / Control / IBSS): Addr3 là BSSID (Control frame có thể không có Addr3).
    - ToDS=0, FromDS=1 (Downlink từ AP xuống STA): Addr2 là BSSID.
    - ToDS=1, FromDS=0 (Uplink từ STA lên AP): Addr1 là BSSID.
    - ToDS=1, FromDS=1 (WDS 4-address mesh/bridge): Addr2 là BSSID phát không dây.
    """
    frame_type = int(getattr(dot11, "type", -1))
    # Control frames (type == 1) không mang trường BSSID chuẩn 3-địa-chỉ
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


class _WindowAccumulator:
    """Bộ tích lũy thống kê cho một cửa sổ thời gian 1 giây."""

    __slots__ = (
        "total_frames",
        "deauth_frames",
        "beacon_frames",
        "eapol_frames",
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
        self.arp_frames: int = 0
        self.retry_frames: int = 0
        self.rssi_values: List[float] = []
        self.last_seq_by_ta: Dict[str, int] = {}
        self.seq_gaps: List[int] = []
        self.bssids: Set[str] = set()

    def add_packet(self, pkt: Any) -> None:
        dot11 = pkt[Dot11]
        self.total_frames += 1

        fc = int(getattr(dot11, "FCfield", 0))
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

        # Sequence Control (16-bit): 4 bit thấp là Fragment Number, 12 bit cao là Sequence Number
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
    pcap_path: str | Path,
    session_id: str,
    window_sec: float = WINDOW_DURATION_SEC,
    base_epoch_utc: Optional[datetime] = None,
    include_raw_counts: bool = False,
) -> pd.DataFrame:
    """Đọc tệp `.pcap` / `.cap` 802.11 và trích xuất bảng đặc trưng theo cửa sổ `window_sec`.

    Tham số:
    - `pcap_path`: Đường dẫn tới tệp bắt gói.
    - `session_id`: Mã định danh phiên đã ẩn danh.
    - `window_sec`: Độ dài cửa sổ thời gian tính bằng giây (mặc định 1.0s).
    - `base_epoch_utc`: Gốc thời gian chuẩn hóa để ẩn danh thời điểm thu thập thực.
      Mặc định dùng `2026-01-01T00:00:00Z`.
    - `include_raw_counts`: Nếu `True`, trả kèm các cột `_deauth_frames`, `_eapol_frames`,
      `_total_frames` phục vụ đối chiếu nhãn ground-truth khi xây dựng bộ dữ liệu.
    """
    path = Path(pcap_path)
    if not path.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp bắt gói: {path}")
    if window_sec <= 0:
        raise ValueError("window_sec phải lớn hơn 0.")

    anchor = base_epoch_utc or datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    buckets: Dict[int, _WindowAccumulator] = defaultdict(_WindowAccumulator)
    first_ts: Optional[float] = None

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            if not pkt.haslayer(Dot11):
                continue
            pkt_time = float(pkt.time)
            if first_ts is None:
                first_ts = pkt_time
            rel_sec = max(0.0, pkt_time - first_ts)
            win_idx = int(rel_sec // window_sec)
            buckets[win_idx].add_packet(pkt)

    if not buckets:
        return pd.DataFrame(columns=METADATA_COLUMNS + FEATURE_COLUMNS)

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
        rows.append(row)

    df = pd.DataFrame(rows)
    # Xác thực schema 9 đặc trưng + metadata trước khi trả về
    validate_traffic_csv_dataframe(df[METADATA_COLUMNS + FEATURE_COLUMNS], require_label=False)
    return df


def main() -> None:
    """CLI chuyển đổi nhanh một tệp .pcap/.cap 802.11 bất kỳ sang tệp CSV cửa sổ 1 giây cho Tab 2."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Trích xuất đặc trưng cửa sổ 1 giây IEEE 802.11 từ tệp .pcap/.cap sang CSV."
    )
    parser.add_argument("pcap", type=Path, help="Đường dẫn tệp .pcap hoặc .cap đầu vào.")
    parser.add_argument("-o", "--output", type=Path, required=True, help="Đường dẫn tệp .csv đầu ra.")
    parser.add_argument(
        "--session-id",
        type=str,
        default="custom_capture_01",
        help="Mã phiên ẩn danh gán cho cột session_id (mặc định: custom_capture_01).",
    )
    parser.add_argument(
        "--window-sec",
        type=float,
        default=WINDOW_DURATION_SEC,
        help="Độ dài cửa sổ tính bằng giây (mặc định: 1.0).",
    )
    args = parser.parse_args()

    extracted = extract_windows_from_pcap(
        pcap_path=args.pcap,
        session_id=args.session_id,
        window_sec=args.window_sec,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    extracted.to_csv(args.output, index=False)
    print(f"Đã trích xuất {len(extracted)} cửa sổ (1s) ra tệp: {args.output}")


if __name__ == "__main__":
    main()
