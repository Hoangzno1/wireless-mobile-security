"""Tải các phiên bắt gói IEEE 802.11 giấy phép mở (GPL-2.0 / MIT) và trích xuất tập dữ liệu CSV.

Quy tắc đảm bảo tính toàn vẹn & bảo vệ dữ liệu:
1. Chỉ sử dụng các tệp bắt gói 802.11 thực tế từ các kho mã nguồn mở có giấy phép rõ ràng
   (`aircrack-ng` GPL-2.0, `Wireshark SampleCaptures` GPL-2.0, `s4ntrx/deauth-detector` MIT,
   `Believe-sec-io/wifi-deauth-detector` MIT).
2. Tệp `.pcap`/`.cap` thô chỉ lưu cục bộ tại `data/raw_pcaps/` (đã cấu hình trong `.gitignore`,
   tuyệt đối không commit lên Git).
3. Nhãn `Normal` / `Anomalous` được gán theo nguồn gốc kịch bản thu thập (provenance):
   - 10 phiên tham chiếu hợp lệ (kết nối WPA/WPA2/WPA3/802.1X EAP-TLS, WDS, 802.11s Mesh):
     100% cửa sổ mang nhãn `Normal` (bao gồm cả gói Deauth đơn lẻ khi client tự ngắt kết nối
     và bắt tay EAPOL 4 bước hợp lệ).
   - 2 phiên tấn công bơm gói WEP PTW ARP Replay (`aireplay-ng -3`): các cửa sổ đang bơm gói
     liên tục mang nhãn `Anomalous`.
   - 6 phiên ghi hỗn hợp (nền lưu lượng bình thường xen kẽ các đợt tấn công `aireplay-ng -0`
     Deauth Flood hoặc lặp/ép bắt tay EAPOL bất thường): chỉ các cửa sổ nằm trong đợt tấn công
     (`deauth_frames >= 2` hoặc `eapol_frames > 4`) mang nhãn `Anomalous`, các cửa sổ nền còn lại
     (kể cả cửa sổ kiểm thử 1 gói ngắt kết nối đơn lẻ) mang nhãn `Normal`.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import shutil
import sys
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai_engine.feature_schema import (
    FEATURE_COLUMNS,
    METADATA_COLUMNS,
    TARGET_COLUMN,
    validate_traffic_csv_dataframe,
)
from core.pcap_extractor import extract_windows_from_pcap

RAW_PCAP_DIR = PROJECT_ROOT / "data" / "raw_pcaps"
OUTPUT_DATASET_PATH = PROJECT_ROOT / "data" / "datasets" / "wifi_80211_windows.csv"


@dataclass(frozen=True)
class CaptureSource:
    """Thông tin nguồn gốc, giấy phép và quy tắc nhãn provenance của một phiên capture."""

    session_id: str
    local_filename: str
    url: str
    license_spdx: str
    origin_project: str
    labeling_mode: str  # "all_normal" | "all_injection_attack" | "mixed_attack_bursts"
    scenario_note: str
    is_gzipped: bool = False


CAPTURE_CORPUS: List[CaptureSource] = [
    # --- 10 Phiên lưu lượng hợp lệ tham chiếu (100% Normal provenance) ---
    CaptureSource(
        session_id="sess_01_ws_nokia_wpa",
        local_filename="ws_nokia_mobile.pcap",
        url="https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/Network_Join_Nokia_Mobile.pcap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Wireshark SampleCaptures",
        labeling_mode="all_normal",
        scenario_note="Thiết bị di động gia nhập mạng, xác thực WPA và truyền dữ liệu bình thường.",
    ),
    CaptureSource(
        session_id="sess_02_ws_wpa_data",
        local_filename="ws_wpa_induction.pcap",
        url="https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/wpa-Induction.pcap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Wireshark SampleCaptures",
        labeling_mode="all_normal",
        scenario_note="Phiên truyền dữ liệu WPA thông thường giữa client và AP.",
    ),
    CaptureSource(
        session_id="sess_03_ws_mesh_arp",
        local_filename="ws_mesh_radiotap.pcap",
        url="https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/mesh.pcap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Wireshark SampleCaptures",
        labeling_mode="all_normal",
        scenario_note="Mạng 802.11s có Radiotap RSSI và lưu lượng ARP không mã hóa hợp lệ.",
    ),
    CaptureSource(
        session_id="sess_04_ws_eap_tls",
        local_filename="ws_wpa_eap_tls.pcap",
        url="https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/wpa-eap-tls.pcap.gz",
        license_spdx="GPL-2.0-or-later",
        origin_project="Wireshark SampleCaptures",
        labeling_mode="all_normal",
        scenario_note="Xác thực doanh nghiệp 802.1X WPA-EAP-TLS và đổi khóa định kỳ hợp lệ.",
        is_gzipped=True,
    ),
    CaptureSource(
        session_id="sess_05_ws_wpa2_5g",
        local_filename="ws_wpa2_5g_linkup.pcap",
        url="https://gitlab.com/wireshark/wireshark/-/wikis/uploads/0ad8934c433f71607d8dc9c3b7a14718/wpa2linkuppassphraseiswireshark.pcap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Wireshark SampleCaptures",
        labeling_mode="all_normal",
        scenario_note="Quá trình kết nối WPA2-PSK 5 GHz tiêu chuẩn có Radiotap RSSI.",
    ),
    CaptureSource(
        session_id="sess_06_ws_http_11n",
        local_filename="ws_http_ppi.cap",
        url="https://gitlab.com/wireshark/wireshark/-/wikis/uploads/e8cebabd278b76e3bc9edbd484c4d293/http_PPI.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Wireshark SampleCaptures",
        labeling_mode="all_normal",
        scenario_note="Truyền tải HTTP thông thường qua mạng 802.11n.",
    ),
    CaptureSource(
        session_id="sess_07_ac_wds_bridge",
        local_filename="capture_wds-01.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/capture_wds-01.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="all_normal",
        scenario_note="Lưu lượng cầu nối không dây WDS 4-địa-chỉ hoạt động bình thường.",
    ),
    CaptureSource(
        session_id="sess_08_ac_80211n_wpa2",
        local_filename="n-02.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/n-02.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="all_normal",
        scenario_note="Phiên bắt tay 4 bước và truyền dữ liệu chuẩn 802.11n.",
    ),
    CaptureSource(
        session_id="sess_09_ac_wpa_handshake",
        local_filename="MOM1.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/MOM1.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="all_normal",
        scenario_note="Phiên xác thực EAPOL 4-way Handshake ngắn không có tấn công ngập lụt.",
    ),
    CaptureSource(
        session_id="sess_10_ac_wpa3_sae",
        local_filename="wpa3-psk.pcap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wpa3-psk.pcap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="all_normal",
        scenario_note="Phiên xác thực WPA3-SAE hợp lệ.",
    ),
    # --- 2 Phiên tấn công bơm gói WEP PTW ARP Replay (aireplay-ng -3) ---
    CaptureSource(
        session_id="sess_11_ac_wep_ptw_flood",
        local_filename="wep_64_ptw.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wep_64_ptw.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="all_injection_attack",
        scenario_note="Tấn công bơm lặp gói WEP PTW (aireplay-ng ARP replay + Deauth) tốc độ cao.",
    ),
    CaptureSource(
        session_id="sess_12_ac_wep_ptw_burst",
        local_filename="wep_64_ptw_01.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wep_64_ptw_01.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="all_injection_attack",
        scenario_note="Đoạn bơm gói WEP PTW cường độ cao độc lập (~637 frames/s).",
    ),
    # --- 6 Phiên hỗn hợp có các đợt tấn công Deauth Flood / ép bắt tay EAPOL ---
    CaptureSource(
        session_id="sess_13_ac_deauth_pmkid",
        local_filename="pmkid-not-recognized.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/pmkid-not-recognized.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="mixed_attack_bursts",
        scenario_note="Phiên dài 380s gồm lưu lượng nền xen kẽ nhiều đợt tấn công Deauth Flood.",
    ),
    CaptureSource(
        session_id="sess_14_ac_eapol_retry",
        local_filename="test1.pcap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/test1.pcap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="mixed_attack_bursts",
        scenario_note="Phiên có Radiotap RSSI ghi nhận các đợt lặp khung xác thực EAPOL bất thường.",
    ),
    CaptureSource(
        session_id="sess_15_ac_wpa_forced_hs",
        local_filename="wpa-psk-linksys.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wpa-psk-linksys.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="mixed_attack_bursts",
        scenario_note=" Tấn công bắn chùm Deauth ép client xác thực lại trên mạng WPA-PSK.",
    ),
    CaptureSource(
        session_id="sess_16_ac_wpa2_forced_hs",
        local_filename="wpa2-psk-linksys.cap",
        url="https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wpa2-psk-linksys.cap",
        license_spdx="GPL-2.0-or-later",
        origin_project="Aircrack-ng Test Suite",
        labeling_mode="mixed_attack_bursts",
        scenario_note="Tấn công bắn chùm Deauth và ép lặp bắt tay EAPOL trên mạng WPA2-PSK.",
    ),
    CaptureSource(
        session_id="sess_17_mit_deauth_s4ntrx",
        local_filename="mit_deauth_sample1.pcap",
        url="https://raw.githubusercontent.com/s4ntrx/deauth-detector/main/examples/sample_attack.pcap",
        license_spdx="MIT",
        origin_project="s4ntrx/deauth-detector",
        labeling_mode="mixed_attack_bursts",
        scenario_note="Lưu lượng Beacon nền có RSSI, 1 gói ngắt đơn lẻ hợp lệ và đợt Deauth Flood.",
    ),
    CaptureSource(
        session_id="sess_18_mit_deauth_believe",
        local_filename="mit_deauth_sample2.pcap",
        url="https://raw.githubusercontent.com/Believe-sec-io/wifi-deauth-detector/main/examples/attack.pcap",
        license_spdx="MIT",
        origin_project="Believe-sec-io/wifi-deauth-detector",
        labeling_mode="mixed_attack_bursts",
        scenario_note="Lưu lượng nền có Radiotap RSSI chuyển sang đợt tấn công Deauth Flood.",
    ),
]


def _ensure_capture_file(source: CaptureSource, raw_dir: Path, cache_dir: Path | None = None) -> Path:
    """Đảm bảo tệp capture tồn tại ở `raw_dir`, ưu tiên copy từ `cache_dir` nếu có."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    target = raw_dir / source.local_filename
    if target.exists() and target.stat().st_size > 0:
        return target

    if cache_dir is not None:
        cached = cache_dir / source.local_filename
        if cached.exists() and cached.stat().st_size > 0:
            shutil.copy2(cached, target)
            return target

    req = urllib.request.Request(source.url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = resp.read()
    if source.is_gzipped:
        payload = gzip.decompress(payload)
    target.write_bytes(payload)
    return target


def _assign_provenance_labels(df: pd.DataFrame, mode: str) -> pd.Series:
    """Gán nhãn `Normal` / `Anomalous` dựa trên kịch bản thu thập của phiên."""
    if mode == "all_normal":
        return pd.Series(["Normal"] * len(df), index=df.index)
    if mode == "all_injection_attack":
        # Trong phiên aireplay-ng -3 WEP PTW flood, các cửa sổ bơm gói tốc độ cao hoặc bắn deauth là Anomalous
        is_anom = (df["_total_frames"] >= 100) | (df["_deauth_frames"] >= 2)
        return pd.Series(["Anomalous" if flag else "Normal" for flag in is_anom], index=df.index)
    if mode == "mixed_attack_bursts":
        # Phân biệt đợt tấn công thực sự (chùm >=2 khung Deauth/s hoặc lặp >4 khung EAPOL/s vượt quá 4-way handshake)
        # với lưu lượng nền và trường hợp 1 khung Deauth ngắt kết nối đơn lẻ hợp lệ.
        is_anom = (df["_deauth_frames"] >= 2) | (df["_eapol_frames"] > 4)
        return pd.Series(["Anomalous" if flag else "Normal" for flag in is_anom], index=df.index)
    raise ValueError(f"Chế độ gán nhãn không xác định: {mode}")


def build_dataset(cache_dir: Path | None = None) -> pd.DataFrame:
    """Trích xuất toàn bộ 18 phiên capture 802.11 thành bảng đặc trưng chuẩn hóa."""
    frames: List[pd.DataFrame] = []
    base_anchor = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    for idx, src in enumerate(CAPTURE_CORPUS):
        pcap_file = _ensure_capture_file(src, RAW_PCAP_DIR, cache_dir=cache_dir)
        sha256_short = hashlib.sha256(pcap_file.read_bytes()).hexdigest()[:12]
        session_anchor = base_anchor + timedelta(hours=idx)

        win_df = extract_windows_from_pcap(
            pcap_path=pcap_file,
            session_id=src.session_id,
            window_sec=1.0,
            base_epoch_utc=session_anchor,
            include_raw_counts=True,
        )
        win_df[TARGET_COLUMN] = _assign_provenance_labels(win_df, src.labeling_mode)
        ordered = win_df[METADATA_COLUMNS + FEATURE_COLUMNS + [TARGET_COLUMN]].copy()
        frames.append(ordered)

        n_norm = int((ordered[TARGET_COLUMN] == "Normal").sum())
        n_anom = int((ordered[TARGET_COLUMN] == "Anomalous").sum())
        print(
            f"[{idx + 1:02d}/18] {src.session_id:27s} | sha256={sha256_short} | "
            f"windows={len(ordered):3d} (Normal={n_norm:3d}, Anomalous={n_anom:3d})"
        )

    dataset = pd.concat(frames, ignore_index=True)
    validated = validate_traffic_csv_dataframe(dataset, require_label=True)

    OUTPUT_DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    validated.to_csv(OUTPUT_DATASET_PATH, index=False)
    print(f"\nĐã lưu tập dữ liệu tại: {OUTPUT_DATASET_PATH}")
    print(
        f"Tổng cửa sổ: {len(validated)} | Số phiên: {validated['session_id'].nunique()} | "
        f"Phân bố nhãn: {validated[TARGET_COLUMN].value_counts().to_dict()}"
    )
    return validated


def main() -> None:
    parser = argparse.ArgumentParser(description="Tải và trích xuất tập dữ liệu cửa sổ 1 giây IEEE 802.11.")
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Thư mục chứa sẵn các tệp PCAP đã tải để tránh tải lại qua mạng.",
    )
    args = parser.parse_args()
    build_dataset(cache_dir=args.cache_dir)


if __name__ == "__main__":
    main()
