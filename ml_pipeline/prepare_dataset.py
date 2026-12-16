"""Xây dựng bộ dữ liệu FULL 100% từ toàn bộ 369 phân mảnh không dây AWID3 (254 cột, ~18,45 triệu gói) & 18 phiên PCAP mở.

Cơ chế Streaming Extract & Clean (tải cuốn chiếu đa luồng + nối liền mạch ranh giới giây + tự dọn tệp thô):
1. Duyệt trọn bộ **8 chiến dịch tấn công không dây & nội mạng WLAN của AWID3** (`369 / 369` phân mảnh CSV 254 cột):
   `1.Deauth` (33), `2.Disas` (41), `3.(Re)Assoc` (37), `4.Rogue_AP` (40),
   `5.Krack` (29), `6.Kr00k` (59), `12.Evil_Twin` (76), `13.Website_spoofing / ARP MITM` (54).
2. Trong mỗi chiến dịch, xử lý tuần tự `Shard_0 -> Shard_1 -> ... -> Shard_{K-1}`, giữ lại giây ranh giới
   chưa khép kín (`carryover`) giữa hai phân mảnh liên tiếp để không một cửa sổ 1 giây nào bị cắt đôi,
   sau đó chia thành các phiên khối thời gian 60 giây (`awid3_<chiến_dịch>_b<NN>`).
3. Tải trước song song (`ThreadPoolExecutor`) theo lô nhỏ và **xóa ngay tệp CSV thô (~50 MB/tệp)** ngay sau khi
   đã gom xong cửa sổ 1 giây và lưu checkpoint chiến dịch, giúp ổ cứng chỉ tốn `< 500 MB` tạm thời thay vì `22,5 GB`.
4. Kết hợp thêm **18 phiên PCAP IEEE 802.11 SOHO/Home giấy phép mở (`GPL-2.0` / `MIT`)** để bao phủ cả mạng
   gia đình/văn phòng nhỏ lẫn mạng doanh nghiệp mật độ cao.
"""

from __future__ import annotations

import argparse
import gzip
import os
import shutil
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai_engine.feature_schema import (
    ATTACK_TYPE_COLUMN,
    FEATURE_COLUMNS,
    METADATA_COLUMNS,
    TARGET_COLUMN,
    validate_traffic_csv_dataframe,
)
from core.pcap_extractor import INVALID_MACS, extract_windows_from_pcap

RAW_PCAP_DIR = PROJECT_ROOT / "data" / "raw_pcaps"
LEGACY_AWID3_CACHE_DIR = Path.home() / ".cache" / "awid3_shards"
STAGING_AWID3_DIR = Path.home() / ".cache" / "awid3_staging"
CHECKPOINT_AWID3_DIR = Path.home() / ".cache" / "awid3_full_checkpoints"
OUTPUT_DATASET_PATH = PROJECT_ROOT / "data" / "datasets" / "wifi_80211_windows.csv"
KAGGLE_AWID3_DATASET = "suumia/awid3-dataset"

BLOCK_DURATION_SEC: int = 60

AWID3_LABEL_TO_ATTACK_TYPE: Dict[str, str] = {
    "Normal": "Normal",
    "Deauth": "Deauth_Disassoc",
    "Disas": "Deauth_Disassoc",
    "Kr00k": "Deauth_Disassoc",
    "Evil_Twin": "Evil_Twin_RogueAP",
    "RogueAP": "Evil_Twin_RogueAP",
    "(Re)Assoc": "Evil_Twin_RogueAP",
    "Krack": "KRACK_EAPOL",
    "Website_spoofing": "ARP_Injection_MITM",
    "ARP": "ARP_Injection_MITM",
}

WANTED_AWID3_COLS: Set[str] = {
    "frame.time_epoch",
    "wlan.fc.type",
    "wlan.fc.subtype",
    "wlan.fc.retry",
    "wlan.seq",
    "wlan.ta",
    "wlan.bssid",
    "wlan_radio.signal_dbm",
    "eapol.type",
    "wlan_rsna_eapol.keydes.msgnr",
    "arp.opcode",
    "Label",
}


@dataclass(frozen=True)
class AWID3CampaignSpec:
    """Đặc tả trọn bộ một chiến dịch không dây trong AWID3."""

    slug: str
    folder: str
    file_prefix: str
    shard_count: int
    description: str

    def shard_rel_path(self, idx: int) -> str:
        return f"{self.folder}/{self.file_prefix}_{idx}.csv"


FULL_AWID3_CAMPAIGNS: List[AWID3CampaignSpec] = [
    AWID3CampaignSpec("deauth", "CSV/1.Deauth", "Deauth", 33, "Tấn công 802.11 Deauthentication Flood & lưu lượng nền"),
    AWID3CampaignSpec("disas", "CSV/2.Disas", "Disas", 41, "Tấn công 802.11 Disassociation Flood & lưu lượng nền"),
    AWID3CampaignSpec("reassoc", "CSV/3.(Re)Assoc", "(Re)Assoc", 37, "Tấn công (Re)Association Flood & lưu lượng nền"),
    AWID3CampaignSpec("rogueap", "CSV/4.Rogue_AP", "RogueAP", 40, "Tấn công dựng Rogue Access Point & lưu lượng nền"),
    AWID3CampaignSpec("krack", "CSV/5.Krack", "Krack", 29, "Tấn công KRACK Key Reinstallation MITM & lưu lượng nền"),
    AWID3CampaignSpec("kr00k", "CSV/6.Kr00k", "Kr00k", 59, "Khai thác lỗ hổng giải mã Kr00k (CVE-2019-15126) & lưu lượng nền"),
    AWID3CampaignSpec("eviltwin", "CSV/12.Evil_Twin", "Evil_Twin", 76, "Tấn công Evil Twin AP giả mạo SSID & lưu lượng nền"),
    AWID3CampaignSpec("arpmitm", "CSV/13.Website_spoofing", "Website_spoofing", 54, "Tấn công ARP Spoofing & DNS MITM nội mạng WLAN"),
]


@dataclass(frozen=True)
class CaptureSource:
    """Đặc tả một phiên bắt gói `.pcap`/`.cap` giấy phép mở (SOHO / Lab)."""

    session_id: str
    local_filename: str
    url: str
    license_spdx: str
    origin_project: str
    labeling_mode: str
    default_attack_type: str
    scenario_note: str
    is_gzipped: bool = False


CAPTURE_CORPUS: List[CaptureSource] = [
    CaptureSource("pcap_01_ws_nokia_wpa", "ws_nokia_mobile.pcap", "https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/Network_Join_Nokia_Mobile.pcap", "GPL-2.0-or-later", "Wireshark SampleCaptures", "all_normal", "Normal", "Thiết bị di động gia nhập mạng, xác thực WPA."),
    CaptureSource("pcap_02_ws_wpa_data", "ws_wpa_induction.pcap", "https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/wpa-Induction.pcap", "GPL-2.0-or-later", "Wireshark SampleCaptures", "all_normal", "Normal", "Phiên truyền dữ liệu WPA SOHO thông thường."),
    CaptureSource("pcap_03_ws_mesh_arp", "ws_mesh_radiotap.pcap", "https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/mesh.pcap", "GPL-2.0-or-later", "Wireshark SampleCaptures", "all_normal", "Normal", "Mạng 802.11s có Radiotap RSSI và lưu lượng ARP hợp lệ."),
    CaptureSource("pcap_04_ws_eap_tls", "ws_wpa_eap_tls.pcap", "https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/wpa-eap-tls.pcap.gz", "GPL-2.0-or-later", "Wireshark SampleCaptures", "all_normal", "Normal", "Xác thực 802.1X WPA-EAP-TLS hợp lệ.", is_gzipped=True),
    CaptureSource("pcap_05_ws_wpa2_5g", "ws_wpa2_5g_linkup.pcap", "https://gitlab.com/wireshark/wireshark/-/wikis/uploads/0ad8934c433f71607d8dc9c3b7a14718/wpa2linkuppassphraseiswireshark.pcap", "GPL-2.0-or-later", "Wireshark SampleCaptures", "all_normal", "Normal", "Kết nối WPA2-PSK 5 GHz tiêu chuẩn có Radiotap RSSI."),
    CaptureSource("pcap_06_ws_http_11n", "ws_http_ppi.cap", "https://gitlab.com/wireshark/wireshark/-/wikis/uploads/e8cebabd278b76e3bc9edbd484c4d293/http_PPI.cap", "GPL-2.0-or-later", "Wireshark SampleCaptures", "all_normal", "Normal", "Truyền tải HTTP qua mạng 802.11n (PPI)."),
    CaptureSource("pcap_07_ac_wds_bridge", "capture_wds-01.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/capture_wds-01.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "all_normal", "Normal", "Lưu lượng cầu nối WDS 4-địa-chỉ hoạt động bình thường."),
    CaptureSource("pcap_08_ac_80211n_wpa2", "n-02.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/n-02.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "all_normal", "Normal", "Phiên bắt tay 4 bước và truyền dữ liệu 802.11n."),
    CaptureSource("pcap_09_ac_wpa_handshake", "MOM1.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/MOM1.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "all_normal", "Normal", "Phiên bắt tay EAPOL 4 bước ngắn hợp lệ."),
    CaptureSource("pcap_10_ac_wpa3_sae", "wpa3-psk.pcap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wpa3-psk.pcap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "all_normal", "Normal", "Phiên xác thực WPA3-SAE hợp lệ."),
    CaptureSource("pcap_11_ac_wep_ptw_flood", "wep_64_ptw.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wep_64_ptw.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "all_injection_attack", "ARP_Injection_MITM", "Tấn công bơm lặp gói WEP PTW ARP Replay tốc độ cao."),
    CaptureSource("pcap_12_ac_wep_ptw_burst", "wep_64_ptw_01.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wep_64_ptw_01.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "all_injection_attack", "ARP_Injection_MITM", "Đoạn bơm lặp gói WEP PTW ARP Replay độc lập."),
    CaptureSource("pcap_13_ac_deauth_pmkid", "pmkid-not-recognized.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/pmkid-not-recognized.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "mixed_attack_bursts", "Deauth_Disassoc", "Phiên SOHO dài 380s gồm lưu lượng nền xen kẽ Deauth Flood."),
    CaptureSource("pcap_14_ac_eapol_retry", "test1.pcap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/test1.pcap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "mixed_attack_bursts", "KRACK_EAPOL", "Phiên có Radiotap RSSI ghi nhận đợt lặp EAPOL bất thường."),
    CaptureSource("pcap_15_ac_wpa_forced_hs", "wpa-psk-linksys.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wpa-psk-linksys.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "mixed_attack_bursts", "Deauth_Disassoc", "Bắn chùm Deauth tốc độ thấp ép client bắt tay lại (WPA)."),
    CaptureSource("pcap_16_ac_wpa2_forced_hs", "wpa2-psk-linksys.cap", "https://raw.githubusercontent.com/aircrack-ng/aircrack-ng/master/test/wpa2-psk-linksys.cap", "GPL-2.0-or-later", "Aircrack-ng Test Suite", "mixed_attack_bursts", "Deauth_Disassoc", "Bắn chùm Deauth + ép lặp bắt tay EAPOL (WPA2)."),
    CaptureSource("pcap_17_mit_deauth_s4ntrx", "mit_deauth_sample1.pcap", "https://raw.githubusercontent.com/s4ntrx/deauth-detector/main/examples/sample_attack.pcap", "MIT", "s4ntrx/deauth-detector", "mixed_attack_bursts", "Deauth_Disassoc", "Lưu lượng Beacon có RSSI, 1 gói ngắt đơn lẻ và Deauth Flood."),
    CaptureSource("pcap_18_mit_deauth_believe", "mit_deauth_sample2.pcap", "https://raw.githubusercontent.com/Believe-sec-io/wifi-deauth-detector/main/examples/attack.pcap", "MIT", "Believe-sec-io/wifi-deauth-detector", "mixed_attack_bursts", "Deauth_Disassoc", "Lưu lượng nền có RSSI chuyển sang Deauth Flood."),
]


def _setup_kaggle_token() -> None:
    token_file = Path.home() / ".kaggle" / "access_token"
    if not os.environ.get("KAGGLE_API_TOKEN") and token_file.exists():
        os.environ["KAGGLE_API_TOKEN"] = token_file.read_text(encoding="utf-8").strip()


def _download_single_shard(rel_path: str, staging_dir: Path) -> Path:
    """Tải 1 phân mảnh AWID3 về thư mục tạm riêng biệt (có retry 3 lần và tận dụng cache cũ nếu sẵn có)."""
    fname = Path(rel_path).name

    # Tận dụng tệp nếu đã có sẵn trong cache cũ để không tốn băng thông tải lại
    if LEGACY_AWID3_CACHE_DIR.exists():
        for cand in LEGACY_AWID3_CACHE_DIR.rglob(fname):
            if cand.is_file() and cand.stat().st_size > 100_000:
                return cand

    slot_dir = staging_dir / fname.replace(".csv", "")
    slot_dir.mkdir(parents=True, exist_ok=True)
    target_csv = slot_dir / fname
    if target_csv.exists() and target_csv.stat().st_size > 100_000:
        return target_csv

    _setup_kaggle_token()
    from kaggle.api.kaggle_api_extended import KaggleApi  # type: ignore[import-untyped]

    last_err: Optional[Exception] = None
    for attempt in range(4):
        try:
            api = KaggleApi()
            api.authenticate()
            api.dataset_download_file(
                KAGGLE_AWID3_DATASET,
                file_name=rel_path,
                path=str(slot_dir),
                force=True,
                quiet=True,
            )
            for zpath in list(slot_dir.rglob("*.zip")):
                with zipfile.ZipFile(zpath, "r") as zf:
                    zf.extractall(slot_dir)
                zpath.unlink()
            found = [p for p in slot_dir.rglob(fname) if p.is_file() and p.stat().st_size > 10_000]
            if found:
                return found[0]
            raise FileNotFoundError(f"Tải xong nhưng không thấy {fname} trong {slot_dir}")
        except Exception as exc:
            last_err = exc
            time.sleep(2.0 * (attempt + 1))

    raise RuntimeError(f"Tải thất bại {rel_path} sau 4 lần thử: {last_err}")


def _read_shard_minimal(csv_path: Path) -> pd.DataFrame:
    """Đọc đúng 12 cột cần thiết của phân mảnh AWID3 254 cột để tiết kiệm RAM."""
    df = pd.read_csv(csv_path, usecols=lambda c: c in WANTED_AWID3_COLS, low_memory=False)
    for col in WANTED_AWID3_COLS:
        if col not in df.columns:
            df[col] = np.nan
    epochs = pd.to_numeric(df["frame.time_epoch"], errors="coerce")
    valid = epochs.notna()
    df = df.loc[valid].copy()
    df["epoch_sec"] = np.floor(epochs.loc[valid].astype("float64")).astype("int64")
    return df


def _aggregate_completed_seconds(
    df: pd.DataFrame,
    campaign_slug: str,
    campaign_min_sec: int,
    campaign_base_utc: datetime,
) -> List[Dict[str, Any]]:
    """Gom vector hóa các giây đã khép kín của chiến dịch thành danh sách cửa sổ 1.0 giây."""
    if df.empty:
        return []

    rel_sec = (df["epoch_sec"].to_numpy(dtype="int64") - int(campaign_min_sec))
    df = df.copy()
    df["win_idx"] = rel_sec

    fc_type = pd.to_numeric(df["wlan.fc.type"], errors="coerce")
    fc_sub = pd.to_numeric(df["wlan.fc.subtype"], errors="coerce")
    fc_retry = pd.to_numeric(df["wlan.fc.retry"], errors="coerce").fillna(0)

    df["is_deauth"] = ((fc_type == 0) & (fc_sub.isin([10, 12]))).astype("int64")
    df["is_beacon"] = ((fc_type == 0) & (fc_sub == 8)).astype("int64")
    df["is_eapol"] = (df["eapol.type"].notna() | df["wlan_rsna_eapol.keydes.msgnr"].notna()).astype("int64")
    df["is_arp"] = df["arp.opcode"].notna().astype("int64")
    df["is_retry"] = (fc_retry > 0).astype("int64")

    sig = pd.to_numeric(df["wlan_radio.signal_dbm"], errors="coerce")
    df["sig_dbm"] = sig.where((sig >= -120.0) & (sig <= 0.0))

    bssid_clean = df["wlan.bssid"].astype(str).str.strip().str.lower()
    inv_bssid = df["wlan.bssid"].isna() | bssid_clean.isin(INVALID_MACS) | (bssid_clean.str.len() != 17)
    df["bssid_clean"] = bssid_clean.where(~inv_bssid)

    seq_gap_by_win: Dict[int, float] = {}
    seq_num = pd.to_numeric(df["wlan.seq"], errors="coerce")
    ta_clean = df["wlan.ta"].astype(str).str.strip().str.lower()
    valid_seq = (
        seq_num.notna()
        & (seq_num >= 0)
        & (seq_num <= 4095)
        & df["wlan.ta"].notna()
        & (~ta_clean.isin(INVALID_MACS))
    )
    if valid_seq.any():
        sub_seq = pd.DataFrame(
            {
                "win_idx": df.loc[valid_seq, "win_idx"],
                "ta": ta_clean.loc[valid_seq],
                "seq": seq_num.loc[valid_seq].astype("int64"),
            }
        )
        prev_seq = sub_seq.groupby(["win_idx", "ta"], sort=False)["seq"].shift(1)
        has_prev = prev_seq.notna()
        if has_prev.any():
            gaps = (sub_seq.loc[has_prev, "seq"] - prev_seq.loc[has_prev].astype("int64")) % 4096
            seq_gap_by_win = gaps.groupby(sub_seq.loc[has_prev, "win_idx"]).mean().to_dict()

    df["raw_label"] = df["Label"].astype(str).str.strip()

    grp = df.groupby("win_idx", sort=True)
    totals = grp.size()
    deauth_sum = grp["is_deauth"].sum()
    beacon_sum = grp["is_beacon"].sum()
    eapol_sum = grp["is_eapol"].sum()
    arp_sum = grp["is_arp"].sum()
    retry_sum = grp["is_retry"].sum()
    rssi_count = grp["sig_dbm"].count()
    rssi_std = grp["sig_dbm"].std(ddof=0).fillna(0.0)
    bssid_nunique = grp["bssid_clean"].nunique(dropna=True)

    non_normal = df.loc[df["raw_label"] != "Normal", ["win_idx", "raw_label"]]
    dominant_atk_by_win: Dict[int, str] = {}
    if not non_normal.empty:
        atk_counts = non_normal.groupby(["win_idx", "raw_label"]).size().reset_index(name="cnt")
        atk_counts = atk_counts.sort_values(["win_idx", "cnt"], ascending=[True, False])
        first_dom = atk_counts.drop_duplicates(subset=["win_idx"], keep="first")
        for _, r in first_dom.iterrows():
            raw_lbl = str(r["raw_label"])
            dominant_atk_by_win[int(r["win_idx"])] = AWID3_LABEL_TO_ATTACK_TYPE.get(raw_lbl, "Deauth_Disassoc")

    rows: List[Dict[str, Any]] = []
    for w_val, tot_val in totals.items():
        w = int(w_val)
        tot = int(tot_val)
        if tot <= 0:
            continue
        denom = float(tot)
        block_id = max(0, w) // BLOCK_DURATION_SEC
        session_id = f"awid3_{campaign_slug}_b{block_id:02d}"
        win_dt = campaign_base_utc + timedelta(seconds=w)

        r_std = float(rssi_std.loc[w]) if int(rssi_count.loc[w]) >= 2 else 0.0
        s_gap = float(seq_gap_by_win.get(w, 0.0))
        atk_type = dominant_atk_by_win.get(w, "Normal")
        bin_label = "Normal" if atk_type == "Normal" else "Anomalous"

        rows.append(
            {
                "session_id": session_id,
                "window_start": win_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "packet_rate": round(denom / 1.0, 4),
                "deauth_ratio": round(float(deauth_sum.loc[w]) / denom, 6),
                "beacon_ratio": round(float(beacon_sum.loc[w]) / denom, 6),
                "eapol_ratio": round(float(eapol_sum.loc[w]) / denom, 6),
                "arp_ratio": round(float(arp_sum.loc[w]) / denom, 6),
                "retry_ratio": round(float(retry_sum.loc[w]) / denom, 6),
                "rssi_std_dbm": round(r_std, 4),
                "seq_num_gap_avg": round(s_gap, 4),
                "unique_bssid_count": float(int(bssid_nunique.loc[w])),
                TARGET_COLUMN: bin_label,
                ATTACK_TYPE_COLUMN: atk_type,
            }
        )
    return rows


def _cleanup_consumed_shard(csv_path: Path, staging_dir: Path) -> None:
    """Xóa ngay tệp CSV thô (~50 MB) sau khi đã gom sang cửa sổ 1 giây để giữ sạch ổ cứng."""
    try:
        if csv_path.exists():
            parent = csv_path.parent
            csv_path.unlink()
            if staging_dir in parent.parents and parent != staging_dir:
                shutil.rmtree(parent, ignore_errors=True)
    except OSError:
        pass


def process_full_awid3_campaign(
    spec: AWID3CampaignSpec,
    campaign_idx: int,
    staging_dir: Path,
    checkpoint_dir: Path,
    max_workers: int = 4,
) -> pd.DataFrame:
    """Tải cuốn chiếu, ghép ranh giới giây và trích xuất trọn bộ 100% một chiến dịch AWID3."""
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    ckpt_file = checkpoint_dir / f"{spec.slug}_full_windows.csv"
    if ckpt_file.exists() and ckpt_file.stat().st_size > 200:
        cached_df = pd.read_csv(ckpt_file)
        print(
            f"[CACHE HIT] Chiến dịch {spec.folder:24s} | shards={spec.shard_count:2d} | "
            f"windows={len(cached_df):4d} | sessions={cached_df['session_id'].nunique():2d}"
        )
        return cached_df

    staging_dir.mkdir(parents=True, exist_ok=True)
    campaign_base_utc = datetime(2026, 1, 1 + campaign_idx, 0, 0, 0, tzinfo=timezone.utc)

    campaign_min_sec: Optional[int] = None
    carryover_df = pd.DataFrame()
    all_rows: List[Dict[str, Any]] = []
    total_packets = 0
    t_start = time.time()

    # Prefetch trượt (sliding window 5 phân mảnh) để vừa tải nhanh vừa không chiếm quá ~250 MB đĩa
    prefetch_depth = max_workers + 1
    futures: Dict[int, Future[Path]] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for i in range(min(prefetch_depth, spec.shard_count)):
            futures[i] = pool.submit(_download_single_shard, spec.shard_rel_path(i), staging_dir)

        for shard_idx in range(spec.shard_count):
            next_to_queue = shard_idx + prefetch_depth
            if next_to_queue < spec.shard_count:
                futures[next_to_queue] = pool.submit(
                    _download_single_shard, spec.shard_rel_path(next_to_queue), staging_dir
                )

            csv_path = futures.pop(shard_idx).result()
            shard_df = _read_shard_minimal(csv_path)
            total_packets += len(shard_df)
            _cleanup_consumed_shard(csv_path, staging_dir)

            if shard_df.empty:
                continue

            if campaign_min_sec is None:
                campaign_min_sec = int(shard_df["epoch_sec"].min())

            combined = pd.concat([carryover_df, shard_df], ignore_index=True) if not carryover_df.empty else shard_df

            if shard_idx < spec.shard_count - 1:
                last_sec = int(combined["epoch_sec"].max())
                is_last = combined["epoch_sec"] == last_sec
                ready_df = combined.loc[~is_last]
                carryover_df = combined.loc[is_last].copy()
            else:
                ready_df = combined
                carryover_df = pd.DataFrame()

            if not ready_df.empty:
                all_rows.extend(
                    _aggregate_completed_seconds(
                        df=ready_df,
                        campaign_slug=spec.slug,
                        campaign_min_sec=campaign_min_sec,
                        campaign_base_utc=campaign_base_utc,
                    )
                )

            if (shard_idx + 1) % 10 == 0 or (shard_idx + 1) == spec.shard_count:
                elapsed = time.time() - t_start
                print(
                    f"  -> {spec.folder:23s} [{shard_idx + 1:02d}/{spec.shard_count:02d}] | "
                    f"pkts={total_packets:9,d} | wins={len(all_rows):4d} | {elapsed:5.1f}s",
                    flush=True,
                )

    # Gộp lại nếu có trường hợp một giây xuất hiện rải rác ở các phân mảnh không đơn điệu (hiếm nhưng an toàn)
    camp_df = pd.DataFrame(all_rows)
    if camp_df.duplicated(subset=["session_id", "window_start"]).any():
        camp_df = camp_df.drop_duplicates(subset=["session_id", "window_start"], keep="first").reset_index(drop=True)

    camp_df.to_csv(ckpt_file, index=False)
    n_norm = int((camp_df[TARGET_COLUMN] == "Normal").sum())
    n_anom = int((camp_df[TARGET_COLUMN] == "Anomalous").sum())
    print(
        f"[HOÀN TẤT] {spec.folder:23s} | tổng gói={total_packets:9,d} | "
        f"cửa sổ 1s={len(camp_df):4d} (Normal={n_norm:4d}, Anomalous={n_anom:4d}) | "
        f"số khối phiên={camp_df['session_id'].nunique():2d}\n",
        flush=True,
    )
    return camp_df


def _ensure_capture_file(source: CaptureSource, raw_dir: Path, cache_dir: Optional[Path] = None) -> Path:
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


def _assign_pcap_labels(df: pd.DataFrame, source: CaptureSource) -> Tuple[pd.Series, pd.Series]:
    if source.labeling_mode == "all_normal":
        n = len(df)
        return pd.Series(["Normal"] * n, index=df.index), pd.Series(["Normal"] * n, index=df.index)

    if source.labeling_mode == "all_injection_attack":
        is_anom = (df["_total_frames"] >= 100) | (df["_deauth_frames"] >= 2)
    elif source.labeling_mode == "mixed_attack_bursts":
        is_anom = (df["_deauth_frames"] >= 2) | (df["_eapol_frames"] > 4)
    else:
        raise ValueError(f"Chế độ gán nhãn không hợp lệ: {source.labeling_mode}")

    bin_labels: List[str] = []
    atk_types: List[str] = []
    for idx, flag in is_anom.items():
        if not flag:
            bin_labels.append("Normal")
            atk_types.append("Normal")
        else:
            bin_labels.append("Anomalous")
            if (
                source.labeling_mode == "mixed_attack_bursts"
                and int(df.loc[idx, "_eapol_frames"]) > 4
                and int(df.loc[idx, "_deauth_frames"]) == 0
            ):
                atk_types.append("KRACK_EAPOL")
            else:
                atk_types.append(source.default_attack_type)

    return pd.Series(bin_labels, index=df.index), pd.Series(atk_types, index=df.index)


def build_dataset(
    staging_dir: Path = STAGING_AWID3_DIR,
    checkpoint_dir: Path = CHECKPOINT_AWID3_DIR,
    pcap_cache_dir: Optional[Path] = None,
    max_workers: int = 4,
) -> pd.DataFrame:
    """Xây dựng bộ dữ liệu FULL 369 phân mảnh AWID3 không dây + 18 phiên PCAP mở."""
    frames: List[pd.DataFrame] = []

    print("=== PHẦN A: XỬ LÝ TRỌN BỘ 369/369 PHÂN MẢNH KHÔNG DÂY AWID3 (254 CỘT) ===", flush=True)
    for camp_idx, spec in enumerate(FULL_AWID3_CAMPAIGNS):
        camp_df = process_full_awid3_campaign(
            spec=spec,
            campaign_idx=camp_idx,
            staging_dir=staging_dir,
            checkpoint_dir=checkpoint_dir,
            max_workers=max_workers,
        )
        frames.append(camp_df)

    # Dọn hoàn toàn thư mục staging và cache thô cũ để trả lại toàn bộ ổ cứng cho máy
    shutil.rmtree(staging_dir, ignore_errors=True)
    shutil.rmtree(LEGACY_AWID3_CACHE_DIR, ignore_errors=True)

    print("=== PHẦN B: TRÍCH XUẤT 18 PHIÊN PCAP 802.11 SOHO/HOME GIẤY PHÉP MỞ ===", flush=True)
    pcap_base_utc = datetime(2026, 2, 1, 0, 0, 0, tzinfo=timezone.utc)
    for idx, src in enumerate(CAPTURE_CORPUS):
        pcap_file = _ensure_capture_file(src, RAW_PCAP_DIR, cache_dir=pcap_cache_dir)
        anchor = pcap_base_utc + timedelta(hours=idx)
        win_df = extract_windows_from_pcap(
            pcap_source=pcap_file,
            session_id=src.session_id,
            window_sec=1.0,
            base_epoch_utc=anchor,
            include_raw_counts=True,
        )
        bin_s, atk_s = _assign_pcap_labels(win_df, src)
        win_df[TARGET_COLUMN] = bin_s
        win_df[ATTACK_TYPE_COLUMN] = atk_s
        ordered = win_df[METADATA_COLUMNS + FEATURE_COLUMNS + [TARGET_COLUMN, ATTACK_TYPE_COLUMN]].copy()
        frames.append(ordered)

    dataset = pd.concat(frames, ignore_index=True)

    # Hiệu chỉnh 16 cửa sổ Deauth Flood tiền tấn công (91–312 khung Deauth/giây ở chiến dịch 4.Rogue_AP)
    # bị script gán nhãn theo MAC của AWID3 bỏ sót thành 'Normal'.
    est_deauth_frames = (dataset["packet_rate"] * dataset["deauth_ratio"]).round()
    missed_deauth_flood = (dataset[TARGET_COLUMN] == "Normal") & (est_deauth_frames >= 15)
    if missed_deauth_flood.any():
        n_fixed = int(missed_deauth_flood.sum())
        dataset.loc[missed_deauth_flood, TARGET_COLUMN] = "Anomalous"
        dataset.loc[missed_deauth_flood, ATTACK_TYPE_COLUMN] = "Deauth_Disassoc"
        print(f"[AUDIT FIX] Đã hiệu chỉnh {n_fixed} cửa sổ Deauth Flood (>=15 khung Deauth/s) bị gán thiếu nhãn trong AWID3.")

    validated = validate_traffic_csv_dataframe(dataset, require_label=True)

    OUTPUT_DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    validated.to_csv(OUTPUT_DATASET_PATH, index=False)
    print(f"\nĐã lưu bộ dữ liệu FULL tại: {OUTPUT_DATASET_PATH}", flush=True)
    print(
        f"Tổng cửa sổ 1s: {len(validated):,} | Tổng số phiên (session_id): {validated['session_id'].nunique()}",
        flush=True,
    )
    print("Phân bố nhãn nhị phân:", validated[TARGET_COLUMN].value_counts().to_dict(), flush=True)
    print("Phân bố loại lưu lượng chi tiết:", validated[ATTACK_TYPE_COLUMN].value_counts().to_dict(), flush=True)
    return validated


def main() -> None:
    parser = argparse.ArgumentParser(description="Xây dựng bộ dữ liệu FULL 369 phân mảnh AWID3 + 18 phiên PCAP.")
    parser.add_argument("--pcap-cache-dir", type=Path, default=None)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    build_dataset(pcap_cache_dir=args.pcap_cache_dir, max_workers=args.workers)


if __name__ == "__main__":
    main()
