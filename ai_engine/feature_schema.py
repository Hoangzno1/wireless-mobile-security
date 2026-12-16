"""Định nghĩa lược đồ đặc trưng cửa sổ 1 giây cho phân tích lưu lượng IEEE 802.11.

Tệp này khóa cứng hợp đồng dữ liệu (data contract) giữa:
- Bước trích xuất & huấn luyện mô hình (`ml_pipeline/`),
- Bộ dự đoán (`ai_engine/predictor.py`),
- Giao diện tải CSV ở Tab 2 (`ui/tab_traffic_analyzer.py`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

FEATURE_SCHEMA_VERSION: str = "80211-win1s-v1"
WINDOW_DURATION_SEC: float = 1.0

METADATA_COLUMNS: List[str] = [
    "session_id",
    "window_start",
]

FEATURE_COLUMNS: List[str] = [
    "packet_rate",
    "deauth_ratio",
    "beacon_ratio",
    "eapol_ratio",
    "arp_ratio",
    "retry_ratio",
    "rssi_std_dbm",
    "seq_num_gap_avg",
    "unique_bssid_count",
]

TARGET_COLUMN: str = "label"
CLASS_LABELS: List[str] = ["Normal", "Anomalous"]

ATTACK_TYPE_COLUMN: str = "attack_type"
ATTACK_TYPE_CLASSES: List[str] = [
    "Normal",
    "Deauth_Disassoc",
    "Evil_Twin_RogueAP",
    "KRACK_EAPOL",
    "ARP_Injection_MITM",
]


@dataclass(frozen=True)
class FeatureSpec:
    """Đặc tả kỹ thuật của một cột đặc trưng lưu lượng 802.11."""

    name: str
    dtype: str
    unit: str
    min_value: float
    max_value: Optional[float]
    denominator: str
    zero_window_default: float
    description: str


FEATURE_SPECS: Dict[str, FeatureSpec] = {
    "packet_rate": FeatureSpec(
        name="packet_rate",
        dtype="float64",
        unit="frames/s",
        min_value=0.0,
        max_value=None,
        denominator="Độ dài cửa sổ thời gian cố định (1.0 giây)",
        zero_window_default=0.0,
        description="Tổng số khung 802.11 thu được trong cửa sổ 1 giây chia cho 1.0s.",
    ),
    "deauth_ratio": FeatureSpec(
        name="deauth_ratio",
        dtype="float64",
        unit="ratio [0, 1]",
        min_value=0.0,
        max_value=1.0,
        denominator="Tổng số khung trong cửa sổ (total_frames)",
        zero_window_default=0.0,
        description=(
            "Tỷ lệ khung quản lý ngắt kết nối (802.11 Deauthentication subtype 12 "
            "và Disassociation subtype 10) trên tổng số khung của cửa sổ."
        ),
    ),
    "beacon_ratio": FeatureSpec(
        name="beacon_ratio",
        dtype="float64",
        unit="ratio [0, 1]",
        min_value=0.0,
        max_value=1.0,
        denominator="Tổng số khung trong cửa sổ (total_frames)",
        zero_window_default=0.0,
        description="Tỷ lệ khung quảng bá 802.11 Beacon (Management subtype 8) trên tổng số khung.",
    ),
    "eapol_ratio": FeatureSpec(
        name="eapol_ratio",
        dtype="float64",
        unit="ratio [0, 1]",
        min_value=0.0,
        max_value=1.0,
        denominator="Tổng số khung trong cửa sổ (total_frames)",
        zero_window_default=0.0,
        description="Tỷ lệ khung xác thực EAPOL (EtherType 0x888E / 4-way Handshake) trên tổng số khung.",
    ),
    "arp_ratio": FeatureSpec(
        name="arp_ratio",
        dtype="float64",
        unit="ratio [0, 1]",
        min_value=0.0,
        max_value=1.0,
        denominator="Tổng số khung trong cửa sổ (total_frames)",
        zero_window_default=0.0,
        description=(
            "Tỷ lệ khung ARP (EtherType 0x0806) quan sát được ở tầng LLC/SNAP trên tổng số khung. "
            "Bằng 0.0 nếu phiên bắt gói ở Monitor Mode trên mạng mã hóa chưa giải mã payload."
        ),
    ),
    "retry_ratio": FeatureSpec(
        name="retry_ratio",
        dtype="float64",
        unit="ratio [0, 1]",
        min_value=0.0,
        max_value=1.0,
        denominator="Tổng số khung trong cửa sổ (total_frames)",
        zero_window_default=0.0,
        description="Tỷ lệ khung 802.11 có cờ Frame Control Retry = 1 trên tổng số khung.",
    ),
    "rssi_std_dbm": FeatureSpec(
        name="rssi_std_dbm",
        dtype="float64",
        unit="dBm",
        min_value=0.0,
        max_value=None,
        denominator="Số khung có trường Radiotap dBm_AntSignal trong cửa sổ (ddof=0)",
        zero_window_default=0.0,
        description=(
            "Độ lệch chuẩn cường độ tín hiệu RSSI (dBm) trong cửa sổ 1 giây. "
            "Quy ước bằng 0.0 khi có ít hơn 2 khung mang giá trị RSSI."
        ),
    ),
    "seq_num_gap_avg": FeatureSpec(
        name="seq_num_gap_avg",
        dtype="float64",
        unit="sequence_units",
        min_value=0.0,
        max_value=4095.0,
        denominator="Tổng số cặp khung liên tiếp có cùng địa chỉ MAC phát (addr2)",
        zero_window_default=0.0,
        description=(
            "Trung bình khoảng nhảy Sequence Number 12-bit ((seq_sau - seq_truoc) mod 4096) "
            "tính riêng theo từng MAC nguồn (addr2). Bằng 0.0 nếu không có cặp khung cùng nguồn."
        ),
    ),
    "unique_bssid_count": FeatureSpec(
        name="unique_bssid_count",
        dtype="float64",
        unit="count",
        min_value=0.0,
        max_value=None,
        denominator="Đếm trực tiếp số địa chỉ BSSID hợp lệ (khác broadcast ff:ff:ff:ff:ff:ff)",
        zero_window_default=0.0,
        description="Số lượng BSSID duy nhất xuất hiện trong cửa sổ 1 giây.",
    ),
}


def validate_feature_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Kiểm tra và chuẩn hóa DataFrame chỉ chứa 9 cột đặc trưng đầu vào của mô hình.

    Quy tắc xử lý giá trị thiếu & ngoại lệ:
    - Không tự động điền (impute) ngầm khi người dùng tải CSV thiếu cột hoặc có ô rỗng/NaN/Inf.
    - Kiểm tra miền giá trị vật lý (tỷ lệ trong [0, 1], các đại lượng không âm, seq_num_gap_avg <= 4095).
    - Trả về bản sao DataFrame sắp xếp đúng thứ tự `FEATURE_COLUMNS` với kiểu `float64`.
    """
    if not isinstance(df, pd.DataFrame):
        raise TypeError("Đầu vào phải là một pandas DataFrame.")
    if df.empty:
        raise ValueError("DataFrame đặc trưng không có dòng dữ liệu nào.")

    missing = [col for col in FEATURE_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError("Thiếu cột đặc trưng bắt buộc: " + ", ".join(missing))

    clean = pd.DataFrame(index=df.index)
    non_numeric_or_null: List[str] = []
    out_of_range: List[str] = []

    for col in FEATURE_COLUMNS:
        spec = FEATURE_SPECS[col]
        series = pd.to_numeric(df[col], errors="coerce").astype("float64")
        if series.isna().any() or not np.isfinite(series.to_numpy()).all():
            non_numeric_or_null.append(col)
            continue

        below_min = (series < spec.min_value).any()
        above_max = spec.max_value is not None and (series > spec.max_value).any()
        if below_min or above_max:
            upper_str = "inf" if spec.max_value is None else str(spec.max_value)
            out_of_range.append(f"{col} (hợp lệ: [{spec.min_value}, {upper_str}])")
            continue

        clean[col] = series

    if non_numeric_or_null:
        raise ValueError(
            "Có giá trị rỗng (NaN), vô cực (Inf) hoặc không phải số trong cột: "
            + ", ".join(non_numeric_or_null)
        )
    if out_of_range:
        raise ValueError(
            "Giá trị nằm ngoài miền vật lý hợp lệ ở cột: " + ", ".join(out_of_range)
        )

    return clean[FEATURE_COLUMNS]


def validate_traffic_csv_dataframe(
    df: pd.DataFrame,
    require_label: bool = False,
) -> pd.DataFrame:
    """Kiểm tra toàn bộ bảng CSV lưu lượng (metadata + 9 đặc trưng + nhãn tùy chọn)."""
    if not isinstance(df, pd.DataFrame):
        raise TypeError("Đầu vào phải là một pandas DataFrame.")
    if df.empty:
        raise ValueError("Tệp CSV không có dòng dữ liệu.")

    required_cols = METADATA_COLUMNS + FEATURE_COLUMNS
    if require_label:
        required_cols = required_cols + [TARGET_COLUMN]

    missing = [col for col in required_cols if col not in df.columns]
    if missing:
        raise ValueError("CSV thiếu cột bắt buộc: " + ", ".join(missing))

    for meta_col in METADATA_COLUMNS:
        if df[meta_col].isna().any() or (df[meta_col].astype(str).str.strip() == "").any():
            raise ValueError(f"Cột metadata '{meta_col}' không được để trống.")

    validated_features = validate_feature_dataframe(df[FEATURE_COLUMNS])
    result = pd.concat(
        [df[METADATA_COLUMNS].copy().reset_index(drop=True), validated_features.reset_index(drop=True)],
        axis=1,
    )

    if TARGET_COLUMN in df.columns:
        labels = df[TARGET_COLUMN].astype(str).str.strip()
        invalid_labels = sorted(set(labels.unique()) - set(CLASS_LABELS))
        if invalid_labels:
            raise ValueError(
                f"Nhãn '{TARGET_COLUMN}' không hợp lệ: {invalid_labels}. "
                f"Chỉ chấp nhận {CLASS_LABELS}."
            )
        result[TARGET_COLUMN] = labels.reset_index(drop=True)

    if ATTACK_TYPE_COLUMN in df.columns:
        atk_types = df[ATTACK_TYPE_COLUMN].astype(str).str.strip()
        invalid_atk = sorted(set(atk_types.unique()) - set(ATTACK_TYPE_CLASSES))
        if invalid_atk:
            raise ValueError(
                f"Nhãn chi tiết '{ATTACK_TYPE_COLUMN}' không hợp lệ: {invalid_atk}. "
                f"Chỉ chấp nhận {ATTACK_TYPE_CLASSES}."
            )
        result[ATTACK_TYPE_COLUMN] = atk_types.reset_index(drop=True)

    return result
