"""Checks for session splits and evaluation-only, externally annotated data."""
import pandas as pd

from ai_engine.feature_schema import FEATURE_COLUMNS, METADATA_COLUMNS, validate_traffic_csv_dataframe


def labeled_frame(raw):
    frame = validate_traffic_csv_dataframe(raw, require_label=True)
    frame["session_id"] = frame["session_id"].astype(str).str.strip()
    times = pd.to_datetime(frame["window_start"], utc=True, errors="coerce", format="mixed")
    if times.isna().any():
        raise ValueError("Có thời điểm không hợp lệ.")
    if frame.assign(window_start=times).duplicated(METADATA_COLUMNS).any():
        raise ValueError("Trùng cửa sổ trong cùng phiên.")
    return frame


def overlap_mask(reference, incoming):
    known = pd.MultiIndex.from_frame(reference[FEATURE_COLUMNS])
    return pd.MultiIndex.from_frame(incoming[FEATURE_COLUMNS]).isin(known)


def external_frame(raw, reference):
    """Require provenance, never infer labels or use this input for model selection."""
    frame = labeled_frame(raw)
    for column in ("source_id", "label_reference"):
        if column not in raw or raw[column].fillna("").astype(str).str.strip().eq("").any():
            raise ValueError(f"Cần ghi nguồn dữ liệu và căn cứ gán nhãn trong cột {column}.")
    if frame["session_id"].isin(reference["session_id"].astype(str)).any():
        raise ValueError("Mã phiên trùng với bộ dữ liệu đã dùng.")
    if frame["label"].nunique() != 2:
        raise ValueError("Cần cả hai nhãn Normal và Anomalous để đánh giá.")
    mask = overlap_mask(reference, frame)
    if mask.all():
        raise ValueError("Toàn bộ cửa sổ trùng đặc trưng với dữ liệu gốc.")
    return frame, mask
