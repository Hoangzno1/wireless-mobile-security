"""CSV upload and prediction interface for traffic windows."""

from __future__ import annotations

from typing import Any
import hashlib

import pandas as pd
import streamlit as st

FEATURE_COLUMNS = [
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
METADATA_COLUMNS = ["session_id", "window_start"]
TARGET_COLUMN = "label"


def _predict(frame: pd.DataFrame) -> tuple[dict[str, Any] | None, str | None]:
    """Call the future Phuc predictor through a small, documented adapter."""
    try:
        from ai_engine.predictor import predict_windows
    except ImportError:
        return None, "Chưa có mô hình/predictor. CSV đã được kiểm tra; hãy tích hợp ai_engine.predictor.predict_windows(df) khi Phúc bàn giao."
    try:
        result = predict_windows(frame[FEATURE_COLUMNS].copy())
    except Exception as exc:  # surface model and schema failures in the UI
        return None, f"Dự đoán thất bại: {exc}"
    if isinstance(result, pd.DataFrame):
        output = result.copy()
        if "prediction" not in output.columns:
            return None, "Predictor phải trả về DataFrame có cột prediction."
        if len(output) != len(frame):
            return None, "Predictor ph?i tr? v? m?t d? ?o?n cho m?i d?ng CSV."
        metadata = frame[METADATA_COLUMNS].reset_index(drop=True)
        output = pd.concat([metadata, output.reset_index(drop=True)], axis=1)
        windows = output.to_dict(orient="records")
        model_version = getattr(predict_windows, "MODEL_VERSION", "unknown")
    elif isinstance(result, dict) and isinstance(result.get("windows"), list):
        windows = result["windows"]
        model_version = result.get("model_version", "unknown")
    else:
        return None, "Predictor phải trả về DataFrame prediction hoặc dict có danh sách windows."
    return {
        "source": st.session_state.get("traffic_source", "uploaded.csv"),
        "model_version": str(model_version),
        "windows": windows,
    }, None


def render_traffic_analyzer_tab() -> None:
    st.header("📊 AI Traffic Analyzer")
    st.caption("Mỗi dòng CSV đại diện cho một cửa sổ lưu lượng. session_id và window_start chỉ dùng để đối chiếu; label chỉ dùng cho đánh giá.")
    uploaded = st.file_uploader("Tải CSV đặc trưng lưu lượng", type=["csv"], key="traffic_csv_upload")
    if uploaded is None:
        st.session_state.pop("traffic_result", None)
        st.session_state.pop("traffic_source", None)
        st.info("Chưa phân tích lưu lượng.")
        return

    fingerprint = hashlib.sha256(uploaded.getvalue()).hexdigest()
    if st.session_state.get("traffic_upload_fingerprint") != fingerprint:
        st.session_state.pop("traffic_result", None)
        st.session_state["traffic_upload_fingerprint"] = fingerprint
    st.session_state["traffic_source"] = uploaded.name
    try:
        frame = pd.read_csv(uploaded)
    except (pd.errors.EmptyDataError, UnicodeDecodeError, pd.errors.ParserError) as exc:
        st.session_state.pop("traffic_result", None)
        st.error(f"Không đọc được CSV: {exc}")
        return

    if frame.empty:
        st.session_state.pop("traffic_result", None)
        st.error("Tệp CSV không có dòng dữ liệu.")
        return

    required = METADATA_COLUMNS + FEATURE_COLUMNS
    missing = [column for column in required if column not in frame.columns]
    if missing:
        st.session_state.pop("traffic_result", None)
        st.error("CSV thiếu cột bắt buộc: " + ", ".join(missing))
        st.caption("Cột label là tùy chọn và không được đưa vào đầu vào dự đoán.")
        return

    invalid = []
    for column in FEATURE_COLUMNS:
        converted = pd.to_numeric(frame[column], errors="coerce")
        if converted.isna().any():
            invalid.append(column)
        frame[column] = converted
    if invalid:
        st.session_state.pop("traffic_result", None)
        st.error("Có giá trị rỗng hoặc không phải số trong cột: " + ", ".join(invalid))
        return
    if frame[METADATA_COLUMNS].isna().any().any():
        st.session_state.pop("traffic_result", None)
        st.error("session_id và window_start không được để trống.")
        return

    st.success(f"CSV hợp lệ: {len(frame):,} cửa sổ, {frame.session_id.nunique():,} phiên.")
    st.dataframe(frame.head(20), use_container_width=True, hide_index=True)
    with st.expander("Định dạng đầu vào"):
        st.code(", ".join(required), language="text")
        st.caption("Không đưa session_id, window_start hoặc label vào đặc trưng của mô hình.")

    if st.button("Phân tích CSV", type="primary", key="traffic_predict_button"):
        st.session_state.pop("traffic_result", None)
        result, error = _predict(frame)
        if error:
            st.error(error)
        else:
            st.session_state["traffic_result"] = result

    result = st.session_state.get("traffic_result")
    if not result:
        st.info("Kết quả dự đoán sẽ xuất hiện sau khi predictor được cài đặt và chạy thành công.")
        return
    windows = result.get("windows", [])
    output = pd.DataFrame(windows)
    if output.empty or "prediction" not in output.columns:
        st.error("Kết quả predictor rỗng hoặc thiếu cột prediction.")
        st.session_state.pop("traffic_result", None)
        return
    output["prediction"] = output["prediction"].astype(str)
    st.session_state["traffic_result"] = result
    normal_count = int((output["prediction"].str.lower() == "normal").sum())
    anomalous_count = int((output["prediction"].str.lower() == "anomalous").sum())
    m1, m2, m3 = st.columns(3)
    m1.metric("Normal", normal_count)
    m2.metric("Anomalous", anomalous_count)
    m3.metric("Phiên bản mô hình", result.get("model_version", "unknown"))
    st.dataframe(output, use_container_width=True, hide_index=True)
