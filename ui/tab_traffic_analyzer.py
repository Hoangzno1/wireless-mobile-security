"""CSV and direct PCAP/PCAPNG upload, RSN/WPS audit, ML prediction, and SHAP interface (Tab 2)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from ai_engine.feature_schema import FEATURE_COLUMNS, METADATA_COLUMNS
from ai_engine.predictor import ATTACK_TYPE_LABELS_VI, explain_windows_shap
from core.pcap_extractor import extract_windows_from_pcap, inspect_pcap_access_points

TARGET_COLUMN = "label"
PCAP_EXTENSIONS = (".pcap", ".pcapng", ".cap", ".wcap")


def _predict(frame: pd.DataFrame) -> tuple[dict[str, Any] | None, str | None]:
    """Call the predictor adapter and return normalized session_state payload."""
    try:
        from ai_engine.predictor import predict_windows
    except ImportError:
        return (
            None,
            "Chưa có mô hình/predictor. Dữ liệu đã được kiểm tra; hãy tích hợp ai_engine.predictor.predict_windows(df).",
        )
    try:
        feature_slice = frame[FEATURE_COLUMNS].copy()
        result = predict_windows(feature_slice)
    except Exception as exc:  # surface model and schema failures in the UI
        return None, f"Dự đoán thất bại: {exc}"

    if isinstance(result, pd.DataFrame):
        output = result.copy()
        if "prediction" not in output.columns:
            return None, "Predictor phải trả về DataFrame có cột prediction."
        if len(output) != len(frame):
            return None, "Predictor phải trả về một dự đoán cho mỗi dòng dữ liệu."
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


def _clear_traffic_state() -> None:
    for key in ("traffic_result", "traffic_source", "traffic_pcap_aps", "traffic_capture_mode"):
        st.session_state.pop(key, None)


def _load_uploaded_traffic(uploaded: Any) -> tuple[pd.DataFrame | None, str | None]:
    """Parse either a CSV feature file or a raw 802.11 PCAP/PCAPNG/CAP/WCAP capture."""
    raw_bytes = uploaded.getvalue()
    fingerprint = hashlib.sha256(raw_bytes).hexdigest()
    if st.session_state.get("traffic_upload_fingerprint") != fingerprint:
        _clear_traffic_state()
        st.session_state["traffic_upload_fingerprint"] = fingerprint
    st.session_state["traffic_source"] = uploaded.name

    suffix = Path(uploaded.name).suffix.lower()
    if suffix in PCAP_EXTENSIONS:
        session_slug = Path(uploaded.name).stem.replace(" ", "_")[:32] or "pcap_session"
        try:
            aps = inspect_pcap_access_points(raw_bytes)
            frame = extract_windows_from_pcap(raw_bytes, session_id=session_slug)
        except Exception as exc:
            return None, f"Không đọc được tệp bắt gói {suffix}: {exc}"
        if frame.empty:
            return None, "Tệp bắt gói không chứa khung 802.11 hoặc Ethernet hợp lệ nào."
        st.session_state["traffic_pcap_aps"] = aps
        st.session_state["traffic_capture_mode"] = frame.attrs.get("capture_mode", "802.11_monitor")
        return frame, None

    try:
        frame = pd.read_csv(uploaded)
    except (pd.errors.EmptyDataError, UnicodeDecodeError, pd.errors.ParserError) as exc:
        return None, f"Không đọc được CSV: {exc}"

    if frame.empty:
        return None, "Tệp CSV không có dòng dữ liệu."

    required = METADATA_COLUMNS + FEATURE_COLUMNS
    missing = [column for column in required if column not in frame.columns]
    if missing:
        return None, "CSV thiếu cột bắt buộc: " + ", ".join(missing)

    invalid = []
    for column in FEATURE_COLUMNS:
        converted = pd.to_numeric(frame[column], errors="coerce")
        if converted.isna().any():
            invalid.append(column)
        frame[column] = converted
    if invalid:
        return None, "Có giá trị rỗng hoặc không phải số trong cột: " + ", ".join(invalid)
    if frame[METADATA_COLUMNS].isna().any().any():
        return None, "session_id và window_start không được để trống."

    st.session_state.pop("traffic_pcap_aps", None)
    st.session_state.pop("traffic_capture_mode", None)
    return frame, None


def render_traffic_analyzer_tab() -> None:
    st.header("📊 AI Traffic Analyzer")
    st.caption(
        "Hỗ trợ tải trực tiếp tệp bắt gói thực tế (.pcap / .pcapng / .cap / .wcap) "
        "hoặc tệp CSV đặc trưng cửa sổ 1 giây. Bảng kết quả tích hợp phân loại mối đe dọa & giải thích SHAP."
    )

    uploaded = st.file_uploader(
        "Tải tệp bắt gói Wi-Fi (.pcap/.pcapng/.cap) hoặc CSV đặc trưng lưu lượng",
        type=["csv", "pcap", "pcapng", "cap", "wcap"],
        key="traffic_csv_upload",
    )
    if uploaded is None:
        _clear_traffic_state()
        st.info("Chưa phân tích lưu lượng. Bạn có thể kéo thả file `.pcap` bắt từ Wireshark / macOS Sniffer hoặc chọn file CSV trong `data/samples/`.")
        return

    frame, load_err = _load_uploaded_traffic(uploaded)
    if load_err or frame is None:
        st.session_state.pop("traffic_result", None)
        st.error(load_err or "Không đọc được dữ liệu tải lên.")
        if load_err and "thiếu cột bắt buộc" in load_err:
            st.caption("Cột label là tùy chọn và không được đưa vào đầu vào dự đoán.")
        return

    capture_mode = st.session_state.get("traffic_capture_mode")
    pcap_aps = st.session_state.get("traffic_pcap_aps")
    if capture_mode:
        if capture_mode == "ethernet_managed":
            st.warning(
                "Tệp bắt gói ở chế độ Ethernet/Managed Mode (không bật 802.11 Monitor Mode): "
                "các chỉ số khung quản lý 802.11 (`deauth_ratio`, `beacon_ratio`, `rssi_std_dbm`) sẽ bằng `0.0`."
            )
        st.success(
            f"Đã bóc tách tệp bắt gói `{uploaded.name}` ({capture_mode}): "
            f"{len(frame):,} cửa sổ 1 giây."
        )
        if pcap_aps:
            with st.expander(f"Cấu hình bảo mật thực tế của {len(pcap_aps)} Access Point bóc từ Beacon/Probe (RSN IE & WPS IE)", expanded=True):
                ap_df = pd.DataFrame(pcap_aps)
                st.dataframe(ap_df, use_container_width=True, hide_index=True)
        st.download_button(
            "Tải bảng 9 đặc trưng đã trích xuất (.csv)",
            data=frame[METADATA_COLUMNS + FEATURE_COLUMNS].to_csv(index=False).encode("utf-8"),
            file_name=f"{Path(uploaded.name).stem}_windows.csv",
            mime="text/csv",
        )
    else:
        st.success(f"CSV hợp lệ: {len(frame):,} cửa sổ, {frame.session_id.nunique():,} phiên.")

    st.dataframe(frame.head(20), use_container_width=True, hide_index=True)
    with st.expander("Định dạng 9 đặc trưng đầu vào"):
        st.code(", ".join(METADATA_COLUMNS + FEATURE_COLUMNS), language="text")
        st.caption("Không đưa session_id, window_start hoặc label vào đặc trưng của mô hình.")

    if st.button("Phân tích lưu lượng bằng AI", type="primary", key="traffic_predict_button"):
        st.session_state.pop("traffic_result", None)
        result, error = _predict(frame)
        if error:
            st.error(error)
        else:
            st.session_state["traffic_result"] = result

    result = st.session_state.get("traffic_result")
    if not result:
        st.info("Nhấn nút **Phân tích lưu lượng bằng AI** ở trên để chạy mô hình dự đoán & giải thích SHAP.")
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

    if anomalous_count > 0 and "attack_type" in output.columns:
        anom_sub = output[output["prediction"].str.lower() == "anomalous"]
        atk_counts = anom_sub["attack_type"].value_counts().to_dict()
        summary_parts = [
            f"**{ATTACK_TYPE_LABELS_VI.get(k, k)}** (`{k}`): {v}s"
            for k, v in atk_counts.items()
        ]
        st.warning("Phân loại dấu hiệu bất thường phát hiện được: " + " · ".join(summary_parts))

    st.dataframe(output, use_container_width=True, hide_index=True)

    # Biểu đồ giải thích SHAP cho thấy trung bình các yếu tố kéo xác suất bất thường lên/xuống
    if anomalous_count > 0:
        try:
            shap_df = explain_windows_shap(frame[FEATURE_COLUMNS])
            anom_mask = output["prediction"].str.lower() == "anomalous"
            mean_anom_shap = shap_df.loc[anom_mask.to_numpy()].mean().sort_values(ascending=False)
            with st.expander("🔍 Giải thích mô hình bằng SHAP (Đóng góp trung bình lên các cửa sổ Anomalous)", expanded=True):
                st.caption("Giá trị dương (+) đẩy xác suất cảnh báo tăng lên; giá trị âm (-) kéo về trạng thái bình thường.")
                st.bar_chart(mean_anom_shap)
        except Exception:
            pass
