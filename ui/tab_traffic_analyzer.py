"""Validate uploaded traffic windows and packet captures before ML inference & SHAP explanation."""

from __future__ import annotations

import hashlib
from io import BytesIO
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from ai_engine.feature_schema import (
    FEATURE_COLUMNS,
    METADATA_COLUMNS,
    validate_traffic_csv_dataframe,
)
from ai_engine.insights import advise, explain_window, scenario_model, scenario_predictions

PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap", ".wcap"}


def read_traffic(name: str, raw: bytes) -> tuple[pd.DataFrame, str]:
    suffix = Path(name).suffix.lower()
    if suffix == ".csv":
        frame = pd.read_csv(BytesIO(raw))
        mode = "CSV"
        aps: list[dict[str, Any]] = []
    elif suffix in PCAP_SUFFIXES:
        from core.pcap_extractor import extract_windows_from_pcap, inspect_pcap_access_points

        stem = Path(name).stem.strip() or "capture"
        frame = extract_windows_from_pcap(raw, session_id=stem, anonymize_timestamps=False)
        if frame.empty:
            raise ValueError("Không có khung 802.11 hoặc Ethernet để phân tích.")
        mode = str(frame.attrs.get("capture_mode", "802.11_monitor"))
        try:
            aps = inspect_pcap_access_points(raw)
        except Exception as exc:
            aps = []
            frame.attrs["ap_inspection_error"] = f"Không giải mã được cấu hình AP: {exc}"
    else:
        raise ValueError("Định dạng tệp không được hỗ trợ.")
    validated = validate_traffic_csv_dataframe(frame)
    validated.attrs["capture_mode"] = mode
    validated.attrs["pcap_aps"] = aps
    validated.attrs["ap_inspection_error"] = frame.attrs.get("ap_inspection_error")
    return validated, mode


def _predict(frame: pd.DataFrame) -> tuple[dict[str, Any] | None, str | None]:
    """Giữ metadata để đối chiếu, chỉ đưa 9 đặc trưng vào mô hình."""
    try:
        from ai_engine.predictor import predict_windows
    except ImportError:
        return None, "Không tải được bộ dự đoán. Hãy kiểm tra các thư viện trong requirements.txt."
    try:
        result = predict_windows(frame[FEATURE_COLUMNS].copy())
    except Exception as exc:  # surface model and schema failures in the UI
        return None, f"Dự đoán thất bại: {exc}"
    if isinstance(result, pd.DataFrame):
        output = result.copy()
        if "prediction" not in output.columns:
            return None, "Predictor phải trả về DataFrame có cột prediction."
        if len(output) != len(frame):
            return None, "Số dự đoán không khớp với số dòng dữ liệu."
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


def _explain(frame, output, result, fingerprint):
    st.subheader("Vì sao mô hình dự đoán như vậy? (Giải thích SHAP từng cửa sổ)")
    peak = int(output["anomalous_probability"].argmax())
    index = int(
        st.number_input(
            "Chọn dòng trong tệp, bắt đầu từ 1",
            min_value=1,
            max_value=len(output),
            value=peak + 1,
            key=f"explain_{fingerprint.hex()}",
        )
    ) - 1
    row = output.iloc[index]
    atk_badge = ""
    if "predicted_attack_type" in row and str(row["prediction"]).lower() == "anomalous":
        atk_badge = f" · {row['predicted_attack_type']}"
    st.text(f"{row['session_id']} · {row['window_start']} · {row['prediction']}{atk_badge}")
    try:
        info = explain_window(frame.iloc[[index]], result["model_version"])
    except (ValueError, OSError, RuntimeError) as exc:
        st.info(str(exc))
        return
    st.write(f"Xác suất bất thường ước tính **{info['probability']:.2%}**")
    table = pd.DataFrame(info["features"]).drop(columns="key")
    table.columns = ["Đặc trưng", "Giá trị", "Trung bình huấn luyện", "Đóng góp"]
    st.bar_chart(table, x="Đặc trưng", y="Đóng góp", horizontal=True, sort=False, height=310)
    scale = "xác suất" if info.get("output_scale") == "probability" else "log-odds"
    st.caption(
        "Thanh dương đẩy dự đoán về bất thường, thanh âm về bình thường (tính theo giá trị SHAP của mô hình). "
        f"Điểm nền {info['base']:.3f} cộng các đóng góp bằng {info['score']:.3f} "
        f"trên thang {scale}. Đây là ảnh hưởng trong mô hình, không chứng minh nguyên nhân."
    )
    with st.expander("Xem giá trị và đóng góp của 9 đặc trưng"):
        st.dataframe(table, hide_index=True, width="stretch")
    if result.get("capture_mode") != "ethernet_managed":
        st.info(advise(info))
        from core.runtime import experiments_enabled
        if experiments_enabled() and st.checkbox("Thử phân loại theo nhóm kịch bản tham chiếu", key="scenario_preview"):
            try:
                model = scenario_model()
                label = scenario_predictions(frame.iloc[[index]], model)[0]
                st.write(f"Nhóm gần nhất theo mô hình thử nghiệm · **{label}**")
                st.caption(
                    "Nhãn nhóm dựa trên bối cảnh chiến dịch thu thập. Kết quả có thể khác bộ phân loại "
                    "nhị phân và chưa đủ để xác nhận một loại tấn công."
                )
            except (ValueError, OSError) as exc:
                st.info(f"Không thể chạy mô hình thử nghiệm. {exc}")


def render_traffic_analyzer_tab() -> None:
    st.header("Phân tích lưu lượng từ tệp · tùy chọn")
    st.caption("Tệp lưu lượng được xử lý riêng, không tự gán cho AP ở bảng trên.")
    st.caption("Mỗi cửa sổ dài một giây. Mô hình chỉ sử dụng 9 đặc trưng, loại trừ mã phiên, thời gian và nhãn.")
    uploaded = st.file_uploader(
        "Tải CSV, PCAP, PCAPNG, CAP hoặc WCAP",
        type=["csv", "pcap", "pcapng", "cap", "wcap"],
        key="traffic_csv_upload",
        max_upload_size=64,
    )
    key = (uploaded.name, hashlib.sha256(uploaded.getbuffer()).digest()) if uploaded else None
    state = st.session_state
    if key is None or state.get("traffic_upload_fingerprint") != key:
        for field in ("traffic_result", "traffic_source", "traffic_input", "traffic_upload_fingerprint"):
            state.pop(field, None)
    if uploaded is None:
        st.info("Chưa phân tích lưu lượng.")
        return

    if "traffic_input" not in state:
        try:
            state["traffic_input"] = read_traffic(uploaded.name, uploaded.getvalue())
        except Exception as exc:
            st.error(f"Không đọc được tệp: {exc}")
            return
        state["traffic_upload_fingerprint"] = key
        state["traffic_source"] = uploaded.name
    frame, mode = state["traffic_input"]
    if mode == "ethernet_managed":
        st.error("Bản bắt gói Ethernet thiếu các đặc trưng vô tuyến 802.11. "
                 "Hãy dùng monitor mode; không dùng mô hình Wi-Fi để kết luận từ dữ liệu này.")
        state.pop("traffic_result", None)
        return
    st.success(f"{mode} · {len(frame):,} cửa sổ · {frame.session_id.nunique():,} phiên")

    pcap_aps = frame.attrs.get("pcap_aps", [])
    if frame.attrs.get("ap_inspection_error"):
        st.warning(frame.attrs["ap_inspection_error"])
    if pcap_aps:
        with st.expander(f"Cấu hình bảo mật tầng 2 (RSN / 802.11w PMF / WPS) của {len(pcap_aps)} AP trong PCAP"):
            st.dataframe(pd.DataFrame(pcap_aps), width="stretch", hide_index=True)
            if st.button("Chấm điểm AP và kiểm tra Evil Twin", key="pcap_score_aps"):
                from core.wifi_scanner import networks_from_pcap_aps
                from core.security_scorer import evaluate_networks
                from ui.tab_live_scanner import _store_result_in_session

                evaluation = evaluate_networks(networks_from_pcap_aps(pcap_aps))
                _store_result_in_session(evaluation, scan_mode="pcap_beacon")
                st.session_state["wifi_scan_result"]["capture_source"] = uploaded.name
                st.session_state["wifi_scan_result"]["capture_fingerprint"] = key
                st.success("Đã chuyển AP sang bộ chấm điểm. Tab 3 xem tư vấn; bảng bên dưới là điểm cấu hình.")
                st.rerun()
            scan = state.get("wifi_scan_result", {})
            if scan.get("capture_fingerprint") == key and scan.get("scan_mode") == "pcap_beacon":
                st.dataframe(pd.DataFrame(scan["scored_networks"]), width="stretch", hide_index=True)
                for alert in scan["evil_twin_alerts"]:
                    st.warning(alert["reason"])

    st.dataframe(frame.head(20), width="stretch", hide_index=True)
    with st.expander("Định dạng đầu vào"):
        st.code(", ".join(METADATA_COLUMNS + FEATURE_COLUMNS), language="text")
        st.caption("Không đưa session_id, window_start hoặc label vào đặc trưng của mô hình.")

    if st.button("Phân tích lưu lượng", type="primary", key="traffic_predict_button"):
        st.session_state.pop("traffic_result", None)
        result, error = _predict(frame)
        if error:
            st.error(error)
        else:
            result["capture_mode"] = mode
            if mode != "ethernet_managed" and result["windows"]:
                windows = result["windows"]
                peak = max(range(len(windows)), key=lambda i: windows[i].get("anomalous_probability", 0))
                try:
                    explanation = explain_window(frame.iloc[[peak]], result["model_version"])
                    result["advice"] = (
                        f"Dòng {peak + 1} có xác suất bất thường cao nhất "
                        f"({explanation['probability']:.2%}). " + advise(explanation)
                    )
                except (ValueError, OSError, RuntimeError):
                    pass
            st.session_state["traffic_result"] = result

    result = st.session_state.get("traffic_result")
    if not result:
        st.info("Nhấn Phân tích lưu lượng để xem kết quả.")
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
    from ui.traffic_summary import render_traffic_summary
    render_traffic_summary(windows)

    if anomalous_count > 0 and "predicted_attack_type" in output.columns:
        atk_counts = (
            output.loc[output["prediction"].str.lower() == "anomalous", "predicted_attack_type"]
            .value_counts()
            .rename_axis("Nhóm bất thường dự đoán")
            .reset_index(name="Số cửa sổ (1s)")
        )
        st.dataframe(atk_counts, width="stretch", hide_index=True)

    if "anomalous_probability" in output:
        st.caption("Xác suất bất thường theo thứ tự cửa sổ trong tệp")
        st.line_chart(output["anomalous_probability"], height=180)
    display = output.copy()
    display.insert(0, "Dòng", range(1, len(output) + 1))
    st.dataframe(display, width="stretch", hide_index=True)
    if "anomalous_probability" in output:
        _explain(frame, output, result, key[1])

    try:
        from ai_engine.predictor import compute_shap_importance

        if "shap_summary" not in result:
            sample = frame[FEATURE_COLUMNS]
            if len(sample) > 500:
                sample = sample.sample(n=500, random_state=42)
            result["shap_summary"] = compute_shap_importance(sample.copy())
            result["shap_summary_windows"] = len(sample)
        shap_summary = result["shap_summary"]
        with st.expander("Mức độ đóng góp đặc trưng toàn phiên theo SHAP — mean(|SHAP|)"):
            st.caption(f"Tính trên {result['shap_summary_windows']}/{len(frame)} cửa sổ; "
                       "lấy mẫu cố định nếu tệp có hơn 500 cửa sổ.")
            st.dataframe(shap_summary, width="stretch", hide_index=True)
    except Exception as exc:
        st.info(f"Chưa tính được SHAP tổng hợp: {exc}")
