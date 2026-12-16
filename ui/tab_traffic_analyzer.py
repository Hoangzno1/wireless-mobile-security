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
        except Exception:
            aps = []
    else:
        raise ValueError("Định dạng tệp không được hỗ trợ.")
    validated = validate_traffic_csv_dataframe(frame)
    validated.attrs["capture_mode"] = mode
    if "capture_coverage" in frame.attrs:
        validated.attrs["capture_coverage"] = frame.attrs["capture_coverage"]
    validated.attrs["pcap_aps"] = aps
    return validated, mode


def _predict(frame: pd.DataFrame, threshold=None, model_path=None) -> tuple[dict[str, Any] | None, str | None]:
    """Giữ metadata để đối chiếu, chỉ đưa 9 đặc trưng vào mô hình."""
    try:
        from ai_engine.predictor import load_model_bundle, predict_windows
    except ImportError:
        return None, "Không tải được bộ dự đoán. Hãy kiểm tra các thư viện trong requirements.txt."
    try:
        options = {"model_path": model_path}
        if threshold is not None:
            options["decision_threshold"] = threshold
        result = predict_windows(frame[FEATURE_COLUMNS].copy(), **options)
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
        model_version = load_model_bundle(model_path)["model_version"]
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


def _explain(frame, output, result, fingerprint, model_path=None):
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
        info = explain_window(frame.iloc[[index]], result["model_version"], model_path)
    except (ValueError, OSError, RuntimeError) as exc:
        st.info(str(exc))
        return
    st.write(f"Xác suất bất thường ước tính **{info['probability']:.2%}**")
    table = pd.DataFrame(info["features"]).drop(columns="key")
    table.columns = ["Đặc trưng", "Giá trị", "Trung bình huấn luyện", "Đóng góp"]
    st.bar_chart(table, x="Đặc trưng", y="Đóng góp", horizontal=True, sort=False, height=310)
    st.caption(
        "Thanh dương đẩy dự đoán về bất thường, thanh âm về bình thường. Với mô hình cây, "
        "đây là đóng góp SHAP đã quy đổi từ thang xác suất sang log-odds. "
        f"Điểm nền {info['base']:.3f} cộng các đóng góp bằng {info['score']:.3f} "
        "trên thang log-odds. Đây là ảnh hưởng trong mô hình, không chứng minh nguyên nhân."
    )
    with st.expander("Xem giá trị và đóng góp của 9 đặc trưng"):
        st.dataframe(table, hide_index=True, width="stretch")
    if result.get("capture_mode") != "ethernet_managed":
        st.info(advise(info, result["decision_threshold"]))
        if st.checkbox("Thử phân loại theo nhóm kịch bản tham chiếu", key="scenario_preview"):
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
    st.caption("Mỗi dòng ứng với một giây. Mô hình chính dùng 9 đặc trưng. Sau khi phân tích, bạn có thể so sánh với RF14 và mô hình dùng tối đa 5 giây liên tiếp.")
    uploaded = st.file_uploader(
        "Tải CSV, PCAP, PCAPNG, CAP hoặc WCAP",
        type=["csv", "pcap", "pcapng", "cap", "wcap"],
        key="traffic_csv_upload",
        max_upload_size=64,
    )
    if uploaded is None and st.checkbox("Dùng mẫu CSV có sẵn", key="traffic_demo"):
        sample = Path(__file__).resolve().parents[1] / "data" / "samples" / "sample_valid_traffic.csv"
        try:
            uploaded = BytesIO(sample.read_bytes())
            uploaded.name = sample.name
        except OSError as exc:
            st.warning(f"Không đọc được tệp mẫu. {exc}")
        st.caption("Mẫu minh họa chức năng. Dùng tệp có nhãn từ phiên mới để kiểm chứng độc lập.")
    threshold = None
    model_path = None
    if uploaded is not None:
        from ai_engine.predictor import EXTERNAL_CANDIDATE_PATH, load_model_bundle
        if EXTERNAL_CANDIDATE_PATH.exists() and st.checkbox(
            "Thử mô hình bổ sung dữ liệu ngoài (thử nghiệm)", key="traffic_external_candidate"
        ):
            model_path = EXTERNAL_CANDIDATE_PATH
        try:
            bundle = load_model_bundle(model_path)
        except (ValueError, OSError, ImportError) as exc:
            st.error(f"Không tải được mô hình. {exc}")
            st.session_state.pop("traffic_result", None)
            return
        if model_path is None and bundle.get("model_version") == "random_forest-awid3full-win1s-v2.0":
            if st.checkbox("Ưu tiên phát hiện bất thường (ngưỡng 0,41)", key="traffic_sensitive"):
                threshold = 0.41
                st.caption("Ngưỡng thấp có thể tăng cảnh báo nhầm. Xem so sánh trong Model Evaluation.")
    key = (uploaded.name, hashlib.sha256(uploaded.getbuffer()).digest(), threshold,
           bundle["model_version"], (model_path.stat().st_mtime_ns if model_path else 0)) if uploaded else None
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
        st.warning("Tệp Ethernet thiếu đặc trưng vô tuyến 802.11. Dự đoán chỉ để tham khảo.")
    st.success(f"{mode} · {len(frame):,} cửa sổ · {frame.session_id.nunique():,} phiên")
    coverage = frame.attrs.get("capture_coverage")
    if coverage:
        with st.expander("Thông tin quan sát được trong PCAP"):
            st.write(f"Có RSSI ở {coverage['rssi_frames']:,}/{coverage['frames']:,} khung. "
                     f"Có {coverage['protected_data']:,} khung dữ liệu bật cờ bảo vệ.")
            st.write(f"Quan sát được {coverage['auth_frames']:,} khung xác thực 802.11, "
                     f"trong đó {coverage['auth_nonzero']:,} có mã trạng thái khác 0. "
                     f"Số khung EAPOL là {coverage['eapol_frames']:,} và ARP là {coverage['arp_frames']:,}.")
            st.caption("Số 0 có thể do trường bị che hoặc không thu được khung. "
                       "Các số đếm này không xác nhận một phiên bắt tay thành công hay một cuộc tấn công.")

    pcap_aps = frame.attrs.get("pcap_aps", [])
    if pcap_aps:
        with st.expander(f"Cấu hình bảo mật tầng 2 (RSN / 802.11w PMF / WPS) của {len(pcap_aps)} AP trong PCAP"):
            st.dataframe(pd.DataFrame(pcap_aps), width="stretch", hide_index=True)
            st.caption("Unknown nghĩa là tệp bắt gói chưa đủ để xác minh. "
                       "Không thấy WPS IE không chứng minh WPS đã tắt; xem rsn_warning nếu RSN lỗi hoặc chưa hỗ trợ.")

    st.dataframe(frame.head(20), width="stretch", hide_index=True)
    with st.expander("Định dạng đầu vào"):
        st.code(", ".join(METADATA_COLUMNS + FEATURE_COLUMNS), language="text")
        st.caption("Không đưa session_id, window_start hoặc label vào đặc trưng của mô hình.")

    if st.button("Phân tích lưu lượng", type="primary", key="traffic_predict_button"):
        st.session_state.pop("traffic_result", None)
        result, error = _predict(frame, threshold, model_path)
        if error:
            st.error(error)
        else:
            result["capture_mode"] = mode
            result["decision_threshold"] = threshold or float(bundle.get("decision_threshold", 0.5))
            if mode != "ethernet_managed" and result["windows"]:
                windows = result["windows"]
                peak = max(range(len(windows)), key=lambda i: windows[i].get("anomalous_probability", 0))
                try:
                    explanation = explain_window(frame.iloc[[peak]], result["model_version"], model_path)
                    result["advice"] = (
                        f"Dòng {peak + 1} có xác suất bất thường cao nhất "
                        f"({explanation['probability']:.2%}). " + advise(explanation, result["decision_threshold"])
                    )
                except (ValueError, OSError, RuntimeError):
                    pass
            st.session_state["traffic_result"] = result

    result = st.session_state.get("traffic_result")
    if not result:
        st.info("Nhấn Phân tích lưu lượng để xem kết quả.")
        return
    if model_path is None:
        sensitive = result["decision_threshold"] == 0.41
        recall = "32,14%" if sensitive else "25,41%"
        downgrade = "18/904" if sensitive else "15/904"
        st.warning(f"Kiểm thử trên ba phiên ngoài: recall chỉ {recall} ở ngưỡng đang chọn; "
                   f"riêng phiên Downgrade phát hiện {downgrade} cửa sổ bất thường. "
                   "Dự đoán Normal không loại trừ sự cố.")
    else:
        st.warning("Mô hình thử nghiệm được học thêm từ ba phiên ngoài đã công bố. "
                   "Trên hai phiên bổ sung cùng kho dữ liệu, recall đạt 23,99%; "
                   "chưa được xác minh trên nguồn và thiết bị độc lập mới.")
    windows = result.get("windows", [])
    st.caption(f"Ngưỡng cảnh báo cho kết quả này · {result['decision_threshold']:.2f}")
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
    if mode != "ethernet_managed":
        from ui.rf14_comparison import render_rf14
        from ui.temporal_comparison import render_temporal
        render_rf14(frame, output, result["decision_threshold"])
        render_temporal(frame, output, result["decision_threshold"])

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
        _explain(frame, output, result, key[1], model_path)

    try:
        from ai_engine.predictor import compute_shap_importance

        shap_summary = compute_shap_importance(frame[FEATURE_COLUMNS].copy(), model_path=model_path)
        with st.expander("Mức độ đóng góp đặc trưng toàn phiên theo SHAP — mean(|SHAP|)"):
            st.dataframe(shap_summary, width="stretch", hide_index=True)
    except Exception:
        pass
