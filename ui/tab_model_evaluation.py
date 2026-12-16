"""Display experiment metrics handed over by the model owner."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from ui.ap_analysis import render_ap_evaluation


def _load_metrics() -> dict[str, Any] | None:
    value = st.session_state.get("model_evaluation")
    if isinstance(value, dict):
        return value
    path = Path(__file__).resolve().parent.parent / "ai_engine" / "evaluation.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _external_check():
    from ai_engine.feature_schema import FEATURE_COLUMNS, METADATA_COLUMNS
    from ai_engine.predictor import predict_windows
    from ml_pipeline.quality import external_frame
    from ml_pipeline.train_model import DEFAULT_DATASET_PATH, compute_binary_metrics

    st.caption(
        "Dùng phiên mới có nhãn đối chiếu riêng. Ghi mã nguồn trong source_id và căn cứ "
        "gán nhãn trong label_reference. Công cụ chỉ kiểm tra cấu trúc và trùng lặp, "
        "không xác minh được tính độc lập của người gán nhãn."
    )
    columns = METADATA_COLUMNS + FEATURE_COLUMNS + ["label", "source_id", "label_reference"]
    st.download_button(
        "Tải mẫu CSV trống",
        pd.DataFrame(columns=columns).to_csv(index=False),
        "external_validation.csv",
        "text/csv",
        on_click="ignore",
    )
    file = st.file_uploader("CSV đối chiếu có nhãn", type="csv", key="external_check", max_upload_size=10)
    if file is None:
        return
    try:
        raw = pd.read_csv(BytesIO(file.getvalue()))
        frame, repeated = external_frame(raw, pd.read_csv(DEFAULT_DATASET_PATH))
        predictions = predict_windows(frame[FEATURE_COLUMNS])
        actual = frame["label"].eq("Anomalous").astype(int).to_numpy()
        predicted = predictions["prediction"].eq("Anomalous").astype(int).to_numpy()
        score = compute_binary_metrics(actual, predicted)
        st.write(
            f"{len(frame)} cửa sổ · {frame.session_id.nunique()} phiên · "
            f"Macro F1 {score['macro_f1']:.2%} · Recall {score['recall_anomalous']:.2%}"
        )
        if repeated.any():
            st.warning(
                f"{repeated.sum()} dòng trùng 9 đặc trưng với dữ liệu gốc, "
                "đã tính trong chỉ số trên. Cần kiểm tra nguồn trước khi diễn giải."
            )
        st.dataframe(
            pd.DataFrame(score["confusion_matrix"], index=["Normal", "Anomalous"], columns=["Normal", "Anomalous"])
        )
        st.caption("Hàng là nhãn đối chiếu, cột là dự đoán. Tệp này không được dùng để huấn luyện.")
    except (ValueError, OSError, RuntimeError) as exc:
        st.error(f"Không đánh giá được tệp. {exc}")


def _audit(metrics):
    audit = metrics.get("data_audit")
    if not audit:
        return
    st.subheader("Độ phủ dữ liệu")
    a, b, c = st.columns(3)
    a.metric("Phiên", audit["sessions"])
    b.metric("Cửa sổ huấn luyện", audit["train_windows"])
    c.metric("Cửa sổ kiểm thử", audit["test_windows"])
    st.write(
        f"{audit['overlap_windows']} cửa sổ kiểm thử có cả 9 giá trị trùng với một dòng huấn luyện. "
        "Hai phiên khác nhau vẫn có thể tạo ra cùng bộ đặc trưng."
    )
    unseen = audit.get("unseen_metrics")
    if unseen:
        st.caption(
            f"Trên {audit['unseen_windows']} cửa sổ còn lại, Macro F1 đạt "
            f"{unseen['macro_f1']:.2%}, Recall đạt {unseen['recall_anomalous']:.2%}. "
            "Đây là tập cửa sổ kiểm thử có vector đặc trưng hoàn toàn mới so với tập huấn luyện."
        )
    from core.runtime import experiments_enabled
    if not experiments_enabled():
        with st.expander("Kiểm chứng trên bộ dữ liệu khác"):
            _external_check()
        return
    with st.expander("Đánh giá bộ phân loại nhóm kịch bản thử nghiệm"):
        from ai_engine.insights import scenario_model

        try:
            model = scenario_model()
            if model["sha256"] != audit["sha256"]:
                st.warning("Dữ liệu huấn luyện của hai mô hình khác nhau.")
            st.write(f"Macro F1 trên nhãn kịch bản · {model['macro_f1']:.2%}")
            st.dataframe(pd.DataFrame(model["matrix"], index=model["labels"], columns=model["labels"]))
            st.caption(
                "Hàng là nhóm tham chiếu, cột là dự đoán. Các cửa sổ bất thường được "
                "chia nhóm theo kịch bản chiến dịch thu thập."
            )
        except (OSError, ValueError) as exc:
            st.info(str(exc))
    with st.expander("Kiểm chứng trên bộ dữ liệu khác"):
        _external_check()


def render_model_evaluation_tab() -> None:
    st.header("📈 Model Evaluation")
    _krack_candidate_review()
    traffic = st.session_state.get("traffic_result")
    if st.session_state.get("live_monitor_enabled"):
        traffic = st.session_state.get("live_traffic_result") or traffic
    if not traffic:
        traffic = (st.session_state.get("saved_live_capture") or {}).get("traffic")
    if traffic:
        if traffic.get("restored"):
            st.caption("Tổng hợp dưới đây dùng bản kết quả đã lưu, không phải nguồn trực tiếp.")
        from ui.traffic_summary import render_traffic_summary
        render_traffic_summary(traffic.get("windows", []))
    render_ap_evaluation()
    st.divider()
    st.subheader("Mô hình lưu lượng")
    metrics = _load_metrics()
    if not metrics:
        st.info("Chưa có số liệu đánh giá. Kiểm tra tệp ai_engine/evaluation.json.")
        return

    st.write(
        f"**Mô hình:** {metrics.get('model_name', 'không rõ')} · "
        f"**Phiên bản:** {metrics.get('model_version', 'không rõ')}"
    )
    st.write(f"**Tập đánh giá:** {metrics.get('evaluation_split', 'không rõ')}")
    atk_f1 = metrics.get("attack_type_macro_f1_on_anomalous")
    if atk_f1 is not None:
        st.caption(f"Macro F1 phân loại chi tiết 4 nhóm tấn công trên cửa sổ bất thường: **{float(atk_f1):.2%}**")
    values = [
        ("Precision (Anomalous)", metrics.get("precision_anomalous")),
        ("Recall (Anomalous)", metrics.get("recall_anomalous")),
        ("Macro F1", metrics.get("macro_f1")),
        ("False alarm rate", metrics.get("false_alarm_rate")),
    ]
    columns = st.columns(len(values))
    for column, (label, value) in zip(columns, values):
        column.metric(label, "—" if value is None else f"{float(value):.3f}")

    matrix = metrics.get("confusion_matrix")
    labels = metrics.get("class_labels", ["Normal", "Anomalous"])
    if matrix is not None:
        st.subheader("Ma trận nhầm lẫn")
        st.caption("Hàng là nhãn tham chiếu, cột là dự đoán của mô hình.")
        st.dataframe(pd.DataFrame(matrix, index=labels, columns=labels), width="stretch")
    models = metrics.get("models")
    if isinstance(models, list) and models:
        st.subheader("So sánh mô hình")
        st.dataframe(pd.DataFrame(models), width="stretch", hide_index=True)
        st.caption("Ngưỡng được chọn bằng Macro F1 trừ mức phạt khi OOF FAR vượt 2,5%; "
                   "đây là mục tiêu mềm, không bảo đảm FAR ≤ 2,5%. FAR trên test được báo cáo riêng.")

    _audit(metrics)
    st.subheader("Giới hạn của kết quả")
    st.write(
        "Mô hình lưu lượng học từ 6.005 cửa sổ 1 giây thuộc 8 chiến dịch không dây AWID3 (18,24 triệu khung) "
        "và 18 phiên PCAP SOHO mở. Cảnh báo là dấu hiệu hỗ trợ điều tra kỹ thuật, cần kiểm chứng thêm "
        "với nhật ký mạng và bối cảnh vận hành thực tế."
    )
    errors = metrics.get("misclassified_test_windows", [])
    if errors:
        st.write("Các cửa sổ dự đoán sai khi đánh giá")
        st.dataframe(pd.json_normalize(errors), hide_index=True, width="stretch")
    if st.checkbox("Đối chiếu mô hình hiện tại với từng phiên kiểm thử"):
        try:
            counts, comparison = evaluate_sessions()
        except (ValueError, OSError, ImportError, RuntimeError) as exc:
            st.error(f"Không thể chạy lại đánh giá: {exc}")
            return
        st.dataframe(counts, width="stretch")
        st.caption("Mốc so sánh luôn dự đoán Normal để minh họa ảnh hưởng của mất cân bằng nhãn.")
        st.dataframe(comparison, hide_index=True, width="stretch")
        st.subheader("Đánh giá cấp phiên và đợt trên tập kiểm thử có nhãn")
        event_metrics = comparison.attrs["event_metrics"]
        columns = st.columns(3)
        for column, label, key in zip(columns, ("Precision phiên", "Recall phiên", "FAR phiên"),
                                      ("session_precision", "session_recall", "session_far")):
            value = event_metrics[key]
            column.metric(label, "—" if value is None else f"{value:.2%}")
        details = []
        for label, key, percent in (
            ("Số đợt có nhãn tấn công", "true_events", False),
            ("Số đợt cảnh báo", "predicted_bursts", False),
            ("Precision đợt", "burst_precision", True),
            ("Recall đợt", "event_recall", True),
            ("Số đợt báo nhầm", "false_bursts", False),
            ("Thời gian Normal quan sát (giờ)", "normal_observation_hours", False),
            ("Đợt báo nhầm / giờ Normal quan sát", "false_bursts_per_normal_hour", False),
            ("Trung vị độ trễ phát hiện (giây)", "median_detection_seconds", False),
        ):
            value = event_metrics[key]
            details.append({"Chỉ số": label, "Giá trị": "—" if value is None else
                            (f"{value:.2%}" if percent else f"{value:.4g}")})
        st.dataframe(pd.DataFrame(details), width="stretch", hide_index=True)
        st.caption("Phiên dương nếu có ít nhất một giây Anomalous. Đợt thật gồm các giây "
                   "Anomalous liên tiếp; đợt dự đoán gom cảnh báo cách nhau tối đa 5 giây. "
                   "Một đợt dự đoán đúng khi có giây cảnh báo thực sự trong đợt thật; "
                   "độ trễ tính từ đầu đợt thật đến cảnh báo đầu tiên. Báo nhầm/giờ tính theo số giây Normal có nhãn đã quan sát, "
                   "không phải toàn bộ thời gian triển khai thực tế. Dấu — nghĩa là không đủ mẫu. "
                   "Độ trễ chỉ tính trên đợt phát hiện được; đợt bỏ sót được phản ánh trong Recall.")


def evaluate_sessions():
    from ai_engine.feature_schema import FEATURE_COLUMNS, validate_traffic_csv_dataframe
    from ai_engine.predictor import predict_windows

    path = Path(__file__).resolve().parents[1] / "data/samples/test_heldout_sessions.csv"
    frame = validate_traffic_csv_dataframe(pd.read_csv(path), require_label=True)
    actual = frame["label"].eq("Anomalous")
    predicted = predict_windows(frame[FEATURE_COLUMNS])["prediction"].eq("Anomalous")
    groups = pd.DataFrame(
        {
            "Bình thường đúng": ~actual & ~predicted,
            "Phát hiện đúng": actual & predicted,
            "Báo nhầm": ~actual & predicted,
            "Bỏ sót": actual & ~predicted,
        }
    ).groupby(frame["session_id"]).sum()
    comparison = pd.DataFrame(
        {
            "Phương pháp": ["Mô hình hiện tại", "Luôn chọn Normal"],
            "Accuracy": [(actual == predicted).mean(), (~actual).mean()],
            "Bỏ sót": [(actual & ~predicted).sum(), actual.sum()],
            "Báo nhầm": [(~actual & predicted).sum(), 0],
        }
    )
    from ai_engine.traffic_summary import evaluate_labeled_traffic
    labeled = frame[["session_id", "window_start", "label"]].copy()
    labeled["prediction"] = predicted.map({True: "Anomalous", False: "Normal"}).to_numpy()
    comparison.attrs["event_metrics"] = evaluate_labeled_traffic(labeled.to_dict("records"))
    return groups, comparison


def _krack_candidate_review():
    path = Path(__file__).resolve().parents[1] / "ai_engine" / "krack_improvement.json"
    if not path.exists():
        return
    try:
        review = json.loads(path.read_text(encoding="utf8"))
    except (OSError, ValueError):
        st.warning("Không đọc được báo cáo ứng viên KRACK.")
        return
    with st.expander("Cải thiện KRACK/EAPOL và kiểm chứng độc lập"):
        st.info("Ứng viên chưa thay mô hình mặc định: vẫn bỏ sót sự kiện KRACK trong bản thu độc lập của tác giả.")
        rows = []
        for name, key in (("Đang sử dụng", "baseline"), ("Extra Trees — ứng viên", "candidate")):
            result = review[key]
            rows.append({"Mô hình": name,
                "Recall KRACK/EAPOL": result["per_attack_recall"]["KRACK_EAPOL"],
                "Recall chung": result["recall_anomalous"], "Macro F1": result["macro_f1"],
                "FAR": result["false_alarm_rate"]})
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        st.caption("Bảng trên là kiểm tra hồi quy trên tập cũ đã được xem trước, không phải "
                   "bằng chứng độc lập. Cấu hình và ngưỡng chỉ được chọn trên OOF train có cách ly 10 giây.")
        external_rows = []
        for source in review["external"]["sources"]:
            matrix = source["models"]["candidate"]["confusion_matrix"]
            external_rows.append({"Bản thu": source["source_id"], "Cửa sổ": source["windows"],
                "Cửa sổ tấn công có chú giải": source["positive_windows"],
                "Phát hiện đúng": matrix[1][1], "Bỏ sót": matrix[1][0], "Báo nhầm": matrix[0][1],
                "Trùng vector đặc trưng với dữ liệu cũ": source["feature_overlap_windows"]})
        st.dataframe(pd.DataFrame(external_rows), width="stretch", hide_index=True)
        st.caption("Một bản KRACK có gói 99/101 được tác giả chú giải; các giây sau đó chưa rõ nhãn "
                   "được loại khỏi phép đo. Hai bản WPA2 là mẫu giao thức tham chiếu, không được "
                   "chứng nhận hoàn toàn không tấn công. Không dùng các bản này để huấn luyện/chọn ngưỡng.")
