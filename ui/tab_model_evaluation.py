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


def _binary_flags(frame):
    """Aggregate evaluation needs only binary labels, not per-row SHAP explanations."""
    from ai_engine.feature_schema import FEATURE_COLUMNS
    from ai_engine.predictor import load_model_bundle

    bundle = load_model_bundle()
    scores = bundle["pipeline"].predict_proba(frame[FEATURE_COLUMNS])[:, 1]
    threshold = float(bundle.get("decision_threshold", 0.50))
    return pd.Series(scores >= threshold, index=frame.index), threshold


def _external_check():
    from ai_engine.feature_schema import FEATURE_COLUMNS, METADATA_COLUMNS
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
        flags, threshold = _binary_flags(frame)
        actual = frame["label"].eq("Anomalous").astype(int).to_numpy()
        predicted = flags.astype(int).to_numpy()
        score = compute_binary_metrics(actual, predicted)
        from ml_pipeline.traffic_review import rates
        fresh = ~repeated
        if repeated.any() and len(set(actual[fresh])) == 2:
            clean = rates(actual[fresh], predicted[fresh])
            st.write(
                f"Riêng {fresh.sum()} cửa sổ có đặc trưng mới · "
                f"Recall {clean['recall']:.2%} · Báo nhầm {clean['far']:.2%} · "
                f"Macro F1 {clean['macro_f1']:.2%}"
            )
        elif repeated.any():
            st.info("Sau khi bỏ các dòng trùng, dữ liệu còn lại không đủ hai lớp để so sánh.")
        st.write(
            f"{len(frame)} cửa sổ · {frame.session_id.nunique()} phiên · Ngưỡng {threshold:.2f} · "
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
        if len(set(actual[fresh])) == 2 and st.checkbox(
            "So sánh ba mô hình trên các dòng không trùng bộ gốc", key="compare_external_models"
        ):
            from ml_pipeline.temporal_review import compare
            from ui.temporal_comparison import render_scores

            if raw["source_id"].groupby(frame.session_id).nunique().gt(1).any():
                st.warning("Một mã phiên thuộc nhiều nguồn. Hãy dùng mã phiên riêng cho từng nguồn.")
                return
            st.caption("Bảng trên dùng ngưỡng mặc định. Bảng dưới dùng ngưỡng đã chốt cho từng mô hình. "
                       "Loại dòng trùng trước khi tạo chuỗi thời gian. Các khoảng trống làm chuỗi bắt đầu lại.")
            try:
                rows, _ = compare(frame.loc[fresh, METADATA_COLUMNS + FEATURE_COLUMNS + ["label"]], "upload")
                render_scores(pd.DataFrame(rows))
            except (ValueError, OSError, ImportError, EOFError, KeyError, TypeError) as exc:
                st.warning(f"Không thể so sánh ba mô hình. {exc}")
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
    render_ap_evaluation()
    st.divider()
    st.subheader("Mô hình lưu lượng")
    from ui.traffic_review import render_review
    from ui.temporal_comparison import render_benchmark

    render_review()
    render_benchmark()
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


def evaluate_sessions():
    from ai_engine.feature_schema import validate_traffic_csv_dataframe

    path = Path(__file__).resolve().parents[1] / "data/samples/test_heldout_sessions.csv"
    frame = validate_traffic_csv_dataframe(pd.read_csv(path), require_label=True)
    actual = frame["label"].eq("Anomalous")
    predicted, _ = _binary_flags(frame)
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
    return groups, comparison
