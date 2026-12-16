"""Display experiment metrics handed over by the model owner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import streamlit as st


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


def render_model_evaluation_tab() -> None:
    st.header("📈 Model Evaluation")
    metrics = _load_metrics()
    if not metrics:
        st.info("Chưa có số liệu đánh giá. Khi Phúc bàn giao, đặt dict vào st.session_state['model_evaluation'] hoặc cung cấp ai_engine/evaluation.json.")
        return

    st.write(f"**Mô hình:** {metrics.get('model_name', 'không rõ')} · **Phiên bản:** {metrics.get('model_version', 'không rõ')}")
    st.write(f"**Tập đánh giá:** {metrics.get('evaluation_split', 'không rõ')}")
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
        import pandas as pd

        st.dataframe(pd.DataFrame(matrix, index=labels, columns=labels), use_container_width=True)
    models = metrics.get("models")
    if isinstance(models, list) and models:
        st.subheader("So sánh mô hình")
        import pandas as pd

        st.dataframe(pd.DataFrame(models), use_container_width=True, hide_index=True)

    importances = metrics.get("feature_importances")
    if isinstance(importances, dict) and importances:
        st.subheader("Độ quan trọng của 9 đặc trưng 802.11")
        import pandas as pd

        imp_series = pd.Series(importances).sort_values(ascending=False)
        st.bar_chart(imp_series)

    atk_metrics = metrics.get("attack_type_metrics")
    if isinstance(atk_metrics, dict) and atk_metrics:
        st.subheader("Hiệu năng phân loại chi tiết 5 nhóm lưu lượng")
        import pandas as pd

        atk_df = pd.DataFrame.from_dict(atk_metrics, orient="index")
        st.dataframe(atk_df, use_container_width=True)
