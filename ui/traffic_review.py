"""Opt-in evaluation only. No writes to the training dataset or classifier."""
import pandas as pd
import streamlit as st


def render_review():
    with st.expander("Kiểm tra SHAP và khả năng phát hiện bất thường"):
        st.caption("Kiểm tra một cửa sổ có sẵn và đối chiếu tổng đóng góp với xác suất của Random Forest.")
        if st.button("Kiểm tra SHAP", key="review_shap"):
            try:
                from ai_engine.feature_schema import FEATURE_COLUMNS
                from ai_engine.predictor import load_model_bundle, compute_shap_matrix
                from ai_engine.insights import explain_window
                from ml_pipeline.train_model import DEFAULT_HELDOUT_SAMPLE_PATH
                import numpy as np
                from importlib.metadata import version

                row = pd.read_csv(DEFAULT_HELDOUT_SAMPLE_PATH, nrows=1)[FEATURE_COLUMNS]
                bundle = load_model_bundle()
                pipe = bundle["pipeline"]
                actual = float(pipe.predict_proba(row)[0, 1])
                clf = pipe.named_steps["clf"]
                base = float(np.mean([tree.tree_.value[0, 0, 1] / tree.tree_.value[0].sum()
                                      for tree in clf.estimators_]))
                phi = compute_shap_matrix(row)[0]
                info = explain_window(row, bundle["model_version"])
                if not np.allclose([base + phi.sum(), info["probability"]], actual, atol=1e-6):
                    raise ValueError("Tổng đóng góp khác xác suất dự đoán.")
                st.success(f"SHAP {version('shap')} · Xác suất nền {base:.2%} · Dự đoán {actual:.2%}")
                st.dataframe(pd.DataFrame({"Đặc trưng": FEATURE_COLUMNS,
                                          "Đóng góp (điểm phần trăm)": (phi * 100).round(3)}),
                             hide_index=True)
            except Exception as exc:
                st.warning(f"Kiểm tra SHAP chưa đạt. {exc}")
                st.code('python -m pip install "shap>=0.45"', language="powershell")

        st.markdown("**Thử ngưỡng phát hiện**")
        st.caption("Với Random Forest v2.0, mức 5% dùng để thử chế độ ưu tiên phát hiện. "
                   "Đây là giới hạn trên dự đoán chéo, không bảo đảm tỷ lệ báo nhầm trên mạng mới.")
        st.caption("Chọn ngưỡng có Recall cao nhất trong giới hạn báo nhầm trên 5 phần huấn luyện "
                   "tách theo phiên và cách ly 10 giây. Bảng kiểm thử chỉ dùng để báo cáo. "
                   "Thử nghiệm chạy trên máy, không thay đổi ngưỡng của ứng dụng.")
        cap = st.number_input("Giới hạn báo nhầm khi hiệu chỉnh (%)", 0.5, 10.0, 5.0, 0.5)
        if st.button("So sánh hai ngưỡng", key="review_threshold"):
            st.session_state.pop("review_result", None)
            try:
                from ml_pipeline.traffic_review import experiment
                with st.spinner("Đang huấn luyện chéo trên 5 phần dữ liệu…"):
                    st.session_state.review_result = (cap, experiment(cap / 100))
            except Exception as exc:
                st.error(f"Không thể hoàn thành thử nghiệm. {exc}")
        saved = st.session_state.get("review_result")
        if saved and saved[0] == cap:
            rows, attacks, n_train, n_test = saved[1]
            st.caption(f"{n_train} cửa sổ huấn luyện · {n_test} cửa sổ kiểm thử")
            table = pd.DataFrame(rows)
            st.dataframe(table.rename(columns={"profile": "Cấu hình", "split": "Tập",
                "threshold": "Ngưỡng", "far": "Tỷ lệ báo nhầm", "fn": "Bỏ sót", "fp": "Báo nhầm",
                "precision": "Precision", "recall": "Recall", "macro_f1": "Macro F1"}).round(4),
                hide_index=True)
            old, new = rows[1], rows[3]
            st.write(f"Kiểm thử · Bỏ sót {old['fn']} → {new['fn']} · "
                     f"Báo nhầm {old['fp']} → {new['fp']} · "
                     f"Recall {old['recall']:.2%} → {new['recall']:.2%}")
            st.markdown("**Phân loại theo nhóm ở cả hai ngưỡng**")
            st.caption("Mẫu bỏ sót cũng được tính vào mẫu số. Nhãn dựa trên kịch bản thu thập.")
            st.dataframe(pd.DataFrame(attacks), hide_index=True)
            st.download_button("Tải kết quả so sánh CSV", table.to_csv(index=False).encode("utf-8-sig"),
                               "threshold_review.csv", "text/csv", on_click="ignore")
