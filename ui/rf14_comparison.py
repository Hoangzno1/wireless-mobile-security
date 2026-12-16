"""Side-by-side binary classification. SHAP and advice remain tied to the main model."""
import pandas as pd
import streamlit as st

from ai_engine.rf14 import predict_rf14


def render_rf14(frame, output, threshold):
    if not st.checkbox("So sánh với Random Forest 14 đặc trưng (thử nghiệm)", key="compare_rf14"):
        return
    st.caption(
        f"RF14 dùng cùng ngưỡng {threshold:.2f} và ước tính 5 số đếm từ 9 cột gốc. "
        "Chỉ so sánh bình thường và bất thường. Nhóm tấn công, SHAP và tư vấn vẫn theo mô hình chính."
    )
    if frame["arp_ratio"].eq(0).all():
        st.info("Không quan sát thấy ARP. Tệp có thể thiếu thông tin này, kể cả khi mạng có ARP.")
    try:
        other = predict_rf14(frame, threshold)
    except FileNotFoundError:
        st.warning("Chưa có RF14. Tạo mô hình bằng python -m ml_pipeline.generalization tại thư mục dự án.")
        return
    except (ValueError, OSError, ImportError, EOFError) as exc:
        st.warning(f"Không thể so sánh RF14. {exc}")
        return
    primary = output["prediction"].reset_index(drop=True)
    changed = primary.ne(other.rf14_prediction)
    flagged = other.rf14_prediction.eq("Anomalous")
    st.write(f"RF14 cảnh báo {int(flagged.sum())}/{len(other)} cửa sổ. "
             f"So với mô hình chính, RF14 thêm {int((changed & flagged).sum())} cảnh báo "
             f"và bỏ {int((changed & ~flagged).sum())} cảnh báo. Cần nhãn thật để biết bên nào đúng.")
    comparison = pd.DataFrame({
        "Dòng": range(1, len(other) + 1),
        "Mô hình chính": primary,
        "Điểm RF14": other.rf14_score,
        "RF14": other.rf14_prediction,
        "Khác nhau": changed,
    })
    only_diff = st.checkbox("Chỉ xem các dòng khác nhau", value=True, key="rf14_diff")
    st.dataframe(comparison.loc[changed] if only_diff else comparison, width="stretch", hide_index=True)
    st.download_button("Tải toàn bộ so sánh RF14", comparison.to_csv(index=False).encode("utf-8-sig"),
                       "rf14_comparison.csv", mime="text/csv", key="rf14_csv")
