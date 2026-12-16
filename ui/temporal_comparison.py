"""Optional causal model comparison, kept separate from primary predictions and SHAP."""
from pathlib import Path

import pandas as pd
import streamlit as st

from ai_engine.temporal import HISTORY, predict_temporal

REPORT = Path(__file__).resolve().parents[1] / "docs" / "model_review" / "temporal"
SPLITS = {"internal": "31 phiên nội bộ", "external": "3 phiên ngoài ban đầu",
          "additional": "2 phiên bổ sung", "wpa3": "4 phiên WPA3 mới"}


def render_temporal(frame, output, threshold):
    if not st.checkbox("So sánh với Random Forest 5 giây (thử nghiệm)", key="compare_temporal"):
        return
    try:
        other = predict_temporal(frame)
    except FileNotFoundError:
        st.warning("Thiếu RF 5 giây. Tạo mô hình bằng python -m ml_pipeline.temporal_review --train")
        return
    except (ValueError, OSError, ImportError, EOFError, KeyError, TypeError) as exc:
        st.warning(f"Không thể so sánh RF 5 giây. {exc}")
        return
    t = other.attrs["threshold"]
    st.caption(f"Ngưỡng mô hình chính {threshold:.2f} · RF 5 giây {t:.2f}. "
               "Mỗi dự đoán dùng giây hiện tại và tối đa 4 giây liền trước trong cùng phiên. "
               "Khi thiếu một giây, chuỗi bắt đầu lại. SHAP và tư vấn vẫn theo mô hình chính.")
    primary = output.prediction.reset_index(drop=True)
    changed = primary.ne(other.prediction)
    flagged = other.prediction.eq("Anomalous")
    metrics = st.columns(3)
    metrics[0].metric("Đủ 5 giây", f"{other.context_s.eq(HISTORY).sum()}/{len(other)}")
    metrics[1].metric("Chỉ RF 5 giây cảnh báo", int((changed & flagged).sum()))
    metrics[2].metric("Chỉ mô hình chính cảnh báo", int((changed & ~flagged).sum()))
    if not other.context_s.eq(HISTORY).any():
        st.info(f"Tệp này có tối đa {other.context_s.max()} giây liên tiếp trong một phiên.")
    if frame.eapol_ratio.eq(0).all():
        st.info("Không thấy EAPOL trong tệp. Chưa đủ căn cứ để đánh giá trình tự bắt tay.")
    table = pd.DataFrame({
        "Dòng": range(1, len(other) + 1),
        "Thời gian": frame.window_start.reset_index(drop=True),
        "Số giây": other.context_s, "Giây có EAPOL": other.eapol_active_s,
        "Giây có ngắt kết nối": other.deauth_active_s,
        "Mô hình chính": primary, "Điểm RF 5 giây": other.score,
        "RF 5 giây": other.prediction, "Khác nhau": changed,
    })
    if "label" in frame:
        table["Nhãn tham chiếu"] = frame.label.reset_index(drop=True)
        actual = table["Nhãn tham chiếu"].eq("Anomalous")
        for name, flag in [("Mô hình chính", primary.eq("Anomalous")), ("RF 5 giây", flagged)]:
            missed = f"{(actual & ~flag).sum()}/{actual.sum()}" if actual.any() else "không có mẫu bất thường"
            false = f"{(~actual & flag).sum()}/{(~actual).sum()}" if (~actual).any() else "không có mẫu bình thường"
            st.write(f"{name} · Bỏ sót {missed} · Báo nhầm {false}")
    else:
        st.caption("Chưa có nhãn tham chiếu để xác định mô hình nào đúng.")
    only_diff = st.checkbox("Chỉ xem dự đoán khác nhau giữa hai mô hình", True, key="temporal_diff")
    if only_diff and not changed.any():
        st.info("Hai mô hình cho cùng nhãn ở mọi dòng.")
    else:
        st.dataframe(table.loc[changed] if only_diff else table, hide_index=True, width="stretch")
    # Download row numbers rather than user-provided session identifiers.
    table["Thời gian"] = pd.to_datetime(table["Thời gian"].astype(str), format="ISO8601", utc=True)
    table["Ngưỡng chính"] = threshold
    table["Ngưỡng RF 5 giây"] = t
    st.download_button("Tải toàn bộ so sánh 5 giây", table.to_csv(index=False).encode("utf-8-sig"),
                       "rf5s_comparison.csv", "text/csv", key="temporal_csv", on_click="ignore")


def render_scores(rows):
    view = rows[["group", "model", "threshold", "recall", "far", "fn", "fp", "macro_f1"]].copy()
    for col in ("recall", "far", "macro_f1"):
        view[col] = view[col].map("{:.2%}".format)
    view["group"] = view.group.replace({"All": "Tổng"})
    view.columns = ["Phiên", "Mô hình", "Ngưỡng", "Recall", "Tỷ lệ báo nhầm", "Bỏ sót", "Báo nhầm", "Macro F1"]
    st.dataframe(view, hide_index=True, width="stretch")


def render_benchmark():
    with st.expander("So sánh v2, RF14 và RF 5 giây theo bộ dữ liệu"):
        try:
            scores = pd.read_csv(REPORT / "scores.csv")
            attacks = pd.read_csv(REPORT / "groups.csv")
        except (OSError, ValueError):
            st.info("Chưa đọc được bảng so sánh. Chạy python -m ml_pipeline.temporal_review để tạo lại.")
            return
        choices = [s for s in SPLITS if s in scores.split.values]
        split = st.selectbox("Dữ liệu kiểm thử", choices, format_func=SPLITS.get, key="temporal_split")
        rows = scores.loc[scores.split.eq(split)]
        total = rows.loc[rows.group.eq("All")].iloc[0]
        st.caption(f"{total.n:,} cửa sổ một giây · {total.positives:,} bất thường · "
                   f"{total.full_context:,} có đủ 5 giây. Ngưỡng RF 5 giây chọn trên huấn luyện chéo "
                   "với giới hạn báo nhầm 5%. Mức này có thể cao hơn trên dữ liệu mới.")
        if split == "wpa3":
            st.warning("Bốn phiên mới thuộc cùng kho WPA3 đã khảo sát. Tỷ lệ báo nhầm cao. "
                       "Không dùng các kết quả này để kết luận mạng đang bị tấn công.")
        render_scores(rows)
        st.markdown("**Số cửa sổ phát hiện bất thường theo nhãn tham chiếu**")
        st.caption("Bảng này đếm cảnh báo nhị phân, chưa đánh giá khả năng gọi đúng tên từng loại. "
                   "Nhãn Downgrade trong phiên KRACK_DG được giữ theo công bố.")
        st.dataframe(attacks.loc[attacks.split.eq(split)].drop(columns="split").rename(
            columns={"attack": "Nhãn", "positives": "Tổng bất thường"}), hide_index=True, width="stretch")
        st.download_button("Tải kết quả tất cả các tập", scores.to_csv(index=False).encode("utf-8-sig"),
                           "traffic_benchmarks.csv", "text/csv", on_click="ignore")
