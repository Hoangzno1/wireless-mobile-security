import csv

import pandas as pd
import streamlit as st

from ai_engine.ap_validation import COLUMNS, DATA, validate_profiles


def render_validation():
    with st.expander("Kiểm chứng mô hình cấu hình AP bằng nhãn riêng"):
        st.caption("Chỉ đánh giá cây cấu hình. Loại cấu hình trùng cả 4 trường với bộ mô phỏng "
                   "và chỉ tính mỗi cấu hình một lần. Kết quả không dùng để huấn luyện lại.")
        upload = st.file_uploader("CSV UTF-8 có nhãn High, Medium hoặc Low", type=["csv"],
                                  key="ap_independent_labels")
        st.download_button("Tải mẫu CSV trống", ",".join(COLUMNS) + "\n",
                           "ap-validation.csv", "text/csv", key="ap_template")
        if upload is None:
            st.caption("Đang đối chiếu 39 mẫu cũ. Mẫu này cũng là mô phỏng. Để kiểm tra thực tế, "
                       "hãy dùng nhãn do người đánh giá độc lập cung cấp, không dùng dự đoán của ứng dụng.")
        try:
            raw = upload.getvalue() if upload is not None else (DATA / "ap_reference.csv").read_bytes()
            result = validate_profiles(raw)
        except (OSError, ValueError, KeyError, csv.Error) as exc:
            st.warning(f"Chưa thể kiểm tra CSV. {exc}")
            return
        total, decided = result["total"], result["decided"]
        st.write(f"Đã loại {result['overlap']} cấu hình trùng bộ mô phỏng và {result['repeated']} dòng lặp.")
        if not total:
            st.info("Không còn cấu hình mới để kiểm chứng.")
            return
        st.write(f"Đã phân loại {decided}/{total} cấu hình mới · Đúng {result['correct']}/{total} "
                 f"trên toàn bộ tập còn lại · Chưa kết luận {total-decided}")
        st.caption("Hàng là nhãn tham chiếu, cột là dự đoán. Ít mẫu hoặc thiếu nhóm rủi ro "
                   "sẽ hạn chế khả năng đánh giá trên mạng thực.")
        st.dataframe(pd.DataFrame.from_dict(result["matrix"], orient="index"), width="stretch")
