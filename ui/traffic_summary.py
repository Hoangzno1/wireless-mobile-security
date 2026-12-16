"""Shared display for uploaded traffic."""
import pandas as pd
import streamlit as st
from ai_engine.traffic_summary import summarize_traffic


def render_traffic_summary(windows):
    sessions, bursts = summarize_traffic(windows)
    st.subheader("Cảnh báo theo phiên và đợt")
    st.caption("Phiên có cảnh báo nếu có ít nhất một giây Anomalous. Gom đợt khi các cảnh báo "
               "liên tiếp cùng phiên cách nhau tối đa 5 giây. Không đổi nhãn giây xen giữa; "
               "đây chưa phải Recall/FAR cấp phiên đã kiểm chứng.")
    st.dataframe(pd.DataFrame(sessions), width="stretch", hide_index=True)
    if bursts:
        st.dataframe(pd.DataFrame(bursts), width="stretch", hide_index=True)
