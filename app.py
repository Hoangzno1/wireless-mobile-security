import streamlit as st

from ui.tab_live_scanner import render_live_scanner_tab
from ui.ap_analysis import render_ap_analysis
from ui.tab_traffic_analyzer import render_traffic_analyzer_tab
from ui.tab_security_advisor import render_security_advisor_tab
from ui.tab_model_evaluation import render_model_evaluation_tab

st.set_page_config(
    page_title="WiFi Security Analyzer",
    page_icon="🛡️",
    layout="wide",
)
st.title("🛡️ WiFi Security Analyzer")
st.caption("Quét WiFi, đánh giá từng AP bằng AI và phân tích thêm lưu lượng từ tệp nếu có.")

tabs = st.tabs([
    "📡 WiFi Scanner",
    "📊 AI Analyzer",
    "💬 Security Advisor",
    "📈 Model Evaluation",
])
with tabs[0]:
    render_live_scanner_tab()
with tabs[1]:
    from ui.live_monitor import render_live_monitor
    render_live_monitor()
    st.divider()
    render_ap_analysis()
    st.divider()
    render_traffic_analyzer_tab()
with tabs[2]:
    render_security_advisor_tab()
with tabs[3]:
    render_model_evaluation_tab()
