"""Giao diện Tab 1: Quét WiFi trực tiếp, Chấm điểm An toàn 802.11 & Phát hiện Evil Twin.

Có thể được nhúng vào `app.py` thông qua hàm `render_live_scanner_tab()`
hoặc chạy độc lập để kiểm thử: `streamlit run ui/tab_live_scanner.py`.
"""

from __future__ import annotations

import sys
from time import monotonic
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

# Đảm bảo import hoạt động kể cả khi chạy trực tiếp `streamlit run ui/tab_live_scanner.py`
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from core.security_scorer import EvilTwinAlert, ScoredNetwork, evaluate_networks
from core.wifi_scanner import (
    SIMULATED_SCENARIOS,
    get_simulated_scenarios,
    load_simulated_networks,
    scan_wifi_windows_with_status,
)

SESSION_RESULT_KEY = "wifi_scan_result"


def _auto_refresh_due(enabled: bool, manual: bool) -> bool:
    """Request a full app rerun only when the next scan is due."""
    key = "wifi_next_refresh"
    if not enabled:
        st.session_state.pop(key, None)
        return False

    @st.fragment(run_every=5)
    def timer():
        if monotonic() >= st.session_state.get(key, float("inf")):
            st.rerun()

    now = monotonic()
    due = manual or now >= st.session_state.get(key, 0)
    if due:
        st.session_state[key] = now + 60
    timer()
    return due


def _store_result_in_session(evaluation: Dict[str, Any], scan_mode: str) -> None:
    """Lưu kết quả đánh giá vào `st.session_state` để chia sẻ cho Tab 3 (AI Advisor & Report)."""
    scored_dicts = [item.to_dict() for item in evaluation["scored_networks"]]
    alert_dicts = [alert.to_dict() for alert in evaluation["evil_twin_alerts"]]

    st.session_state[SESSION_RESULT_KEY] = {
        "scored_networks": scored_dicts,
        "evil_twin_alerts": alert_dicts,
        "summary": evaluation["summary"],
        "scan_mode": scan_mode,
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _render_evil_twin_alerts(alerts: List[Dict[str, Any]]) -> None:
    """Hiển thị khu vực cảnh báo Access Point giả mạo (Evil Twin)."""
    if not alerts:
        st.info("Không có cảnh báo Evil Twin từ các AP đủ dữ liệu để so sánh.")
        return

    st.error(f"🚨 {len(alerts)} cảnh báo nghi ngờ Evil Twin cần xác minh")
    for idx, alert in enumerate(alerts, start=1):
        with st.expander(
            f"⚠️ Cảnh báo #{idx}: SSID '{alert['ssid']}' — Nghi ngờ BSSID {alert['suspected_bssid']} "
            f"[{alert['severity']}]",
            expanded=True,
        ):
            col1, col2 = st.columns(2)
            with col1:
                st.markdown(f"**AP tham chiếu (chưa xác minh):** `{alert['legitimate_bssid']}`")
                st.markdown(f"- Bảo mật: `{alert['legitimate_security']}`")
                st.markdown(f"- Tín hiệu: `{alert['legitimate_signal']}%`")
            with col2:
                st.markdown(f"**AP nghi ngờ giả mạo:** `{alert['suspected_bssid']}`")
                st.markdown(f"- Bảo mật: `{alert['suspected_security']}`")
                signal_note = " *(cao bất thường)*" if alert.get("signal_anomaly") else ""
                st.markdown(f"- Tín hiệu: `{alert['suspected_signal']}%`{signal_note}")

            st.warning(f"**Phân tích:** {alert['reason']}")
            st.info(f"**Khuyến nghị:** {alert['recommendation']}")


def _render_risk_table(scored_networks: List[Dict[str, Any]]) -> None:
    """Hiển thị bảng tổng hợp điểm an toàn và mức độ rủi ro của từng Access Point."""
    st.subheader("📋 Bảng đánh giá bảo mật IEEE 802.11")

    filter_col1, filter_col2 = st.columns([2, 1])
    with filter_col1:
        keyword = st.text_input(
            "Tìm theo SSID hoặc BSSID",
            placeholder="Nhập tên mạng WiFi hoặc địa chỉ MAC...",
            key="live_scanner_search",
        ).strip().lower()
    with filter_col2:
        selected_grades = st.multiselect(
            "Lọc theo xếp hạng",
            options=["A", "B", "C", "D", "F", "N/A"],
            default=["A", "B", "C", "D", "F", "N/A"],
            key="live_scanner_grade_filter",
        )

    filtered = [
        item
        for item in scored_networks
        if item["grade"] in selected_grades
        and (
            not keyword
            or keyword in item["ssid"].lower()
            or keyword in item["bssid"].lower()
        )
    ]

    if not filtered:
        st.info("Không có Access Point nào khớp với bộ lọc hiện tại.")
        return

    rows = []
    for item in filtered:
        rows.append(
            {
                "SSID": item["ssid"],
                "BSSID": item["bssid"],
                "Điểm": item["score"],
                "Hạng": item["grade"],
                "Mức rủi ro": item["risk_label"],
                "Evil Twin": "🚨 Nghi ngờ" if item["is_evil_twin_suspect"] else "Không có cảnh báo",
                "Xác thực": item["authentication"],
                "Mã hóa": item["encryption"],
                "802.11w PMF": item["pmf_status"],
                "WPS": item["wps_status"],
                "Tín hiệu (%)": item["signal_percent"],
                "Băng tần": f"{item['band']} (Ch {item['channel']})",
            }
        )

    df = pd.DataFrame(rows)
    st.dataframe(
        df,
        width="stretch",
        hide_index=True,
        column_config={
            "Điểm": st.column_config.ProgressColumn(
                "Điểm (0–100)",
                min_value=0,
                max_value=100,
                format="%d/100",
            ),
            "Tín hiệu (%)": st.column_config.ProgressColumn(
                "Tín hiệu",
                min_value=0,
                max_value=100,
                format="%d%%",
            ),
        },
    )


def _render_ap_detail_inspector(scored_networks: List[Dict[str, Any]]) -> None:
    """Hiển thị phân tích chi tiết điểm số, lỗ hổng và khuyến nghị cho 1 AP được chọn."""
    st.subheader("🔎 Chi tiết chấm điểm & Khuyến nghị theo Access Point")

    options = {
        f"[{item['grade']} - {item['risk_label']}] {item['ssid']} ({item['bssid']})": item
        for item in scored_networks
    }
    selected_label = st.selectbox(
        "Chọn Access Point để xem chi tiết",
        options=list(options.keys()),
        key="live_scanner_detail_select",
    )
    ap = options[selected_label]
    if ap["source"] == "live_netsh":
        observed = sum(value == "observed" for value in ap["evidence"].values())
        st.caption(f"Quan sát trực tiếp: {observed}/4 tiêu chí ({observed * 25}%). "
                   "Tỷ lệ này thể hiện độ đầy đủ dữ liệu, không phải điểm bảo mật.")

    c1, c2, c3, c4 = st.columns(4)
    labels = {"observed": "Quan sát", "inferred": "Suy luận",
              "unknown": "Chưa xác định", "simulated": "Mô phỏng"}
    for col, name, key, points, limit in (
        (c1, "Xác thực", "authentication", "auth_score", 50),
        (c2, "Mã hóa", "encryption", "encryption_score", 30),
        (c3, "PMF", "pmf_status", "pmf_score", 10),
        (c4, "WPS", "wps_status", "wps_score", 10),
    ):
        origin = ap["evidence"][key]
        value = "—" if origin == "unknown" else ap[key]
        col.metric(name, value)
        credit = f"{ap[points]}/{limit}" if ap["score"] is not None else "—"
        col.caption(f"{labels[origin]} · {credit}")
    if ap["score"] is None:
        st.warning("Chưa đủ dữ liệu để xếp hạng.")
    else:
        st.caption(f"Điểm cấu hình: {ap['score']}/100 · Hạng {ap['grade']}")

    if ap["penalty"] > 0:
        st.error(f"Điểm phạt do nghi ngờ Evil Twin: **-{ap['penalty']} điểm** (Giới hạn xếp hạng F — Nguy hiểm).")

    col_left, col_right = st.columns(2)
    with col_left:
        st.markdown("**Các phát hiện / lỗ hổng:**")
        for finding in ap["findings"]:
            st.markdown(f"- {finding}")
    with col_right:
        st.markdown("**Khuyến nghị khắc phục:**")
        if ap["recommendations"]:
            for rec in ap["recommendations"]:
                st.markdown(f"- {rec}")
        else:
            st.markdown("- Duy trì cấu hình hiện tại và định kỳ cập nhật firmware cho Access Point.")


def render_live_scanner_tab() -> None:
    """Hàm chính dựng giao diện Tab 1 (Live WiFi Security Scanner)."""
    st.header("📡 Quét WiFi & Đánh giá An toàn IEEE 802.11")
    st.caption(
        "Quét trực tiếp các mạng WiFi xung quanh qua `netsh wlan show networks mode=bssid` "
        "hoặc chạy kịch bản mô phỏng để chấm điểm bảo mật (0–100, A–F) và phát hiện Evil Twin."
    )

    mode_col, scenario_col, action_col = st.columns([2, 3, 1.5])
    with mode_col:
        scan_mode = st.radio(
            "Chế độ quét",
            options=["Kịch bản mô phỏng (Demo)", "Quét trực tiếp (Windows netsh)"],
            horizontal=False,
            key="live_scanner_mode",
        )

    scenario_key = "mixed_campus"
    with scenario_col:
        if scan_mode == "Kịch bản mô phỏng (Demo)":
            scenarios = get_simulated_scenarios()
            scenario_key = st.selectbox(
                "Chọn kịch bản kiểm thử",
                options=list(scenarios.keys()),
                format_func=lambda k: scenarios[k],
                key="live_scanner_scenario",
            )
            st.caption(SIMULATED_SCENARIOS[scenario_key]["description"])
        else:
            st.info(
                "Sử dụng card mạng WiFi trên Windows (`netsh`). "
                "Lưu ý: Trên Windows 11 cần bật quyền Location để đọc danh sách BSSID."
            )

    with action_col:
        st.write("")
        st.write("")
        btn_label = (
            "🔍 Quét WiFi ngay"
            if scan_mode == "Quét trực tiếp (Windows netsh)"
            else "▶️ Chạy mô phỏng"
        )
        run_clicked = st.button(btn_label, type="primary", width="stretch")

    live = scan_mode == "Quét trực tiếp (Windows netsh)"
    auto = live and hasattr(st, "fragment") and st.checkbox(
        "Tự động quét mỗi 60 giây", value=False, key="wifi_auto_scan",
        help="Quét ngay khi bật và tiếp tục khi ứng dụng đang mở, kể cả khi xem tab khác.",
    )
    if _auto_refresh_due(auto, run_clicked) or run_clicked:
        st.session_state.pop(SESSION_RESULT_KEY, None)
        with st.spinner("Đang thu thập dữ liệu WiFi và phân tích bảo mật 802.11..."):
            if scan_mode == "Quét trực tiếp (Windows netsh)":
                with st.spinner("Đang chờ Windows quét mới các mạng WiFi…"):
                    networks, error_msg, refresh_warning = scan_wifi_windows_with_status()
                if error_msg:
                    if refresh_warning:
                        st.warning(refresh_warning)
                    st.error(error_msg)
                else:
                    evaluation = evaluate_networks(networks)
                    _store_result_in_session(evaluation, scan_mode="live_netsh")
                    st.session_state[SESSION_RESULT_KEY]["refresh_warning"] = refresh_warning
            else:
                networks = load_simulated_networks(scenario_key)
                evaluation = evaluate_networks(networks)
                _store_result_in_session(evaluation, scan_mode=f"simulation:{scenario_key}")

    # Hiển thị kết quả nếu đã có trong session_state
    result = st.session_state.get(SESSION_RESULT_KEY)
    if not result:
        st.info("Nhấn nút ở trên để bắt đầu quét WiFi trực tiếp hoặc chạy kịch bản mô phỏng.")
        return

    summary = result["summary"]
    st.divider()
    st.caption(f"Đọc danh sách lúc: `{result['scanned_at']}` | Nguồn dữ liệu: `{result['scan_mode']}`")
    if result["scan_mode"] == "live_netsh":
        if result.get("refresh_warning"):
            st.warning(result["refresh_warning"] + " Danh sách do Windows cung cấp có thể là dữ liệu cũ.")
        elif "refresh_warning" in result:
            st.success("Windows đã xác nhận quét xong.")

    # 1. Thẻ chỉ số tổng quan
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Tổng số AP", summary["total_aps"])
    average = summary["average_score"]
    m2.metric("Điểm TB (AP đã xếp hạng)", "—" if average is None else f"{average} / 100")
    m3.metric("AP rủi ro cao (D/F)", summary["high_risk_count"])
    m4.metric("Cảnh báo Evil Twin", summary["evil_twin_count"])

    if result["scan_mode"].startswith("simulation:"):
        st.info("Dữ liệu mô phỏng · Kết quả chỉ dùng để kiểm thử.")
    st.caption(f"Đã xếp hạng: {summary['rated_count']} · Chưa đủ dữ liệu: {summary['unrated_count']}")
    if not result["scored_networks"]:
        st.info("Không có AP để đánh giá.")
        return

    # 2. Cảnh báo Evil Twin
    _render_evil_twin_alerts(result["evil_twin_alerts"])

    # 3. Bảng đánh giá rủi ro
    _render_risk_table(result["scored_networks"])

    # 4. Chi tiết từng AP
    _render_ap_detail_inspector(result["scored_networks"])


if __name__ == "__main__":
    st.set_page_config(
        page_title="Live WiFi Security Scanner (Tab 1)",
        page_icon="🛡️",
        layout="wide",
    )
    render_live_scanner_tab()
