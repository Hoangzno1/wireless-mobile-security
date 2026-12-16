"""Giao diện Tab 1: Quét WiFi trực tiếp, Chấm điểm An toàn 802.11 & Phát hiện Evil Twin.

Có thể được nhúng vào `app.py` thông qua hàm `render_live_scanner_tab()`
hoặc chạy độc lập để kiểm thử: `streamlit run ui/tab_live_scanner.py`.
"""

from __future__ import annotations

import sys
import platform
import sqlite3
from math import ceil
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

from core import scan_history
from ui.history import render_history
from core.security_scorer import EvilTwinAlert, ScoredNetwork, evaluate_networks
from core.wifi_scanner import (
    SIMULATED_SCENARIOS,
    get_simulated_scenarios,
    load_simulated_networks,
    scan_wifi_windows_with_status,
    scan_wifi_macos_with_status,
)

SESSION_RESULT_KEY = "wifi_scan_result"
AUTO_INTERVAL = 60
DEADLINE_KEY = "wifi_next_refresh"


def _auto_refresh_due(enabled: bool) -> bool:
    if not enabled:
        st.session_state.pop(DEADLINE_KEY, None)
        return False
    now = monotonic()
    if DEADLINE_KEY not in st.session_state:
        st.session_state[DEADLINE_KEY] = now + AUTO_INTERVAL
    return now >= st.session_state[DEADLINE_KEY]


@st.fragment(run_every=1)
def _countdown():
    deadline = st.session_state.get(DEADLINE_KEY)
    if deadline is None:
        return
    remaining = ceil(deadline - monotonic())
    if remaining <= 0:
        st.rerun()
    else:
        st.caption(f"Lần quét tự động tiếp theo sau {remaining} giây.")


def _store_result_in_session(evaluation: Dict[str, Any], scan_mode: str) -> None:
    """Lưu kết quả đánh giá vào `st.session_state` để chia sẻ cho Tab 2 và Tab 3."""
    scored_dicts = [item.to_dict() for item in evaluation["scored_networks"]]
    alert_dicts = [alert.to_dict() for alert in evaluation["evil_twin_alerts"]]

    st.session_state[SESSION_RESULT_KEY] = {
        "scored_networks": scored_dicts,
        "evil_twin_alerts": alert_dicts,
        "summary": evaluation["summary"],
        "scan_mode": scan_mode,
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _security_label(ap, key):
    value = ap[key]
    if key == "wps_status" and ap.get("wps_advertised"):
        return "Mở ghép nối" if value == "Enabled" else "Có hỗ trợ WPS"
    if value == "Unknown":
        return "Chưa xác minh"
    if ap["evidence"][key] == "inferred":
        return f"{value} (suy luận)"
    return value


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
                "802.11w PMF": _security_label(item, "pmf_status"),
                "WPS": _security_label(item, "wps_status"),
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
        if key in ("pmf_status", "wps_status"):
            value = _security_label(ap, key)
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


def _scan_platform():
    return platform.system()


def render_live_scanner_tab() -> None:
    """Hàm chính dựng giao diện Tab 1 (Live WiFi Security Scanner)."""
    st.header("📡 Quét WiFi & Đánh giá An toàn IEEE 802.11")
    st.caption(
        "Quét các mạng Wi-Fi xung quanh, chấm điểm cấu hình và kiểm tra dấu hiệu Evil Twin."
    )

    mode_col, scenario_col, action_col = st.columns([2, 3, 1.5])
    with mode_col:
        os_name = _scan_platform()
        native_mode = {"Darwin": "Quét trực tiếp (macOS)",
                       "Windows": "Quét trực tiếp (Windows)"}.get(os_name)
        options = ["Chạy demo", "Chạy thực tế"]
        if st.session_state.get("live_scanner_mode") not in options:
            old = st.session_state.get("live_scanner_mode")
            st.session_state["live_scanner_mode"] = "Chạy demo" if old == "Kịch bản mô phỏng (Demo)" else "Chạy thực tế"
        with st.expander("Tùy chọn nâng cao", expanded=False):
            selected_mode = st.radio("Chế độ chạy", options, index=1, key="live_scanner_mode")
            st.caption("Chạy thực tế tự nhận hệ điều hành của máy chạy ứng dụng. Demo dùng dữ liệu mô phỏng.")
        scan_mode = "Kịch bản mô phỏng (Demo)" if selected_mode == "Chạy demo" else native_mode
        if scan_mode is None:
            st.error(f"Chưa hỗ trợ quét trực tiếp trên {os_name}. Bạn có thể chọn Chạy demo.")
            return
        st.caption("Nguồn: " + (f"Wi-Fi trực tiếp · {'macOS' if os_name == 'Darwin' else os_name}"
                               if selected_mode == "Chạy thực tế" else "Dữ liệu mô phỏng"))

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
        elif scan_mode == "Quét trực tiếp (Windows)":
            st.caption("Windows cần quyền Location để đọc danh sách mạng.")
        elif scan_mode == "Quét trực tiếp (macOS)":
            st.caption("macOS có thể ẩn tên mạng và BSSID; PMF/WPS cần bản bắt gói để xác minh.")

    with action_col:
        st.write("")
        st.write("")
        btn_label = ("▶️ Chạy demo" if scan_mode == "Kịch bản mô phỏng (Demo)"
                     else "🔍 Quét Wi-Fi")
        run_clicked = st.button(btn_label, type="primary", width="stretch")

    live = scan_mode != "Kịch bản mô phỏng (Demo)"
    with st.expander("Quét tự động và lịch sử", expanded=False):
        auto = scan_mode.startswith("Quét trực tiếp") and st.checkbox(
            "Tự động quét mỗi 60 giây", value=False, key="wifi_auto_scan",
            help="Lần đầu sau 60 giây. Mỗi lần quét xong, kể cả quét thủ công, bộ đếm bắt đầu lại từ 60 giây.",
        )
        save_history = st.checkbox(
            "Lưu lịch sử quét kèm tên WiFi (SSID) trên máy chạy ứng dụng", value=False,
            key="save_history_with_ssid",
            help="Tên WiFi hiển thị cho người dùng chung máy chủ. Giữ tối đa 100 lần quét, chỉ lưu mã băm BSSID. "
                 "Bỏ chọn để dừng ghi. Dữ liệu đã lưu vẫn còn trên máy.",
        )
        st.caption("Tab 2 so sánh tối đa 60 lần quét trước. Khi tắt lưu, dữ liệu hành vi chỉ giữ "
                   "trong phiên hiện tại. Bật lưu để dùng lịch sử SQLite qua các lần mở ứng dụng.")
    backends = {"Quét trực tiếp (Windows)": ("live_netsh", scan_wifi_windows_with_status),
                "Quét trực tiếp (macOS)": ("live_macos", scan_wifi_macos_with_status)}
    source = backends[scan_mode][0] if live else f"simulation:{scenario_key}"
    selected_before = st.session_state.get("wifi_selected_scan_source", source)
    st.session_state["wifi_selected_scan_source"] = source
    if selected_before != source:
        st.session_state.pop(SESSION_RESULT_KEY, None)
    due = _auto_refresh_due(auto)
    if due or run_clicked:
        st.session_state.pop(SESSION_RESULT_KEY, None)
        # Disarm while blocked in Windows or saving history. A rerun must not double-scan.
        st.session_state.pop(DEADLINE_KEY, None)
        try:
            with st.spinner("Đang thu thập và đánh giá dữ liệu WiFi…"):
                warning = None
                if live:
                    networks, error, warning = backends[scan_mode][1]()
                    if error:
                        if warning:
                            st.warning(warning)
                        st.error(error)
                        return
                else:
                    networks = load_simulated_networks(scenario_key)
                _store_result_in_session(evaluate_networks(networks), scan_mode=source)
                if live:
                    snapshot = st.session_state[SESSION_RESULT_KEY]
                    snapshot["scan_status"] = "unconfirmed" if source == "live_netsh" and warning else "confirmed"
                    snapshot["refresh_warning"] = warning if source == "live_netsh" else None
                    snapshot["privacy_warning"] = warning if source == "live_macos" else None

                if save_history:
                    snapshot = st.session_state[SESSION_RESULT_KEY]
                    try:
                        snapshot["changes"] = scan_history.record(snapshot, store_ssid=True)
                    except sqlite3.Error as exc:
                        st.warning(f"Không thể lưu lịch sử: {exc}")
        finally:
            if auto:
                st.session_state[DEADLINE_KEY] = monotonic() + AUTO_INTERVAL
                _countdown()
    elif auto:
        _countdown()

    title = ("Lịch sử quét WiFi trực tiếp" if live else
             f"Lịch sử mô phỏng · {SIMULATED_SCENARIOS[scenario_key]['name']}")
    render_history(source, title)
    # Hiển thị kết quả nếu đã có trong session_state
    result = st.session_state.get(SESSION_RESULT_KEY)
    if not result:
        st.info("Nhấn nút ở trên để bắt đầu quét WiFi trực tiếp hoặc chạy kịch bản mô phỏng.")
        return

    if save_history and result.get("changes"):
        st.warning("Có thay đổi so với lần lưu trước. Hãy đối chiếu cấu hình và độ đầy đủ dữ liệu.")
        for change in result["changes"]:
            st.text(change)
    summary = result["summary"]
    st.divider()
    st.caption(f"Đọc danh sách lúc: `{result['scanned_at']}` | Nguồn dữ liệu: `{result['scan_mode']}`")
    if result.get("capture_source"):
        st.text(f"Bản ghi AP: {result['capture_source']}")
    if result.get("privacy_warning"):
        st.warning(result["privacy_warning"])
    if st.button("Xóa kết quả AP hiện tại", key="clear_ap_result"):
        st.session_state.pop(SESSION_RESULT_KEY, None)
        st.rerun()
    if result["scan_mode"] != "live_netsh" and result.get("refresh_warning"):
        st.warning(result["refresh_warning"])
    if result["scan_mode"] == "live_netsh":
        if result.get("refresh_warning"):
            st.warning(result["refresh_warning"])
        elif "refresh_warning" in result:
            st.success("Windows đã xác nhận quét xong.")
        aps = result["scored_networks"]
        pmf = sum(ap["evidence"]["pmf_status"] == "observed" for ap in aps)
        wps = sum(bool(ap.get("wps_advertised")) for ap in aps)
        st.caption(f"Đọc trực tiếp PMF trên {pmf}/{len(aps)} AP · {wps}/{len(aps)} AP thông báo có hỗ trợ WPS. "
                   "“Có hỗ trợ WPS” chưa cho biết AP có đang mở ghép nối hay không. "
                   "“Chưa xác minh” không có nghĩa là đã tắt.")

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

    st.caption("Mở Tab 2 · AI Analyzer để xem phân tích tự động từng AP, không cần xuất tệp.")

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
