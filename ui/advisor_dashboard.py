"""Tab 3: Wi-Fi drill-down, independent of the optional traffic report."""
from collections import Counter
from statistics import mean

import pandas as pd
import streamlit as st

from ai_engine.advisor_report import build_rows, clean, clock, timeline
from ai_engine.behavior import readiness, update_history
from ai_engine.ap_model import analyze_scan
from ui.advisor_pdf import pdf_report


def _distribution(col, title, data, palette):
    col.markdown(f"**{title}**")
    total = sum(data.values()) or 1
    for label, count in data.items():
        color = palette.get(label, "#539aca")
        share = count / total * 100
        # Only fixed labels from the model codebook and numeric totals are displayed.
        from html import escape
        col.markdown(
            f'<div style="display:flex;justify-content:space-between;gap:1em">'
            f'<span>{escape(str(label))}</span><strong>{count} AP · {share:.1f}%</strong></div>'
            f'<div style="height:9px;background:#8883;border-radius:6px;margin:5px 0 12px">'
            f'<div style="height:100%;border-radius:6px;background:{color};width:{share:.3f}%"></div></div>',
            unsafe_allow_html=True)


def render_dashboard():
    scan = st.session_state.get("wifi_scan_result") or {}
    aps = scan.get("scored_networks") or []
    if not aps:
        st.info("Quét Wi-Fi ở Tab 1 để xem tư vấn theo AP. Báo cáo lưu lượng có thể xem riêng bên dưới.")
        return
    try:
        predictions = (scan.get("ap_analysis") or analyze_scan(scan))["results"]
    except (ValueError, KeyError, OSError, TypeError):
        predictions = []
        st.warning("Chưa đọc được mô hình cấu hình. Các khuyến nghị bên dưới vẫn dựa trên dữ liệu quét.")
    source = clean(scan.get("scan_mode") or scan.get("source") or scan.get("scan_source"))
    if "behavior" not in scan and scan.get("scan_mode"):
        scan["behavior"] = update_history(scan, st.session_state)
    behavior = scan.get("behavior") or {}
    origin = behavior.get("origin", "Chưa có lịch sử")
    rows = build_rows(aps, predictions, behavior.get("results", []))
    stamp = clock(scan)
    stale = bool(scan.get("refresh_warning"))
    series = behavior.get("series", [])
    valid = sum(snapshot is not None for _, snapshot in series)
    if stale:
        st.warning("Dữ liệu có thể đã cũ. Lượt này được bỏ qua khi so sánh hành vi.")
    st.subheader("Tổng quan bảo mật")
    st.caption(f"{source or 'Chưa rõ nguồn'}  ·  {stamp or 'Chưa rõ thời điểm'}  ·  {len(rows)} AP")
    scores = [r["score"] for r in rows if r["score"] is not None]
    counts = Counter(r["risk"] for r in rows)
    priority = [r for r in rows if any(x[0] == "Cao" for x in r["issues"])]
    a,b,c = st.columns(3)
    a.metric("Điểm trung bình", f"{mean(scores):.1f}/100" if scores else "—")
    b.metric("AP cần ưu tiên", len(priority))
    c.metric("AI chưa đủ dữ liệu để phân loại", counts["Chưa đủ dữ liệu"])
    st.caption(f"Điểm tính trên {len(scores)} AP có điểm. Ưu tiên nếu hạng D/F, AI đánh giá cao "
               "hoặc phát hiện mạng mở hay cơ chế bảo mật cũ. Mỗi AP chỉ tính một lần.")
    left, right = st.columns(2)
    colors = {"Cao": "#ef6262", "Trung bình": "#e5a336", "Thấp": "#27ae87",
              "Chưa đủ dữ liệu": "#969dad"}
    _distribution(left, "Rủi ro cấu hình theo AI", {k: counts[k] for k in colors}, colors)
    _distribution(right, "Phương thức xác thực", dict(Counter(r["fields"][0] for r in rows).most_common()), {})
    trend = behavior.get("trend", {})
    if len(trend) > 1:
        st.markdown("**Điểm trung bình theo lượt quét**")
        st.line_chart(pd.DataFrame({"Điểm quy tắc trung bình": trend}), height=175)
        st.caption("Số lượng và danh sách AP quan sát được có thể thay đổi giữa các lượt.")
    st.subheader("Tư vấn theo điểm truy cập")
    ordered = sorted(rows, key=lambda r: r["issues"][0][0] != "Cao")
    st.dataframe(pd.DataFrame([{"Mã":r["ref"], "SSID":r["name"], "Hạng":r["grade"],
                               "AI cấu hình":r["risk"], "Ưu tiên":r["issues"][0][0],
                               "Nhận xét":r["issues"][0][1]} for r in ordered]),
                 hide_index=True, use_container_width=True)
    options = {f"{r['name']} · {r['mac'] or r['ref']} · {r['ref']}":r for r in ordered}
    r = options[st.selectbox("Chọn SSID và bộ phát", list(options), key="advisor_ap_pick")]
    st.table(pd.DataFrame([dict(zip(("Xác thực","Mã hóa","PMF","WPS"), r["fields"]))]))
    for label, reason, action in r["issues"]:
        with st.container(border=True):
            st.markdown(f"**{label}** · {reason}")
            st.write(action)
    st.caption("Nguy cơ dựa trên cấu hình quan sát được. Chỉ thay đổi bộ phát bạn có quyền quản trị.")
    st.subheader("Hành vi của AP đã chọn")
    if r["status"] and not stale:
        st.text("Đánh giá lịch sử từ Tab 2 · " + r["status"])
    if r["pattern"] in ("Baseline", "Perturbed") and not stale:
        st.caption("Đối chiếu mô phỏng · " + ("Có biến động" if r["pattern"]=="Perturbed" else "Ổn định"))
    if behavior.get("results"):
        detail = behavior["results"][rows.index(r)]
        reasons = readiness(detail, behavior)
        if reasons:
            st.caption("Isolation Forest · " + " · ".join(reasons))
    st.caption(f"{origin} · {valid} lượt hợp lệ cùng nguồn, tối đa 60 lượt trước và lượt hiện tại. Đổi kênh hoặc tín hiệu "
               "chênh từ 20 điểm phần trăm có thể do môi trường. Đây chưa phải bằng chứng tấn công.")
    if not valid:
        st.info("Cần lượt quét mới có nguồn và thời điểm để lập dòng thời gian.")
    elif not r["key"]:
        st.info("Không có mã AP duy nhất để so sánh. Các bộ phát cùng tên được giữ riêng.")
    else:
        events = timeline(series, r["key"])
        st.dataframe(pd.DataFrame(events[::-1], columns=["Thời điểm","Sự kiện","Đánh giá"]),
                     hide_index=True, use_container_width=True)
        if valid == 1:
            st.caption("Quét lại ở Tab 1 để bắt đầu so sánh với mốc đầu tiên.")
    st.subheader("Báo cáo chi tiết Wi-Fi")
    private = st.checkbox("Ẩn SSID và BSSID trong PDF chi tiết", value=True, key="advisor_private_pdf")
    if st.button("Tạo PDF chi tiết cho tất cả AP", key="advisor_prepare_pdf"):
        try:
            document = pdf_report(rows, series, stamp, private, origin=origin, stale=stale)
        except ImportError:
            st.error("Cần cài ReportLab trong môi trường ứng dụng. Chạy python -m pip install -r requirements.txt")
        except OSError:
            st.error("Không đọc được phông chữ cho PDF. Kiểm tra Arial hoặc DejaVu Sans.")
        else:
            st.download_button("Tải PDF chi tiết Wi-Fi", document, "wifi-advisor.pdf",
                               mime="application/pdf", key="advisor_pdf_download")
    st.divider()
    st.subheader("Tổng hợp quét và báo cáo lưu lượng")
