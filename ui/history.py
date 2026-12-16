"""Compare saved scans by hashed BSSID and display their WiFi names."""
import sqlite3

import pandas as pd
import streamlit as st

from core import scan_history
from ai_engine.insights import history_trend


def history_table(rows):
    records = []
    for index, row in enumerate(rows):
        entry = {"Thời điểm": row.stamp, "Tổng AP": row.total, "Rủi ro cao": row.high,
                 "AP mới": "—", "Không còn thấy": "—", "Đổi cấu hình": "—", "Chênh lệch": "—"}
        if index + 1 < len(rows):
            older = rows[index + 1]
            diff = scan_history.compare(older, row)
            delta = row.total - older.total
            entry.update({"AP mới": str(len(diff.added)), "Không còn thấy": str(len(diff.missing)),
                          "Đổi cấu hình": str(len(diff.changed)),
                          "Chênh lệch": f"{delta:+d}" if delta else "0"})
        records.append(entry)
    return pd.DataFrame(records)


def _wifi_name(ap):
    name = ap.get("ssid", "")
    return name if name and name != "<Hidden SSID>" else "SSID ẩn"


def _security(ap):
    auth = ap["authentication"]
    cipher = ap["encryption"]
    if auth == "Unknown":
        auth = "Chưa rõ xác thực"
    cipher = {"None": "Không mã hóa", "Unknown": "Chưa rõ mã hóa"}.get(cipher, cipher)
    return f"{auth} · {cipher}"


def comparison_table(rows, before, after, diff):
    # A name from another scan is only a hint. A BSSID may have been renamed.
    names = {}
    for row in rows:
        for token, ap in row.aps.items():
            if ap.get("ssid") and ap["ssid"] != "<Hidden SSID>":
                names.setdefault(token, set()).add(ap["ssid"])

    records = []
    for status, tokens, snapshot in (
        ("🟢 Mới xuất hiện", diff.added, after),
        ("🔴 Không còn thấy", diff.missing, before),
        ("🟠 Đổi cấu hình", diff.changed, after),
    ):
        group = []
        for token in tokens:
            ap = snapshot.aps[token]
            if "ssid" in ap:
                name = _wifi_name(ap)
            elif len(names.get(token, ())) == 1:
                name = next(iter(names[token])) + " (tên từ lần khác)"
            else:
                name = "Chưa lưu SSID"
            if token in diff.changed:
                detail = " · ".join(diff.changed[token])
            elif token in diff.missing:
                detail = "Trước đó: " + _security(ap)
            else:
                detail = _security(ap)
            group.append({"Tên WiFi (SSID)": name, "Trạng thái": status, "Chi tiết": detail,
                          "Hạ cấp": "Có" if token in diff.weaker else "Không"})
        records.extend(sorted(group, key=lambda r: (r["Tên WiFi (SSID)"].casefold(), r["Chi tiết"])))
    return pd.DataFrame(records)


def _comparison(rows, source):
    by_id = {row.id: row for row in rows}

    def label(i):
        return f"{by_id[i].stamp} · #{i}"

    st.markdown("**So sánh hai lần quét**")
    left, right = st.columns(2)
    end = right.selectbox("Lần sau", list(by_id)[:-1], format_func=label, key=f"end_{source}")
    start = left.selectbox("Lần trước", [i for i in by_id if i < end],
                           format_func=label, key=f"start_{source}_{end}")
    diff = scan_history.compare(by_id[start], by_id[end])
    st.write(f"{len(diff.added)} AP mới · {len(diff.missing)} AP không còn thấy · "
             f"{len(diff.changed)} AP đổi cấu hình")
    if diff.weaker:
        st.warning(f"{len(diff.weaker)} AP có dấu hiệu giảm mức bảo mật. "
                   "Hãy xác minh cấu hình thực tế, đặc biệt với các trường suy luận.")
    details = comparison_table(rows, by_id[start], by_id[end], diff)
    if not details.empty:
        st.dataframe(details, hide_index=True, width="stretch")
        st.caption("Các AP có thể trùng tên WiFi. “Không” nghĩa là chưa ghi nhận hạ cấp, "
                   "kể cả khi AP chỉ xuất hiện trong một lần quét.")
    else:
        st.caption("Hai lần quét ghi nhận cùng danh sách và cấu hình AP có thể đối chiếu.")


def render_history(source, title):
    with st.expander(title):
        try:
            rows = scan_history.recent(source)
            if not rows:
                st.caption("Chưa có lần quét nào được lưu cho nguồn này.")
                return
            st.caption("Mỗi dòng so với lần lưu liền trước cùng nguồn. Dòng cũ nhất là mốc ban đầu (—).")
            st.dataframe(history_table(rows), hide_index=True, width="stretch")
            st.caption("Chênh lệch = tổng AP lần sau trừ tổng AP lần trước. "
                       "AP không còn thấy có thể do tín hiệu yếu hoặc kết quả quét chưa đầy đủ.")
            if any(len(r.aps) != r.total for r in rows):
                st.info("Một số BSSID bị thiếu hoặc trùng. Chỉ AP có mã phân biệt được mới được đối chiếu.")
            if len(rows) >= 2:
                chart = pd.DataFrame([{"Thời điểm": r.stamp, "Tổng AP": r.total}
                                      for r in reversed(rows)])
                st.line_chart(chart, x="Thời điểm", y="Tổng AP", height=190)
                st.caption("Đổi cấu hình gồm thay đổi xác thực, mã hóa, PMF hoặc WPS trên cùng BSSID. "
                           "Giá trị Unknown có thể do thiếu dữ liệu.")
                trend = history_trend(rows)
                if trend:
                    show = st.warning if trend["flag"] else st.caption
                    show(f"Tổng AP gần nhất lệch {trend['delta']:+g} so với trung vị "
                         f"{trend['median']:g} của {trend['n']} lần lưu trước. "
                         + ("Biến động lớn, hãy kiểm tra vị trí và độ mới của lần quét."
                            if trend["flag"] else "Chưa thấy biến động lớn theo thống kê."))
                else:
                    st.caption("Cần 6 lần lưu cùng nguồn để đánh giá biến động tổng AP.")
                _comparison(rows, source)
            st.divider()
            key = f"clear_{source}_{rows[0].id}"
            confirm = st.checkbox(f"Xác nhận xóa {len(rows)} lần quét trong bảng này trên máy chủ",
                                  key=key)
            if st.button("Xóa lịch sử này", disabled=not confirm, key=f"delete_{source}") and confirm:
                scan_history.clear(source, rows[0].id)
                result = st.session_state.get("wifi_scan_result")
                if result and result["scan_mode"] == source:
                    result.pop("changes", None)
                    result.pop("history_id", None)
                    result.pop("behavior", None)
                    result.pop("ap_analysis", None)
                st.session_state.pop("ap_buffer_" + source, None)
                st.rerun()
        except sqlite3.Error as exc:
            st.warning(f"Không thể truy cập lịch sử: {exc}")
