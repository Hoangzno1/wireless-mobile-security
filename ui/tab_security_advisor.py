"""Local rule-based recommendations and Markdown/PDF report export."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import streamlit as st

from ui.report_pdf import render_pdf


def _score(value):
    return "Chưa đủ dữ liệu để đánh giá" if value is None else f"{value}/100"


def _anonymous_scan(scan):
    # Alert text also embeds SSID and both MAC addresses.
    aps = []
    for i, ap in enumerate(scan.get("scored_networks", []), 1):
        findings = [
            "Nghi ngờ Evil Twin, cần xác minh." if f.startswith("[Nghi ngờ Evil Twin]") else f
            for f in ap.get("findings", [])
        ]
        aps.append(dict(ap, ssid=f"AP {i}", bssid="đã ẩn", findings=findings))
    alerts = [
        dict(a, reason="Trùng tên mạng nhưng cấu hình bảo mật khác nhau.")
        for a in scan.get("evil_twin_alerts", [])
    ]
    return dict(scan, scored_networks=aps, evil_twin_alerts=alerts)


def _build_report(
    scan: dict[str, Any] | None,
    traffic: dict[str, Any] | None,
    *,
    anonymous: bool = False,
    limit: int | None = None,
) -> str:
    if anonymous and scan:
        scan = _anonymous_scan(scan)
    mode = (traffic or {}).get("capture_mode", "CSV")
    lines = [
        "# Báo cáo đánh giá an toàn WiFi",
        "",
        f"- Thời điểm tạo: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "- Lưu ý: kết quả quét WiFi và lưu lượng là hai nguồn độc lập; chưa xác minh cùng AP/thời gian.",
        "",
        "## Kết quả quét WiFi",
        "",
    ]
    if not scan:
        lines.append("Chưa có kết quả quét WiFi.")
    else:
        summary = scan.get("summary", {})
        if scan.get("refresh_warning"):
            lines.append(f"- Cảnh báo: {scan['refresh_warning']} Danh sách WiFi có thể chưa cập nhật.")
        if scan.get("privacy_warning"):
            lines.append(f"- Giới hạn định danh: {scan['privacy_warning']}")
        if scan.get("capture_source"):
            lines.append(f"- Bản ghi AP: {'đã ẩn' if anonymous else scan['capture_source']}")
        lines += [
            f"- Nguồn: {scan.get('scan_mode', 'không rõ')}",
            f"- Thời điểm quét: {scan.get('scanned_at', 'không rõ')}",
            f"- Số AP: {summary.get('total_aps', 0)}",
            f"- Điểm trung bình: {_score(summary.get('average_score'))}",
            f"- AP rủi ro cao: {summary.get('high_risk_count', 0)}",
            f"- Cảnh báo Evil Twin cần xác minh: {summary.get('evil_twin_count', 0)}",
            "",
            "### Phát hiện và khuyến nghị",
            "",
        ]
        analysis = scan.get("ap_analysis", {})
        predictions = analysis.get("results", [])
        if predictions:
            lines.append(
                ("Đánh giá cấu hình bằng bộ luật từ dữ liệu quan sát thực tế."
                 if analysis.get("version") == "observed-config-rules-v1" else
                 f"AI cấu hình {analysis['version']} học từ dữ liệu mô phỏng; chỉ dùng kiểm thử.")
            )
        for i, ap in enumerate(scan.get("scored_networks", [])):
            lines.append(
                f"#### {ap.get('ssid', 'SSID không rõ')} ({ap.get('bssid', 'BSSID không rõ')}) — "
                f"{ap.get('grade', '?')} / {_score(ap.get('score'))}"
            )
            if i < len(predictions):
                item = predictions[i]
                label = "Rủi ro cấu hình" if analysis.get("version") == "observed-config-rules-v1" else "Rủi ro AI"
                lines.append(f"- {label}: {item['risk']} · {item['reason']}")
                if item.get("summary"):
                    lines.append("- " + item["summary"])
                for note in item.get("notes", []):
                    lines.append(
                        f"- Nguy cơ có điều kiện · {note['name']} ({note['basis']}). "
                        f"{note['condition']} {note['action']}"
                    )
            for finding in ap.get("findings", []):
                lines.append(f"- Phát hiện: {finding}")
            for recommendation in ap.get("recommendations", []):
                lines.append(f"- Khuyến nghị: {recommendation}")
            if not ap.get("findings") and not ap.get("recommendations"):
                lines.append("- Chưa có thông tin chi tiết.")
            lines.append("")
        for alert in scan.get("evil_twin_alerts", []):
            lines.append(
                f"- **Cần xác minh Evil Twin ({alert.get('severity', 'Unknown')}):** {alert.get('reason', '')}"
            )
            lines.append(f"  Khuyến nghị: {alert.get('recommendation', 'Kiểm tra với quản trị viên mạng.')}")
        lines.append("")

    lines += [f"## Phân tích lưu lượng {mode}", ""]
    if mode == "ethernet_managed":
        lines.append("Thiếu đặc trưng vô tuyến 802.11. Dự đoán chỉ để tham khảo.")
    if not traffic:
        lines.append("Chưa phân tích lưu lượng.")
    else:
        windows = traffic.get("windows", [])
        predictions = [str(item.get("prediction", "")) for item in windows]
        normal = sum(value.lower() == "normal" for value in predictions)
        anomalous = sum(value.lower() == "anomalous" for value in predictions)
        lines += [
            f"- Tệp nguồn: {'đã ẩn' if anonymous else traffic.get('source', 'không rõ')}",
            f"- Phiên bản mô hình: {traffic.get('model_version', 'không rõ')}",
            f"- Tổng cửa sổ: {len(windows)}",
            f"- Normal: {normal}; Anomalous: {anomalous}",
            "",
        ]
        if traffic.get("advice"):
            lines.append("- Gợi ý từ mô hình: " + traffic["advice"])
        if limit and len(windows) > limit:
            lines.append(f"Hiển thị {limit} cửa sổ đầu tiên. Xem toàn bộ trong báo cáo Markdown.")
        for item in windows[:limit]:
            atk_note = ""
            atk_type = item.get("predicted_attack_type")
            if str(item.get("prediction", "")).lower() == "anomalous" and atk_type and atk_type != "Normal":
                atk_note = f" [{atk_type}]"
            lines.append(
                f"- {item.get('window_start', 'thời gian không rõ')} — "
                f"{item.get('prediction', 'không rõ')}{atk_note} "
                f"(phiên {'đã ẩn' if anonymous else item.get('session_id', 'không rõ')})"
            )
    lines += [
        "",
        "## Giới hạn",
        "",
        "- Cảnh báo là dấu hiệu cần điều tra, không tự xác nhận có tấn công.",
        "- Kết quả phụ thuộc dữ liệu đầu vào và phiên bản bộ luật/mô hình.",
        "- Hai nguồn chỉ được liên kết khi đã xác minh cùng AP và khoảng thời gian.",
        "",
    ]
    return "\n".join(lines)


def render_security_advisor_tab() -> None:
    st.header("💬 Security Advisor & Report")
    from ui.advisor_dashboard import render_dashboard

    render_dashboard()
    scan = st.session_state.get("wifi_scan_result")
    traffic = st.session_state.get("traffic_result")
    if st.session_state.get("live_monitor_enabled"):
        traffic = st.session_state.get("live_traffic_result") or traffic
    if not traffic:
        traffic = (st.session_state.get("saved_live_capture") or {}).get("traffic")
    if traffic and traffic.get("restored"):
        st.info("Đang tư vấn từ kết quả đã lưu trên máy, không phải dữ liệu thu trực tiếp hiện tại.")
    if not scan and not traffic:
        st.info("Chưa có kết quả phân tích. Hãy chạy quét WiFi hoặc phân tích tệp ở các tab tương ứng.")
        return
    summary = (scan or {}).get("summary", {})
    windows = (traffic or {}).get("windows", [])
    anomalous = [w for w in windows if str(w.get("prediction", "")).lower() == "anomalous"]
    cols = st.columns(4)
    cols[0].metric("AP đã quét", summary.get("total_aps", "—"))
    cols[1].metric("Hạng D/F theo quy tắc", summary.get("high_risk_count", "—"))
    cols[2].metric("Chưa đủ dữ liệu chấm điểm theo quy tắc", summary.get("unrated_count", "—"))
    cols[3].metric("Cửa sổ bất thường", f"{len(anomalous)} / {len(windows)}" if traffic else "—")
    if scan:
        st.subheader("Tóm tắt quét WiFi")
        st.caption(
            f"{scan['scan_mode']} · {scan['scanned_at']} · "
            f"{summary.get('evil_twin_count', 0)} cảnh báo cần xác minh"
        )
        if scan.get("refresh_warning"):
            st.warning("Windows chưa xác nhận quét mới. Danh sách WiFi có thể đã cũ.")
        if scan.get("privacy_warning"):
            st.warning(scan["privacy_warning"])
        if scan.get("capture_source"):
            st.text(f"Bản ghi AP: {scan['capture_source']}")
        predictions = scan.get("ap_analysis", {}).get("results", [])
        if predictions:
            high = sum(item["risk"] == "Cao" for item in predictions)
            st.caption(
                f"Đánh giá cấu hình đánh dấu {high} AP rủi ro cao. "
                "Chỉ số rủi ro cao phía trên tính theo hạng D/F của Tab 1."
            )
        for i, ap in enumerate(scan.get("scored_networks", [])):
            item = predictions[i] if i < len(predictions) else {}
            if (
                item.get("risk") == "Cao"
                or item.get("review_behavior")
                or ap.get("grade") in {"D", "F", "N/A"}
                or ap.get("is_evil_twin_suspect")
            ):
                with st.expander(f"Ưu tiên xử lý: {ap.get('ssid')} — {ap.get('grade')} ({_score(ap.get('score'))})"):
                    if item:
                        st.text(f"Cấu hình · {item['risk']} · {item['reason']}")
                        if item.get("summary"):
                            st.write(item["summary"])
                    for finding in ap.get("findings", []):
                        st.markdown(f"- Phát hiện: {finding}")
                    for recommendation in ap.get("recommendations", []):
                        st.markdown(f"- Khuyến nghị: {recommendation}")
        for alert in scan.get("evil_twin_alerts", []):
            st.warning(
                f"{alert.get('reason', 'Có AP trùng SSID với cấu hình yếu hơn.')} "
                "Hãy xác minh BSSID với quản trị viên mạng trước khi kết luận."
            )
    if traffic:
        st.subheader("Tóm tắt lưu lượng")
        st.text(traffic.get("source", ""))
        if traffic.get("capture_mode") == "ethernet_managed":
            st.warning("Thiếu đặc trưng vô tuyến 802.11. Kết quả chỉ để tham khảo.")
        st.write(
            f"{len(anomalous)} cửa sổ bất thường trong {len(windows)} cửa sổ; "
            f"mô hình {traffic.get('model_version', 'không rõ')}."
        )
        if traffic.get("advice"):
            st.info(traffic["advice"])
        if anomalous:
            st.warning("Ưu tiên kiểm tra các khoảng thời gian được gắn nhãn Anomalous và đối chiếu với nguồn dữ liệu mạng.")
    st.caption("Nguồn quét WiFi và dữ liệu lưu lượng được trình bày riêng, chưa được giả định là cùng AP hoặc cùng thời gian.")
    anonymous = st.checkbox("Ẩn SSID, BSSID, tên tệp và mã phiên trong báo cáo", value=True)
    report = _build_report(scan, traffic, anonymous=anonymous)
    left, right = st.columns(2)
    left.download_button(
        "Tải báo cáo Markdown",
        report.encode("utf-8"),
        "wifi_security_report.md",
        "text/markdown",
        on_click="ignore",
    )
    right.download_button(
        "Tải báo cáo PDF",
        lambda: render_pdf(_build_report(scan, traffic, anonymous=anonymous, limit=100)),
        "wifi_security_report.pdf",
        "application/pdf",
        on_click="ignore",
    )
    st.caption("PDF thống kê toàn bộ tệp và liệt kê tối đa 100 cửa sổ đầu. Markdown chứa đầy đủ các dòng.")
