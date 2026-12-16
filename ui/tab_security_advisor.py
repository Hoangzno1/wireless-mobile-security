"""Local rule-based recommendations and Markdown report export."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import streamlit as st


def _build_report(scan: dict[str, Any] | None, traffic: dict[str, Any] | None) -> str:
    lines = [
        "# Báo cáo đánh giá an toàn WiFi",
        "",
        f"- Thời điểm tạo: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "- Lưu ý: kết quả quét WiFi và CSV là hai nguồn độc lập; chưa xác minh cùng AP/thời gian.",
        "",
        "## Kết quả quét WiFi",
        "",
    ]
    if not scan:
        lines.append("Chưa có kết quả quét WiFi.")
    else:
        summary = scan.get("summary", {})
        lines += [
            f"- Nguồn: {scan.get('scan_mode', 'không rõ')}",
            f"- Thời điểm quét: {scan.get('scanned_at', 'không rõ')}",
            f"- Số AP: {summary.get('total_aps', 0)}",
            f"- Điểm trung bình: {summary.get('average_score', 0)}/100",
            f"- AP rủi ro cao: {summary.get('high_risk_count', 0)}",
            f"- Cảnh báo Evil Twin cần xác minh: {summary.get('evil_twin_count', 0)}",
            "",
            "### Phát hiện và khuyến nghị",
            "",
        ]
        for ap in scan.get("scored_networks", []):
            lines.append(f"#### {ap.get('ssid', 'SSID không rõ')} ({ap.get('bssid', 'BSSID không rõ')}) — {ap.get('grade', '?')} / {ap.get('score', '?')}/100")
            for finding in ap.get("findings", []):
                lines.append(f"- Phát hiện: {finding}")
            for recommendation in ap.get("recommendations", []):
                lines.append(f"- Khuyến nghị: {recommendation}")
            if not ap.get("findings") and not ap.get("recommendations"):
                lines.append("- Chưa có thông tin chi tiết.")
            lines.append("")
        for alert in scan.get("evil_twin_alerts", []):
            lines.append(f"- **Cần xác minh Evil Twin ({alert.get('severity', 'Unknown')}):** {alert.get('reason', '')}")
            lines.append(f"  Khuyến nghị: {alert.get('recommendation', 'Kiểm tra với quản trị viên mạng.')}")
        lines.append("")

    lines += ["## Phân tích lưu lượng CSV", ""]
    if not traffic:
        lines.append("Chưa phân tích lưu lượng.")
    else:
        windows = traffic.get("windows", [])
        predictions = [str(item.get("prediction", "")) for item in windows]
        normal = sum(value.lower() == "normal" for value in predictions)
        anomalous = sum(value.lower() == "anomalous" for value in predictions)
        lines += [
            f"- Tệp nguồn: {traffic.get('source', 'không rõ')}",
            f"- Phiên bản mô hình: {traffic.get('model_version', 'không rõ')}",
            f"- Tổng cửa sổ: {len(windows)}",
            f"- Normal: {normal}; Anomalous: {anomalous}",
            "",
        ]
        for item in windows:
            extra = ""
            if item.get("attack_type") and str(item.get("attack_type")) != "Normal":
                extra += f" [{item.get('attack_type')}]"
            if item.get("top_reasons"):
                extra += f" — Lý do SHAP: {item.get('top_reasons')}"
            lines.append(
                f"- {item.get('window_start', 'thời gian không rõ')} — {item.get('prediction', 'không rõ')}{extra} (phiên {item.get('session_id', 'không rõ')})"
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
    scan = st.session_state.get("wifi_scan_result")
    traffic = st.session_state.get("traffic_result")
    if not scan and not traffic:
        st.info("Chưa có kết quả phân tích. Hãy chạy quét WiFi hoặc tải CSV ở các tab tương ứng.")
    if scan:
        summary = scan.get("summary", {})
        st.subheader("Tóm tắt quét WiFi")
        st.write(f"{summary.get('total_aps', 0)} AP · {summary.get('high_risk_count', 0)} AP rủi ro cao · {summary.get('evil_twin_count', 0)} cảnh báo cần xác minh")
        for ap in scan.get("scored_networks", []):
            if ap.get("grade") in {"D", "F"} or ap.get("is_evil_twin_suspect"):
                with st.expander(f"Ưu tiên xử lý: {ap.get('ssid')} — {ap.get('grade')} ({ap.get('score')}/100)"):
                    for item in ap.get("findings", []):
                        st.markdown(f"- Phát hiện: {item}")
                    for item in ap.get("recommendations", []):
                        st.markdown(f"- Khuyến nghị: {item}")
        for alert in scan.get("evil_twin_alerts", []):
            st.warning(f"{alert.get('reason', 'Có AP trùng SSID với cấu hình yếu hơn.')} Hãy xác minh BSSID với quản trị viên mạng trước khi kết luận.")
    if traffic:
        windows = traffic.get("windows", [])
        anomalous = [item for item in windows if str(item.get("prediction", "")).lower() == "anomalous"]
        st.subheader("Tóm tắt lưu lượng")
        st.write(f"{len(anomalous)} cửa sổ bất thường trong {len(windows)} cửa sổ; mô hình {traffic.get('model_version', 'không rõ')}.")
        if anomalous:
            st.warning("Ưu tiên kiểm tra các khoảng thời gian được gắn nhãn Anomalous và đối chiếu với nguồn dữ liệu mạng.")
    st.caption("Nguồn quét WiFi và dữ liệu CSV được trình bày riêng, chưa được giả định là cùng AP hoặc cùng thời gian.")
    report = _build_report(scan, traffic)
    st.download_button(
        "Tải báo cáo Markdown",
        data=report.encode("utf-8"),
        file_name="wifi_security_report.md",
        mime="text/markdown",
        type="primary",
    )
