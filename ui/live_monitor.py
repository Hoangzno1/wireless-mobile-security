"""Continuous passive monitor UI; privileged capture is a separate Terminal process."""
from datetime import datetime, timezone
from pathlib import Path
import shlex
import sys
import platform
import time

import pandas as pd
import streamlit as st

from core.live_monitor import analyze_snapshot, read_snapshot, read_native_snapshot
from core.result_store import load_capture, save_capture, result_path

LIVE_DIRECTORY = Path.home() / "Library" / "Caches" / "wifi-security-analyzer"


@st.fragment(run_every=2)
def _monitor(snapshot_path):
    if not st.session_state.get("live_monitor_enabled"):
        return
    try:
        if st.session_state.get("native_sniffer_source"):
            native_state = st.session_state.setdefault("native_sniffer_reader", {})
            snapshot = read_native_snapshot(native_state, st.session_state["native_sniffer_since"])
        else:
            snapshot = read_snapshot(snapshot_path)
    except FileNotFoundError:
        st.info("Đang chờ bộ thu thập. Với Sniffer macOS: chọn kênh và bấm Start sau khi bật theo dõi. "
                "Chưa có dữ liệu mới để kết luận.")
        return
    except (OSError, ValueError, KeyError, TypeError) as exc:
        st.error(f"Không đọc được nguồn trực tiếp: {exc}")
        return
    st.caption(f"Nguồn: {snapshot['interface']} · cập nhật {snapshot['updated_at']} · "
               f"{snapshot.get('total_packets', 0):,} khung · chỉ quan sát kênh card đang thu")
    if snapshot.get("capture_source"):
        st.text(f"Bản thu mới: {snapshot['capture_source']}")
    if snapshot["status"] == "error":
        st.error(snapshot.get("message") or "Bộ thu thập gặp lỗi.")
        return
    if snapshot["stale"]:
        st.warning("Nguồn đã dừng hoặc quá 10 giây chưa cập nhật. Không đưa ra dự đoán mới.")
        return
    last_packet = snapshot.get("last_packet_at")
    if last_packet is None or datetime.now(timezone.utc).timestamp() - last_packet > 10:
        diagnostic = snapshot.get("diagnostics")
        if diagnostic is None:
            st.warning("Bộ thu thập đang chạy bản cũ. Dừng bằng Ctrl+C trong Terminal, "
                       "sau đó chạy lại lệnh để nạp bộ đọc và thông tin chẩn đoán mới.")
        elif diagnostic["bytes_received"] == 0:
            st.warning("tcpdump chưa gửi byte nào. Kiểm tra thông báo driver bên dưới và kênh monitor; "
                       "chưa thể kết luận card đã thu được Wi-Fi.")
        elif diagnostic["records_received"] == 0:
            st.warning("Đã nhận dữ liệu PCAP nhưng chưa có bản ghi gói hoàn chỉnh.")
        else:
            st.warning("Đã nhận bản ghi nhưng chưa giải mã được khung 802.11 mới.")
        if diagnostic:
            st.caption(f"Byte nhận: {diagnostic['bytes_received']} · "
                       f"Bản ghi: {diagnostic['records_received']} · "
                       f"Lỗi giải mã: {diagnostic['decode_failures']}")
        if snapshot.get("capture_messages"):
            st.code("\n".join(snapshot["capture_messages"]), language="text")
        return
    if snapshot.get("dropped_packets") or snapshot.get("late_packets"):
        st.warning(f"Thu thập thiếu dữ liệu: bỏ {snapshot.get('dropped_packets', 0)} khung do quá tải, "
                   f"{snapshot.get('late_packets', 0)} khung đến muộn. Độ tin cậy dự đoán có thể giảm.")
    if not snapshot.get("windows"):
        st.info("Đang thu thập cửa sổ một giây đầu tiên.")
        return
    try:
        result = analyze_snapshot(snapshot, st.session_state.get("live_traffic_result"))
    except Exception as exc:
        st.error(f"Không phân tích được lưu lượng thật: {exc}")
        return
    if result:
        st.session_state["live_traffic_result"] = result
        stamp = (result["session_id"], result["windows"][-1]["window_start"])
        if stamp != st.session_state.get("persisted_live_stamp"):
            try:
                st.session_state["saved_live_capture"] = save_capture(result, snapshot.get("aps", []))
                st.session_state["persisted_live_stamp"] = stamp
            except (OSError, ValueError, TypeError) as exc:
                st.warning(f"Chưa lưu được kết quả trên máy: {exc}")
        output = pd.DataFrame(result["windows"])
        count = int(output.prediction.eq("Anomalous").sum())
        a, b, c = st.columns(3)
        a.metric("Cửa sổ gần nhất (tối đa 120)", len(output))
        b.metric("Cửa sổ có cảnh báo", count)
        c.metric("Xác suất giây mới nhất", f"{output.iloc[-1].anomalous_probability:.1%}")
        if count:
            st.warning("Có dấu hiệu bất thường trong khoảng quan sát. Xem thời điểm và nhóm dự đoán bên dưới.")
        else:
            st.info("Chưa có cảnh báo trong các cửa sổ đã quan sát; không bảo đảm mạng không có tấn công.")
        st.line_chart(output.set_index("window_start")["anomalous_probability"], height=170)
        st.dataframe(output.tail(30), width="stretch", hide_index=True)
        from ui.traffic_summary import render_traffic_summary
        render_traffic_summary(result["windows"])
    aps = snapshot.get("aps", [])
    st.caption(f"{len(aps)} AP có Beacon/Probe Response trong 60 giây gần nhất.")
    if aps:
        from core.wifi_scanner import networks_from_pcap_aps
        from core.security_scorer import evaluate_networks
        evaluation = evaluate_networks(networks_from_pcap_aps(aps, source="live_monitor"))
        st.dataframe(pd.DataFrame([a.to_dict() for a in evaluation["scored_networks"]]),
                     width="stretch", hide_index=True)
        for alert in evaluation["evil_twin_alerts"]:
            st.warning(alert.reason)
        if st.button("Cập nhật AP và lưu lượng sang trang tư vấn", key="live_share_results"):
            from ui.tab_live_scanner import _store_result_in_session
            _store_result_in_session(evaluation, "live_monitor")
            st.session_state["wifi_scan_result"].update(
                scan_status="confirmed", capture_source=f"Wi-Fi trực tiếp · {snapshot['interface']}",
                scanned_at=snapshot["updated_at"])
            st.rerun(scope="app")


def render_live_monitor():
    st.subheader("Giám sát Wi-Fi thật liên tục trên MacBook")
    st.caption("Bắt khung 802.11 thụ động → cửa sổ 1 giây → mô hình đã huấn luyện → cảnh báo. "
               "Cập nhật khoảng 2 giây; không dùng dữ liệu mô phỏng.")
    if "saved_live_capture" not in st.session_state:
        try:
            st.session_state["saved_live_capture"] = load_capture()
        except (OSError, ValueError, TypeError) as exc:
            st.warning(f"Không đọc được kết quả đã lưu: {exc}")
    saved = st.session_state.get("saved_live_capture")
    with st.expander("Kết quả đã lưu trên máy", expanded=bool(saved) and not st.session_state.get("live_monitor_enabled")):
        st.caption("Tự lưu kết quả giám sát mới nhất (tối đa 120 cửa sổ) cùng AP vào máy này. "
                   "Có thể chứa tên mạng/BSSID; không gửi lên Git. Mở lại app không tự bật bắt sóng.")
        if saved:
            render_saved_capture(saved)
        else:
            st.info("Chưa có kết quả lưu. Có thể khôi phục từ bản Sniffer thật đã ghi trước đó.")
        if st.button("Khôi phục từ bản Sniffer gần nhất", key="recover_last_sniffer"):
            try:
                st.session_state["saved_live_capture"] = recover_latest_sniffer()
                st.rerun()
            except Exception as exc:
                st.error(f"Không khôi phục được bản thu: {exc}")
        st.caption(f"Nơi lưu kết quả: {result_path()}")
    with st.expander("Thiết lập bộ thu thập thật trên macOS"):
        st.info("Monitor mode trên card Wi-Fi tích hợp có thể làm ngắt kết nối Wi-Fi. "
                   "Giao diện localhost vẫn dùng được; chỉ thu kênh hiện tại, không quan sát mọi kênh.")
        native = st.checkbox("Đọc trực tiếp từ Sniffer macOS (khuyên dùng trên máy này)",
                             value=platform.system() == "Darwin", key="native_sniffer_source")
        if native:
            st.write("Bật theo dõi bên dưới, sau đó mở Wireless Diagnostics → Window → Sniffer. "
                     "Chọn kênh có Wi-Fi (đã kiểm chứng kênh 6 / 20MHz trên máy này), rồi bấm Start và để chạy.")
            st.caption("Không chạy đồng thời bộ tcpdump trong Terminal. Ứng dụng đọc phần mới của bản thu "
                       "mỗi khoảng 2 giây; độ trễ thực tế còn phụ thuộc lúc macOS ghi bộ đệm ra file. "
                       "Không dùng lại file cũ như dữ liệu trực tiếp. Sniffer có ghi PCAP thô trong /var/tmp.")
        if not native:
            interface = st.text_input("Interface Wi-Fi", value="en0", key="live_interface")
            st.caption("Chỉ bộ thu thập chạy bằng quyền quản trị, Streamlit dùng tài khoản thường. "
                       "Dừng bằng Ctrl+C trong Terminal.")
            command = shlex.join(["sudo", sys.executable, "-B", "-m", "core.live_capture", "--interface", interface,
                                  "--output", str(LIVE_DIRECTORY / "snapshot.json")])
            st.code("cd " + shlex.quote(str(Path(__file__).resolve().parents[1])) + "\n" + command, language="bash")
            st.caption("Nguồn tcpdump giữ gói thô trong bộ nhớ, không tự ghi PCAP ra đĩa.")
    enabled = st.toggle("Theo dõi nguồn thu thập thật", key="live_monitor_enabled")
    if enabled:
        source = bool(st.session_state.get("native_sniffer_source"))
        if st.session_state.get("live_source_selection") != source or "native_sniffer_since" not in st.session_state:
            st.session_state["native_sniffer_since"] = time.time()
            st.session_state.pop("native_sniffer_reader", None)
            st.session_state.pop("live_traffic_result", None)
        st.session_state["live_source_selection"] = source
        LIVE_DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
        st.caption("Tắt công tắc chỉ dừng cập nhật giao diện. Dừng bắt gói bằng Stop trong Sniffer "
                   "hoặc Ctrl+C trong Terminal, tùy nguồn bạn chọn.")
        _monitor(LIVE_DIRECTORY / "snapshot.json")
    else:
        st.session_state.pop("native_sniffer_since", None)
        st.session_state.pop("native_sniffer_reader", None)


def render_saved_capture(saved):
    traffic = saved["traffic"]
    output = pd.DataFrame(traffic["windows"])
    st.info(f"Kết quả đã lưu — không phải đang thu trực tiếp. Lưu lúc {saved['saved_at']}.")
    st.text(f"Nguồn: {traffic.get('source', 'Không rõ')} · mô hình {traffic.get('model_version', 'Không rõ')}")
    if output.empty:
        return
    a, b = st.columns(2)
    a.metric("Cửa sổ đã lưu", len(output))
    b.metric("Cửa sổ có cảnh báo (đã lưu)", int(output.prediction.eq("Anomalous").sum()))
    st.line_chart(output.set_index("window_start")["anomalous_probability"], height=170)
    st.dataframe(output, width="stretch", hide_index=True)
    if saved.get("aps"):
        st.caption("Cấu hình AP trong bản đã lưu")
        st.dataframe(pd.DataFrame(saved["aps"]), width="stretch", hide_index=True)
    st.download_button("Tải kết quả đã lưu (CSV)", output.to_csv(index=False).encode("utf-8"),
                       "wifi_saved_result.csv", "text/csv", key="saved_capture_csv")


def recover_latest_sniffer():
    """Explicit offline recovery; never mark old packets as live."""
    from core.pcap_extractor import find_latest_macos_sniffer_capture, extract_windows_from_pcap, inspect_pcap_access_points
    from ai_engine.predictor import predict_windows
    from ai_engine.feature_schema import FEATURE_COLUMNS, METADATA_COLUMNS
    path = find_latest_macos_sniffer_capture()
    frame = extract_windows_from_pcap(path, session_id="recovered-" + str(path.stat().st_mtime_ns))
    if frame.empty or frame.attrs.get("capture_mode") != "802.11_monitor":
        raise ValueError("Bản thu không có khung Wi-Fi 802.11.")
    frame = frame.tail(120).reset_index(drop=True)
    output = pd.concat([frame[METADATA_COLUMNS], predict_windows(frame[FEATURE_COLUMNS], include_shap=False)], axis=1)
    result = dict(source=path.name, capture_mode="802.11_monitor", model_version=predict_windows.MODEL_VERSION,
                  windows=output.to_dict("records"), live=False, restored=True)
    return save_capture(result, inspect_pcap_access_points(path))
