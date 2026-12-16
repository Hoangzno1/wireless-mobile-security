"""Automatic AP results in Tab 2 and a separate model card in Tab 4."""
from collections import Counter

import pandas as pd
import streamlit as st

from ai_engine.synthetic import bundle, expanded_model
from ai_engine.ap_model import LEVELS, UNKNOWN, analyze_scan, classify, load_model
from ai_engine.ap_advice import describe, risk_notes
from ai_engine.behavior import MIN_AP_PAIRS, MIN_PAIRS, readiness, update_history
from ai_engine.public_profiles import SOURCES, frequencies, profiles


def _reference(ap):
    from core.runtime import experiments_enabled
    if not experiments_enabled():
        return
    with st.expander("Đối chiếu với dữ liệu WiFi công khai"):
        try:
            rows = frequencies(ap)
        except (OSError, ValueError, KeyError):
            st.info("Không đọc được bảng tham chiếu công khai.")
            return
        if rows:
            st.write(f"{ap['authentication']} · {ap['encryption']}")
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        else:
            st.info("Không có cấu hình tương ứng trong các mẫu lịch sử này.")
        st.caption("Chỉ so sánh xác thực và mã hóa. Dữ liệu từ 2015–2017 thiếu PMF và "
                   "không bao quát WPA3. Tỷ lệ phổ biến không cho biết xác suất bị tấn công.")


def _public_coverage():
    try:
        model = expanded_model()
    except (OSError, ValueError, KeyError):
        st.warning("Không thể nạp mô hình để đối chiếu với dữ liệu công khai.")
        return
    with st.expander("Dữ liệu cấu hình thực tế · phạm vi áp dụng của cây quyết định"):
        try:
            rows = profiles()
            result = []
            for key, name in SOURCES.items():
                total = sum(row[key] for row in rows)
                unsupported = sum(row[key] for row in rows if row["authentication"] not in model["codes"][0])
                classified = sum(row[key] for row in rows if classify(row, model)["risk"] != UNKNOWN)
                result.append({"Nguồn": name, "Số AP": total, "Có thể xếp mức": classified,
                               "Chưa đủ dữ liệu": total - unsupported - classified,
                               "Xác thực ngoài mô hình": unsupported})
        except (OSError, ValueError, KeyError):
            st.info("Không thể đối chiếu mô hình với dữ liệu công khai.")
            return
        st.write(f"{len(rows)} tổ hợp cấu hình sau chuẩn hóa. Bảng tính theo số AP của từng nguồn.")
        st.dataframe(pd.DataFrame(result), hide_index=True, width="stretch")
        st.caption("Chỉ đo khả năng trả về kết quả. Không có nhãn rủi ro độc lập để tính độ chính xác. "
                   "Hai khảo sát thành phố chỉ gồm 25 kiểu phổ biến. Mẫu WiGLE đã loại bản ghi lặp và IBSS.")
        st.markdown("[Nghiên cứu năm 2016, Bảng 1](https://epa.oszk.hu/02400/02461/00068/pdf/"
                    "EPA02461_acta_polytechnica_hungarica_2016_06_067-086.pdf) · "
                    "Chi tiết nguồn và chuẩn hóa trong `data/AP_PUBLIC.md`.")


def _inspect(scan, aps, results, behavior):
    st.subheader("Chi tiết từng AP")
    origin = behavior["origin"]
    st.caption(f"Nguồn lịch sử: {origin} · {behavior['training_pairs']} cặp đo trước lần này. "
               "Các lần quét khác nguồn không được gộp chung.")
    def label(i):
        return f"{aps[i]['ssid']} · {aps[i]['bssid']}"

    choices = {ap["bssid"]: i for i, ap in enumerate(aps)}
    selected = st.selectbox("Chọn AP theo tên WiFi và BSSID", list(choices),
                            format_func=lambda key: label(choices[key]),
                            key="behavior_ap_" + scan["scan_mode"])
    idx = choices[selected]
    ap, result, detail = aps[idx], results[idx], behavior["results"][idx]
    st.markdown("**1. Cấu hình quan sát được**")
    st.write(result["reason"])
    _reference(ap)
    st.caption(f"Chuẩn {ap.get('radio_type', 'Unknown')} · Băng tần {ap.get('band', 'Unknown')} · "
               f"Kênh {ap.get('channel') or '—'} · Tín hiệu {ap.get('signal_percent', '—')}%")
    st.markdown("**2. Hành vi qua các lần quét**")
    first, second, third = st.columns(3)
    first.metric("Tần suất trước đó", f"{detail['seen']}/{detail['valid']}" if detail["valid"] else "—")
    second.metric("Trung vị tín hiệu trước đó",
                  f"{detail['median']:g}%" if detail["median"] is not None else "—")
    third.metric("Cặp đo trước của AP", detail["pairs"])
    st.write("Kết quả theo lịch sử · " + detail["status"])
    pairs, total = detail["pairs"], behavior["training_pairs"]
    st.progress(min(1.0, pairs / MIN_AP_PAIRS),
                text=f"Isolation Forest · AP có {pairs} cặp đo trước, cần ít nhất {MIN_AP_PAIRS}")
    st.caption(f"Nguồn có {total} cặp đo trước, cần ít nhất {MIN_PAIRS} và có biến thiên.")
    pending = readiness(detail, behavior)
    if pending:
        st.info("Chưa thể đánh giá bằng Isolation Forest. " + ". ".join(
            item[0].upper() + item[1:] for item in pending) + ".")
    pattern = detail.get("synthetic_pattern")
    if pattern in ("Baseline", "Perturbed"):
        description = "có biến động" if pattern == "Perturbed" else "ổn định"
        st.caption(
            f"Hai lần quét gần nhất giống kịch bản mô phỏng {description}. "
            "Kết quả này chỉ để tham khảo, không xác nhận tấn công và không thay đổi cảnh báo từ lịch sử thật."
        )
    if sum(x is not None for x in detail["signals"]) > 1:
        chart = pd.DataFrame({"Lần quét": range(1, len(detail["signals"]) + 1),
                              "Tín hiệu (%)": detail["signals"]})
        st.line_chart(chart, x="Lần quét", y="Tín hiệu (%)", height=180)
        st.caption("Từ cũ đến mới. Khoảng trống là lần thiếu phép đo. Trục ngang là thứ tự quét.")
    st.caption("Isolation Forest cần tối thiểu 20 cặp đo có biến thiên trong cùng nguồn, "
               "5 cặp trước của AP và phép đo ở hai lần gần nhất. "
               "Lịch sử cũ thiếu tín hiệu vẫn dùng để so sánh cấu hình.")
    st.markdown("**3. Nhận xét và các nguy cơ cần kiểm tra**")
    st.info(result["summary"])
    st.caption("Các tình huống dưới đây được đối chiếu bằng quy tắc phòng vệ. "
               "Một bản quét cấu hình không xác nhận tấn công đang xảy ra.")
    for note in result["notes"]:
        with st.expander(note["name"] + " · " + note["basis"]):
            st.write(note["condition"])
            st.write("Khuyến nghị · " + note["action"])
    if not result["notes"]:
        st.caption("Chưa có tình huống phù hợp trong bộ quy tắc hiện tại.")


def render_ap_analysis():
    st.header("Phân tích cấu hình từng AP")
    scan = st.session_state.get("wifi_scan_result")
    if not scan:
        st.info("Quét Wi-Fi ở Tab 1 hoặc bật giám sát trực tiếp để phân tích dữ liệu thật.")
        return
    aps = scan["scored_networks"]
    mode = scan["scan_mode"]
    if mode == "live_netsh":
        source = "Windows"
    elif mode == "live_macos":
        source = "macOS system_profiler"
    elif mode == "live_monitor":
        source = "Giám sát khung 802.11 trực tiếp"
    elif mode.startswith("pcap_beacon"):
        source = "Khung Beacon 802.11 (PCAP)"
    else:
        source = "Mô phỏng · " + mode.removeprefix("simulation:")
    st.caption(f"{source} · {scan['scanned_at']} · {len(aps)} AP từ Tab 1")
    if scan.get("refresh_warning"):
        st.warning("Windows chưa xác nhận lần quét mới. Danh sách AP có thể đã cũ.")
    if scan.get("privacy_warning"):
        st.warning(scan["privacy_warning"])
    if scan.get("capture_source"):
        st.text(f"Bản ghi AP: {scan['capture_source']}")
    if not aps:
        st.info("Lần quét này không có AP để phân tích.")
        return
    try:
        if ("ap_analysis" not in scan or (not mode.startswith("simulation:")
                and scan["ap_analysis"].get("version") != "observed-config-rules-v1")):
            scan["ap_analysis"] = analyze_scan(scan)
        analysis = scan["ap_analysis"]
    except (OSError, ValueError, KeyError, TypeError):
        st.error("Không đánh giá được cấu hình AP. Kiểm tra dữ liệu quan sát và bộ luật.")
        return

    results = analysis["results"]
    if "behavior" not in scan:
        scan["behavior"] = update_history(scan, st.session_state)
    behavior = scan["behavior"]
    for ap, result, detail in zip(aps, results, behavior["results"]):
        result["summary"] = describe(ap, result, detail)
        result["notes"] = risk_notes(ap)
        result["review_behavior"] = detail["flag"] or bool(detail["changes"])
    counts = Counter(item["risk"] for item in results)
    levels = [*LEVELS.values(), UNKNOWN]
    for col, label in zip(st.columns(4), levels):
        col.metric(label, counts[label])
    real = analysis["version"] == "observed-config-rules-v1"
    st.caption("Đánh giá cấu hình bằng bộ luật trên thông tin quan sát thực tế; không phải dự đoán AI."
               if real else "Chế độ kiểm thử: mô hình cấu hình học từ dữ liệu mô phỏng.")
    rows = []
    for ap, item, detail in zip(aps, results, behavior["results"]):
        rows.append({"Tên WiFi (SSID)": ap["ssid"], "BSSID": ap["bssid"],
                     "Rủi ro AI": item["risk"], "Hành vi": detail["status"],
                     "Đã thấy trước": f"{detail['seen']}/{detail['valid']}" if detail["valid"] else "—",
                     "Dữ liệu": f"{item['coverage']}/4",
                     "Căn cứ dự đoán": item["reason"]})
    rows.sort(key=lambda r: levels.index(r["Rủi ro AI"]))
    chosen = st.multiselect("Lọc bảng theo rủi ro cấu hình" if real else "Lọc bảng theo rủi ro AI", levels, key="ap_filter_risk",
                            placeholder="Tất cả mức rủi ro")
    if chosen:
        rows = [row for row in rows if row["Rủi ro AI"] in chosen]
    st.caption(f"Bảng hiển thị {len(rows)}/{len(aps)} AP. Thống kê và danh sách chọn AP dùng toàn bộ lượt quét.")
    if rows:
        if real:
            rows = [dict(("Rủi ro cấu hình" if k == "Rủi ro AI" else k, v) for k, v in row.items())
                    for row in rows]
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", row_height=78,
                     column_config={"Căn cứ dự đoán": st.column_config.TextColumn(width="large")})
    else:
        st.info("Không có AP khớp bộ lọc.")
    st.caption("Mỗi dòng ứng với một BSSID. Cột Dữ liệu đếm số trường có thông tin trong "
               "4 trường xác thực, mã hóa, PMF và WPS. Thiếu xác thực hoặc mã hóa thì bỏ qua dự đoán. "
               "Điểm và cảnh báo Evil Twin ở Tab 1 được tính riêng.")
    if any(ap.get("is_evil_twin_suspect") for ap in aps):
        st.info("Có cảnh báo trùng tên mạng ở Tab 1. Hãy đối chiếu khi đánh giá cấu hình.")
    _inspect(scan, aps, results, behavior)


def render_ap_evaluation():
    from core.runtime import experiments_enabled
    if not experiments_enabled():
        st.subheader("Đánh giá cấu hình AP")
        st.caption("Luồng thật dùng bộ luật trên xác thực, mã hóa, PMF và WPS quan sát được. "
                   "Không báo độ chính xác của dữ liệu mô phỏng như chất lượng thực tế. "
                   "AI lưu lượng và số liệu kiểm thử được trình bày riêng bên dưới.")
        return
    st.subheader("Mô hình cấu hình AP · thử nghiệm")
    try:
        models = bundle()
    except (OSError, ValueError, KeyError):
        st.error("Không đọc được mô hình mô phỏng. Chạy node ml_pipeline/generate_synthetic.mjs rồi khởi động lại ứng dụng.")
        return
    config, behavior = models["config"], models["behavior"]
    st.write(f"Cấu hình AP · {config['profiles']} mẫu mô phỏng gồm "
             f"{config['train']} mẫu huấn luyện, {config['test']} mẫu kiểm tra "
             f"và {config['review']} mẫu thiếu thông tin để riêng.")
    st.write(f"Hành vi · {behavior['train'] + behavior['test']:,} lượt chuyển mô phỏng "
             f"gồm {behavior['train']:,} lượt huấn luyện và {behavior['test']:,} lượt kiểm tra.")
    st.caption(f"Macro F1 trên dữ liệu mô phỏng · Cấu hình {config['macro_f1']:.1%} "
               f"· Hành vi {behavior['macro_f1']:.1%}. Nhãn do bộ sinh đặt ra. "
               "Các chỉ số này chưa đo độ chính xác trên Wi-Fi thực tế.")
    _public_coverage()
    from ui.ap_validation import render_validation
    render_validation()
    st.markdown("#### Mô hình cũ dùng để đối chiếu · 39 mẫu")
    try:
        model = load_model()
    except (OSError, ValueError, KeyError, TypeError):
        st.info("Chưa tải được thông tin mô hình cấu hình.")
        return
    st.caption(f"Cây quyết định · {model['version']} · {model['profiles']} cấu hình mô phỏng")
    st.caption("Điểm kiểm thử chỉ áp dụng cho cây gốc. Khi chưa biết PMF hoặc WPS, ứng dụng "
               "thử các trạng thái khả dĩ và không chốt mức rủi ro nếu kết quả khác nhau.")
    with st.expander("Dữ liệu hành vi · Isolation Forest"):
        st.write("Mỗi mẫu gồm biến động tín hiệu, thay đổi kênh, thay đổi băng tần và số trường "
                 "cấu hình đổi giữa hai lần quét liền nhau của cùng AP. Tối đa 60 lần trước được dùng. "
                 "Mô hình học chung từ các AP cùng nguồn và đánh giá từng AP. "
                 "Không có nhãn sự cố độc lập để đo độ chính xác phát hiện tấn công.")
        behavior = (st.session_state.get("wifi_scan_result") or {}).get("behavior")
        if behavior:
            st.write(f"Số cặp đo trước lần hiện tại: {behavior['training_pairs']}.")
    with st.expander("Xem cách kiểm tra mô hình AP"):
        st.write("Mỗi lượt giữ lại một cấu hình để kiểm tra và huấn luyện trên các cấu hình còn lại. "
                 "Nhãn được đặt thủ công cho mục đích minh họa. Chưa có đánh giá độc lập trên AP thực.")
        labels = [LEVELS[k] for k in model["labels"]]
        st.dataframe(pd.DataFrame(model["matrix"], index=labels, columns=labels), width="stretch")
        st.caption(f"Hàng là nhãn mô phỏng, cột là dự đoán. Macro F1 trên bộ mô phỏng "
                   f"{model['macro_f1']:.2%}. Không so sánh trực tiếp với mô hình lưu lượng.")
