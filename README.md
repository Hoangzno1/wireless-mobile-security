<div align="center">

<img src="https://cdn.jsdelivr.net/npm/lucide-static@0.468.0/icons/wifi.svg" width="84" alt="WiFi">

# 🛡️ Xây dựng công cụ AI phân tích và đánh giá mức độ an toàn mạng WiFi

**Đồ án môn An toàn mạng không dây và di động**

<img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white">
<img alt="Streamlit" src="https://img.shields.io/badge/Streamlit-D63B45?style=flat-square&logo=streamlit&logoColor=white">
<img alt="IEEE 802.11" src="https://img.shields.io/badge/IEEE-802.11-116C75?style=flat-square">
<img alt="Đang phát triển" src="https://img.shields.io/badge/Status-In_development-8657BA?style=flat-square">

[Thành viên](#team) · [Tính năng](#features) · [Chạy thử](#start) · [Nhiệm vụ](#tasks) · [Tích hợp](#integration) · [Lộ trình](#roadmap)

</div>

Ứng dụng giúp người dùng kiểm tra cấu hình điểm truy cập WiFi (AP), nhận diện dấu hiệu bất thường trong lưu lượng và chọn biện pháp khắc phục dựa trên kết quả phân tích.

> [!NOTE]
> **Có thể chạy trọn luồng 4 Tab ngoại tuyến (không cần API key):** Tab 1 quét WiFi trên Windows hoặc thử bốn kịch bản mô phỏng; Tab 2 phân tích CSV lưu lượng bằng mô hình học máy đã huấn luyện; Tab 3 tổng hợp khuyến nghị & xuất báo cáo Markdown; Tab 4 hiển thị số liệu so sánh mô hình và ma trận nhầm lẫn.

<a name="team"></a>

## 👥 1. Thành viên và phân công

| STT | Thành viên | MSSV | Phụ trách | Bàn giao đầu tiên |
|:---:|---|:---:|---|---|
| 1 | **Trần Phạm Đình Hoàng** | 24162036 | Quét WiFi, bộ luật, Tab 1 | Kết quả quét mẫu và kiểm thử dữ liệu thiếu |
| 2 | **Nguyễn Song Hoàng Phúc** | 24162096 | Dữ liệu, huấn luyện, đánh giá mô hình | CSV mẫu, mô tả cột và cách chia tập |
| 3 | **Nguyễn Đình Thanh Sơn** | Cần bổ sung | Tích hợp Streamlit, tư vấn, báo cáo | Khung ứng dụng đọc được kết quả mẫu của hai phần |

<a name="features"></a>

## ✨ 2. Tính năng chính

| Phân hệ | Chức năng | Trạng thái |
|---|---|---|
| 📡 **Tab 1 · Live WiFi Scanner** | Quét AP, chấm điểm 0–100, cảnh báo nghi ngờ Evil Twin | 🟢 Đã có bản chạy thử |
| 📊 **Tab 2 · AI Traffic Analyzer** | Phân loại lưu lượng từ CSV theo từng cửa sổ thời gian | 🟢 Đã tích hợp predictor |
| 💬 **Tab 3 · Security Advisor** | Giải thích phát hiện, đề xuất khắc phục và xuất báo cáo Markdown | 🟢 Đã có bản chạy thử |
| 📈 **Tab 4 · Model Evaluation** | So sánh mô hình và xem ma trận nhầm lẫn | 🟢 Đã có số liệu đánh giá |

### Mục tiêu bản demo đầu tiên

| Câu hỏi cần trả lời | Phương pháp | Kết quả cần hiển thị |
|---|---|---|
| Cấu hình AP có điểm yếu nào? | Chấm điểm theo luật | Điểm, lý do, dữ liệu còn thiếu và cảnh báo cần xác minh |
| Lưu lượng được cung cấp có bất thường không? | Mô hình học máy phân loại từng cửa sổ thời gian trong CSV | Nhãn `Normal` hoặc `Anomalous`, thời gian và số mẫu mỗi loại |
| Người dùng cần làm gì tiếp theo? | Tổng hợp phát hiện theo quy tắc cục bộ | Khuyến nghị theo mức ưu tiên và báo cáo Markdown |

**Ưu tiên hoàn thành luồng CSV → dự đoán → báo cáo** trước khi mở rộng sang đọc PCAP trực tiếp, phân loại nhiều kiểu bất thường, SHAP hoặc Gemini. Bản demo phải chạy được khi không có API key.

Kết quả quét và kết quả phân tích tệp là hai nguồn độc lập. Nếu chưa xác minh chúng thuộc cùng AP và khoảng thời gian, hãy trình bày riêng trong báo cáo. Khi chưa tải tệp, hiển thị “Chưa phân tích lưu lượng”.

<a name="start"></a>

## 🚀 3. Cài đặt và chạy thử

### Cài đặt và khởi chạy

Mở PowerShell tại thư mục gốc của dự án. Dùng Python 3.11 hoặc 3.12 để tạo môi trường riêng. Chạy hai lệnh đầu trong lần cài đặt đầu tiên.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Chọn **Kịch bản mô phỏng (Demo)**, chọn một kịch bản và nhấn nút chạy. Xem bảng điểm từng AP, mở phần chi tiết để kiểm tra lý do chấm điểm. Chế độ quét trực tiếp cần Windows, bộ điều hợp WiFi và quyền truy cập phù hợp. Chỉ sử dụng trên mạng được phép đánh giá.

### Kiểm tra quét trực tiếp trên Windows

Chạy ứng dụng trên máy Windows có card WiFi. Trong Tab 1, chọn **Quét trực tiếp (Windows netsh)** rồi nhấn nút quét. Ứng dụng yêu cầu Windows làm mới danh sách qua `WlanScan`, chờ thông báo tối đa 4 giây rồi đọc kết quả bằng `netsh`. Nếu Windows từ chối hoặc không xác nhận, kiểm tra cảnh báo trước khi sử dụng kết quả. Thời điểm đọc danh sách có thể khác thời điểm Windows cập nhật dữ liệu.

Tùy chọn **Tự động quét mỗi 60 giây** mặc định tắt và cần Streamlit có `st.fragment`. Khi bật, ứng dụng vẫn quét khi chuyển sang tab khác trong dashboard. Độ đầy đủ dữ liệu tính theo số tiêu chí quan sát trực tiếp trên tổng số 4 tiêu chí. Một SSID có thể xuất hiện trên nhiều dòng với BSSID khác nhau.

Chạy kiểm thử ngoại tuyến bằng `python -m unittest discover -s tests -p "test_windows_refresh.py" -v`.

### Kiểm tra bốn kịch bản mô phỏng

Nếu chưa cài giao diện, có thể chạy riêng bốn kịch bản bằng Python từ thư mục gốc.

```powershell
@"
from core.wifi_scanner import SIMULATED_SCENARIOS, load_simulated_networks
from core.security_scorer import evaluate_networks

for key in SIMULATED_SCENARIOS:
    result = evaluate_networks(load_simulated_networks(key))
    print(key, result["summary"])
"@ | python -
```

| Kịch bản | Số AP | Điểm trung bình | Cảnh báo nghi ngờ Evil Twin |
|---|---:|---:|---:|
| `mixed_campus` | 6 | 45,5 | 1 |
| `evil_twin_attack` | 4 | 45,5 | 2 |
| `secure_enterprise` | 3 | 95,7 | 0 |
| `missing_data` | 1 | — | 0 |

Đây là kết quả tham chiếu của bộ luật hiện tại trên dữ liệu mô phỏng. Khi thay đổi trọng số, hãy giải thích chênh lệch trong pull request. Bảng này không đo độ chính xác của mô hình học máy.

<a name="tasks"></a>

## 📋 4. Nhiệm vụ từng thành viên

### 📡 Hoàng — Đánh giá cấu hình WiFi

- [x] Xây dựng [bộ luật](config/security_rules.py), [bộ quét](core/wifi_scanner.py), [bộ chấm điểm](core/security_scorer.py) và [Tab 1](ui/tab_live_scanner.py).
- [x] Khi thiếu xác thực hoặc mã hóa, bỏ qua việc chấm điểm. Trả về “Chưa đủ dữ liệu” và loại các AP chưa thể xếp hạng khỏi thống kê AP an toàn.
- [x] Phân biệt giá trị quan sát được, suy luận và chưa xác định cho từng tiêu chí. Ghi rõ nguồn mô phỏng ở cấp lần quét. Hiện PMF có thể được suy luận từ chuẩn xác thực, còn WPS có thể chưa xác định.
- [x] Ghi căn cứ của từng trọng số, mức phạt và ngưỡng xếp hạng vào `docs/scoring_methodology.md`. Thang điểm 0–100 do nhóm thiết kế.
- [x] Viết kiểm thử cho dữ liệu rỗng, thiếu trường, hai AP hợp lệ cùng SSID và các kịch bản mô phỏng. Cảnh báo nghi ngờ Evil Twin cần nêu lý do và yêu cầu xác minh.

**Bàn giao TV1** · [Quy tắc chấm điểm](docs/scoring_methodology.md) · [Kiểm thử](tests/test_tv1.py)

Chạy `python -m unittest discover -s tests -v` tại thư mục gốc. Trên Tab 1, chọn **Thiếu dữ liệu bảo mật** để kiểm tra trạng thái chưa xếp hạng.

Khi tích hợp, đọc nguồn từng tiêu chí trong `scored_networks[i].evidence`. AP hạng `N/A` có `score` và `base_score` bằng `null` khi xuất JSON. Dùng `summary.rated_count` và `summary.unrated_count` để hiển thị số lượng. Nếu không AP nào được xếp hạng, `summary.average_score` cũng bằng `null`.

### 🧠 Phúc — Phân tích lưu lượng bằng học máy

- [x] Khảo sát AWID và bộ dữ liệu gói tin 802.11 giấy phép mở (GPL-2.0 / MIT). Ghi nguồn, phiên bản, quyền sử dụng, phân bố nhãn và 18 mã phiên thu thập vào [`data/README.md`](data/README.md).
- [x] Đối chiếu dữ liệu thực với 9 đặc trưng trong [`ai_engine/feature_schema.py`](ai_engine/feature_schema.py). Bàn giao CSV hợp lệ ([`data/samples/sample_valid_traffic.csv`](data/samples/sample_valid_traffic.csv), [`data/samples/test_heldout_sessions.csv`](data/samples/test_heldout_sessions.csv)), CSV thiếu cột ([`data/samples/sample_missing_columns.csv`](data/samples/sample_missing_columns.csv)) và đặc tả [`data/samples/SCHEMA_HANDOVER.md`](data/samples/SCHEMA_HANDOVER.md).
- [x] Chia tập theo phiên thu thập (`12` phiên Train / `6` phiên Held-out Test hoàn toàn tách biệt) trước khi học `StandardScaler`. Giữ tập kiểm thử riêng đến lần đánh giá cuối.
- [x] So sánh Logistic Regression, Decision Tree và Random Forest trên cùng cách chia tập trong [`ml_pipeline/train_model.py`](ml_pipeline/train_model.py); xuất Precision, Recall lớp bất thường, Macro F1, tỷ lệ báo động giả và ma trận nhầm lẫn vào [`ai_engine/evaluation.json`](ai_engine/evaluation.json).
- [x] Bàn giao [`ai_engine/predictor.py`](ai_engine/predictor.py) (`predict_windows`), artifact mô hình, bộ kiểm thử [`tests/test_tv2.py`](tests/test_tv2.py) và lệnh tái lập thí nghiệm (`python ml_pipeline/train_model.py`).

**Bàn giao TV2** · [Đặc tả dữ liệu](data/README.md) · [Hợp đồng CSV](data/samples/SCHEMA_HANDOVER.md) · [Kiểm thử](tests/test_tv2.py)

Chạy `python ml_pipeline/train_model.py` để tái lập huấn luyện mô hình & số liệu đánh giá; chạy `python -m core.pcap_extractor <file.pcap> -o data/samples/custom_windows.csv --inspect-aps` để bóc tách trực tiếp từ tệp bắt gói `.pcap`/`.pcapng`/`.wcap`.

### 🖥️ Sơn — Tích hợp ứng dụng và báo cáo

- [x] Tạo `app.py`, `requirements.txt` và ghép Tab 1 qua `render_live_scanner_tab()`.
- [x] Tab 2 nhận CSV, kiểm tra schema/giá trị, xem trước dữ liệu và hiển thị dự đoán theo thời gian qua adapter `ai_engine.predictor.predict_windows()`. Báo lỗi khi thiếu mô hình, tệp rỗng hoặc sai định dạng.
- [x] Tab 3 tổng hợp phát hiện, giải thích căn cứ và xuất báo cáo Markdown; vẫn xuất được kết quả quét khi chưa có dữ liệu lưu lượng.
- [x] Tab 4 hiển thị số liệu, phiên bản mô hình, tập đánh giá và ma trận nhầm lẫn khi có payload đánh giá.
- [x] Xóa kết quả cũ khi đổi CSV, CSV không hợp lệ hoặc dự đoán thất bại.
- [ ] Chạy kiểm tra cài đặt từ môi trường Python trống và kiểm tra thủ công toàn bộ luồng trên máy khác.

**Ghi chú bàn giao:** TV1 và TV2 đã bàn giao đủ code, dữ liệu mẫu, mô hình và số liệu đánh giá cho 4 Tab. Cần một thành viên khác chạy xác minh cài đặt từ môi trường Python mới trên máy khác trước khi chốt bảo vệ.

<a name="integration"></a>

## 🔗 5. Quy ước dữ liệu khi tích hợp

### Kết quả quét đã có

Tab 1 lưu vào `st.session_state["wifi_scan_result"]`. Các tab khác đọc bằng `st.session_state.get("wifi_scan_result")` để xử lý được trường hợp người dùng chưa quét.

| Trường | Nội dung |
|---|---|
| `scan_mode` | `live_netsh` hoặc `simulation:<tên_kịch_bản>` |
| `scanned_at` | Thời điểm quét theo định dạng `YYYY-MM-DD HH:MM:SS` |
| `scored_networks` | Danh sách từ điển chứa kết quả từng AP |
| `evil_twin_alerts` | Danh sách cảnh báo cần xác minh |
| `summary` | Tổng số AP, điểm trung bình, số cảnh báo và phân bố hạng |

### Đầu vào và đầu ra học máy đề xuất

Phúc và Sơn chốt định dạng trước khi viết phần xử lý CSV. Mỗi dòng dự kiến đại diện cho một cửa sổ 1 giây trong một phiên. Giữ `session_id` và `window_start` để đối chiếu kết quả. Trường `label` chỉ dùng khi huấn luyện và đánh giá. Không đưa ba trường này vào đặc trưng dự đoán.

Chín đặc trưng dự kiến gồm `packet_rate`, `deauth_ratio`, `beacon_ratio`, `eapol_ratio`, `arp_ratio`, `retry_ratio`, `rssi_std_dbm`, `seq_num_gap_avg` và `unique_bssid_count`. Chỉ giữ các đặc trưng tính được nhất quán khi huấn luyện và khi chạy ứng dụng. Thống nhất kiểu dữ liệu, đơn vị, mẫu số của từng tỷ lệ và cách xử lý giá trị thiếu trong `ai_engine/feature_schema.py`.

Ví dụ minh họa cho `st.session_state["traffic_result"]` sau khi dự đoán thành công.

```json
{
  "source": "demo.csv",
  "model_version": "example-v1",
  "windows": [
    {"session_id": "demo-01", "window_start": "2026-01-01T09:00:00Z", "prediction": "Normal"},
    {"session_id": "demo-01", "window_start": "2026-01-01T09:00:01Z", "prediction": "Anomalous"}
  ]
}
```

Nếu thay đổi tên trường hoặc kiểu dữ liệu, cập nhật ví dụ, tệp mẫu và kiểm thử tích hợp trong cùng pull request.

<a name="roadmap"></a>

## 🗓️ 6. Lộ trình đề xuất trong bốn tuần

| Tuần | Mốc chung | Điều kiện chuyển bước |
|---|---|---|
| 1 | Chốt dữ liệu và ghép khung ứng dụng | Tab 1 chạy được, Tab 2 đọc được CSV mẫu và báo đúng lỗi thiếu cột |
| 2 | Huấn luyện và đánh giá | Có kết quả so sánh mô hình, kiểm tra tách phiên và chạy dự đoán trên tệp mới |
| 3 | Tích hợp và xuất báo cáo | Chạy trọn luồng ngoại tuyến, phân biệt rõ dữ liệu quét và dữ liệu tải lên |
| 4 | Kiểm thử chéo và chuẩn bị bảo vệ | Một thành viên khác cài lại từ đầu, chạy demo và tái lập kết quả theo tài liệu |

<a name="workflow"></a>

## 🌿 7. Quy trình làm việc với Git

1. Mỗi người phát triển trên nhánh riêng. Hoàng tiếp tục nhánh hiện tại. Phúc và Sơn có thể dùng `feature/member2-wids` và `feature/member3-dashboard`.
2. Mở pull request vào `main` theo từng phần nhỏ. Ghi rõ thay đổi, cách chạy thử, kết quả mong đợi và thay đổi định dạng dữ liệu nếu có.
3. Một thành viên khác chạy thử trước khi gộp. Ưu tiên gộp Tab 1 và mẫu dữ liệu sớm để các phần còn lại có thể tích hợp.
4. Cập nhật ô công việc, lệnh cài đặt và hướng dẫn chạy ngay khi phần tương ứng được gộp.

**Bảo vệ dữ liệu.** Chỉ dùng dữ liệu được phép xử lý. Không commit API key, tệp bắt gói thô hoặc thông tin nhận diện mạng thật. Ẩn danh dữ liệu mẫu trước khi chia sẻ. Nếu bổ sung Gemini, mặc định giữ dữ liệu cục bộ và cho người dùng xem nội dung đã ẩn danh trước khi gửi.

<a name="review"></a>

## 🎓 8. Kiểm tra trước khi bảo vệ

- [ ] Cài được trên máy mới theo README và chạy được khi không có API key.
- [ ] Demo được một mạng thiếu thông tin và giải thích vì sao chưa thể kết luận an toàn.
- [ ] Chỉ ra căn cứ của một cảnh báo nghi ngờ Evil Twin và một trường hợp có thể báo nhầm.
- [ ] Phân tích CSV bằng mô hình đã huấn luyện, giải thích một dự đoán sai trên tập kiểm thử.
- [ ] Xuất báo cáo có nguồn dữ liệu, thời điểm, phiên bản mô hình nếu có, giới hạn và khuyến nghị.
- [ ] Bổ sung đủ MSSV, rà soát dữ liệu nhạy cảm và kiểm tra lại các lệnh trên nhánh `main`.
