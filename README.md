# 🛡️ Công cụ AI Phân tích và Đánh giá Mức độ An toàn Mạng Wi-Fi

Đồ án cuối kỳ học phần **An toàn mạng không dây và di động (`WISE432380`)** — **Đề tài 18**: *Xây dựng công cụ AI phân tích và đánh giá mức độ an toàn mạng Wi-Fi* (GVHD: **ThS. Đinh Công Đoan**).

Hệ thống đánh giá mức độ an toàn mạng Wi-Fi theo kiến trúc **kết hợp 2 lớp (Static Configuration + Dynamic Layer-2 Traffic Risk)**: kết hợp kiểm toán cấu hình chuẩn **IEEE 802.11 / NIST SP 800-153**, bóc tách sâu khung quản lý từ gói tin `.pcap` (**RSN IE / WPS IE**), mô hình **Machine Learning & Explainable AI (XAI)** đánh giá rủi ro bất thường trên kênh vô tuyến và **Trợ lý AI** tư vấn cấu hình khắc phục.

---

## 1. Định vị Đề tài & Điểm Khác biệt Kỹ thuật

Một mạng Wi-Fi có cấu hình bề nổi đạt chuẩn (ví dụ `WPA2-Personal + CCMP/AES` khi quét qua hệ điều hành) **chưa chắc đã an toàn trong vận hành thực tế** do hai khoảng trống:
1. **Giới hạn của trình quét hệ điều hành (`OS Scan Blind Spots`):** Các lệnh quét mức OS (như `netsh wlan`) không trích xuất được các cờ bảo mật sâu trong khung Beacon như trạng thái bảo vệ khung quản lý **`802.11w PMF (MFPC/MFPR)`** hay trạng thái mở khóa **`WPS`**.
2. **Rủi ro động trên môi trường vô tuyến (`Dynamic RF & Layer-2 Threats`):** Bảng luật tĩnh (`if-else`) không thể phân biệt giữa nhiễu sóng thông thường với các dấu hiệu mạng đang bị rình rập khai thác (lạm dụng khung `Deauthentication/Disassociation` khi thiếu `802.11w`, giả mạo `Beacon/BSSID` làm lệch phân phối `RSSI` và `Sequence Number`, hoặc ép bắt `EAPOL 4-way Handshake`).

Công cụ giải quyết trọn vẹn bài toán của **Đề tài 18** bằng cách hợp nhất **Điểm Cấu hình Tĩnh (`Static Config Score`)** và **Đánh giá Rủi ro Động bằng Machine Learning (`AI Traffic Risk Assessment`)** thành **Điểm An toàn Tổng hợp (`0–100`, Xếp hạng `A–F`)**, kèm giải thích minh bạch nguyên nhân trừ điểm.

---

## 2. Thành viên Nhóm & Phân công Công việc

Dự án được thực hiện bởi nhóm **3 thành viên**, phân chia đồng đều (~33.3%/thành viên) theo 3 phân hệ độc lập, giao tiếp qua cấu trúc dữ liệu chuẩn hóa:

| STT | Họ và tên | MSSV | Phân hệ phụ trách | Tỷ trọng |
| :-: | :--- | :---: | :--- | :-: |
| 1 | **Trần Phạm Đình Hoàng** | `24162036` | Quét Wi-Fi, Chấm điểm Cấu hình 802.11 Cơ sở & Phát hiện Evil Twin | ~33.3% |
| 2 | **Nguyễn Song Hoàng Phúc** | `24162096` | Bóc tách Gói tin 802.11 Layer-2, Mô hình ML Đánh giá Rủi ro & XAI | ~33.3% |
| 3 | **Nguyễn Đình Thanh Sơn** | `24162108` | Trợ lý AI Tư vấn Khắc phục, Xuất Báo cáo Kiểm toán & Web Dashboard | ~33.3% |

### Chi tiết nhiệm vụ từng thành viên

#### 👤 Thành viên 1 — Phân hệ Quét Wi-Fi & Đánh giá Cấu hình Cơ sở (`Trần Phạm Đình Hoàng`)
- **Bộ quy tắc chấm điểm cấu hình IEEE 802.11** ([config/security_rules.py](config/security_rules.py)): Xây dựng thang điểm tham chiếu `0–100` (xếp hạng `A–F`, mức rủi ro `Low` → `Critical`) dựa trên 4 nhóm tiêu chí: Chuẩn xác thực (`WPA3`, `WPA2/WPA3`, `WPA2`, `WPA`, `WEP`, `Open` — tối đa 50đ), Thuật toán mã hóa (`GCMP-256`, `CCMP/AES`, `TKIP` — tối đa 30đ), `802.11w PMF` (10đ) và `WPS` (10đ). Xử lý trung thực trạng thái `Unknown` khi quét qua OS.
- **Bộ quét mạng Wi-Fi & kịch bản mô phỏng** ([core/wifi_scanner.py](core/wifi_scanner.py)): Quét trực tiếp các Access Point xung quanh qua card mạng (`netsh wlan show networks mode=bssid`), chuẩn hóa dữ liệu `WiFiNetwork` (quy đổi `RSSI dBm`, suy diễn băng tần `2.4 / 5 / 6 GHz`) và cung cấp 3 bộ kịch bản mô phỏng thực tế (`mixed_campus`, `evil_twin_attack`, `secure_enterprise`) đảm bảo kiểm thử đa nền tảng.
- **Thuật toán chấm điểm tĩnh & phát hiện Evil Twin** ([core/security_scorer.py](core/security_scorer.py)): Tính `Static Base Score`, phát hiện AP nghi ngờ giả mạo (**Evil Twin / Security Downgrade** — trùng `SSID` nhưng hạ cấp xác thực/mã hóa kèm kiểm tra bất thường cường độ sóng).
- **Giao diện Tab 1** ([ui/tab_live_scanner.py](ui/tab_live_scanner.py)): Hiển thị kết quả quét trực tiếp, bảng phân tích điểm cấu hình từng AP và cảnh báo Evil Twin.

#### 👤 Thành viên 2 — Phân hệ Phân tích Gói tin Layer-2 & Mô hình ML Đánh giá An toàn (`Nguyễn Song Hoàng Phúc`)
- **Bộ bóc tách khung 802.11 Layer-2** ([core/pcap_extractor.py](core/pcap_extractor.py)): Đọc tệp bắt gói `.pcap` / `.pcapng` / `.csv` bằng `Scapy`:
  - Bóc tách trực tiếp **Beacon / Probe Response Information Elements** (**RSN IE - Tag 48** và **WPS IE - Tag 221**) để xác định chính xác trạng thái `802.11w PMF` (`Required` / `Capable` / `Disabled`), `WPS`, `AKM` và `Cipher Suite`, giúp hoàn thiện các trường `Unknown` từ bước quét OS.
  - Tổng hợp thống kê lưu lượng theo cửa sổ thời gian từ các trường **Header 802.11 & Radiotap không bị mã hóa** (hoạt động chính xác ngay cả trên mạng WPA2/WPA3 đang bật mã hóa).
- **Lược đồ 10 đặc trưng đánh giá rủi ro 802.11** ([ai_engine/feature_schema.py](ai_engine/feature_schema.py)): Chuẩn hóa vector đặc trưng gồm `packet_rate`, `deauth_disassoc_ratio`, `beacon_probe_ratio`, `eapol_handshake_ratio`, `retry_frame_ratio`, `protected_data_ratio`, `rssi_mean_dbm`, `rssi_std_dbm`, `seq_num_gap_avg` *(tính chênh lệch modulo 4096 riêng theo từng MAC nguồn `addr2`)* và `unique_bssid_per_ssid`.
- **Dữ liệu & Pipeline huấn luyện Machine Learning** ([ml_pipeline/train_model.py](ml_pipeline/train_model.py), [data/](data/)): Xây dựng tập dữ liệu huấn luyện từ các mẫu lưu lượng 802.11 thực nghiệm & kịch bản kiểm thử có kiểm soát, tách tập huấn luyện/kiểm thử chống rò rỉ dữ liệu (*group/session split*), huấn luyện mô hình **Random Forest Classifier** và đánh giá bằng `Accuracy`, `Macro-F1`, `ROC-AUC`, `Confusion Matrix`.
- **Bộ máy suy diễn rủi ro, hợp nhất điểm an toàn & XAI** ([ai_engine/anomaly_detector.py](ai_engine/anomaly_detector.py)): Phân loại trạng thái an toàn lưu lượng (`Normal`, `Deauth_Flood_Risk`, `Rogue_Beacon_Anomaly`, `EAPOL_Handshake_Abuse`), trích xuất **Feature Contribution (Explainable AI)** giải thích nguyên nhân rủi ro và quy đổi thành hệ số điều chỉnh để tính **Điểm An toàn Wi-Fi Tổng hợp (`Final Security Score 0–100`)**.

#### 👤 Thành viên 3 — Phân hệ Trợ lý AI Tư vấn, Báo cáo Kiểm toán & Dashboard (`Nguyễn Đình Thanh Sơn`)
- **Trợ lý AI tư vấn khắc phục bảo mật** ([ai_engine/llm_advisor.py](ai_engine/llm_advisor.py)): Tổng hợp lỗ hổng cấu hình (TV1) cùng kết quả đánh giá rủi ro ML & trọng số giải thích XAI (TV2) để sinh hướng dẫn cấu hình khắc phục (*hardening checklist*) cho quản trị viên và người dùng cuối. Hỗ trợ 2 chế độ: **Offline Expert AI** (suy diễn cục bộ dựa trên chuẩn IEEE 802.11 / NIST SP 800-153, không cần Internet) và **Google Gemini LLM** (khi cấu hình API Key).
- **Module xuất báo cáo kiểm toán** ([reports/report_generator.py](reports/report_generator.py)): Xuất báo cáo đánh giá mức độ an toàn mạng Wi-Fi đầy đủ bảng điểm, phân tích rủi ro và khuyến nghị khắc phục ra định dạng Markdown (`.md`) / HTML.
- **Giao diện Phân tích Gói tin, AI Advisor & Tích hợp** ([ui/tab_pcap_analyzer.py](ui/tab_pcap_analyzer.py), [ui/tab_ai_advisor.py](ui/tab_ai_advisor.py), [ui/components.py](ui/components.py), [app.py](app.py)): Xây dựng Tab 2 (phân tích `.pcap`, hiển thị cấu hình RSN/WPS sâu, kết quả đánh giá ML, biểu đồ giải thích XAI & điểm tổng hợp), Tab 3 (tư vấn khắc phục & tải báo cáo) và ghép nối toàn bộ hệ thống trên Streamlit.

---

## 3. Kiến trúc Luồng Đánh giá Mức độ An toàn

```text
[Tab 1: Quét Wi-Fi Live / Mô phỏng] ──► Điểm Cấu hình Cơ sở (Static Score 0–100) + Cảnh báo Evil Twin
                                                       │
                                                       ▼ (Làm giàu RSN IE / WPS IE & Hợp nhất rủi ro)
[Tab 2: Nạp gói tin 802.11 (.pcap)] ──► Trích xuất 10 Đặc trưng L2 ──► Mô hình ML + Giải thích XAI
                                                                               │
                                                                               ▼
[Tab 3: AI Advisor & Báo cáo]      ◄── Điểm An toàn Tổng hợp (0–100, Hạng A–F) & Mức Rủi ro
```

### Bảng phân hạng mức độ an toàn mạng Wi-Fi

| Điểm tổng hợp | Hạng | Mức độ rủi ro | Ý nghĩa đánh giá |
| :-: | :-: | :---: | :--- |
| `85 – 100` | **A** | `Low` | **An toàn cao:** Chuẩn `WPA3` hoặc `WPA2/WPA3` với `GCMP/CCMP`, bật `802.11w PMF`, tắt `WPS`, lưu lượng vô tuyến ổn định. |
| `70 – 84` | **B** | `Low-Medium` | **An toàn:** `WPA2-Personal/Enterprise (CCMP/AES)`, tắt `WPS`, không có bất thường lưu lượng nhưng `PMF` mới ở mức tùy chọn/`Unknown`. |
| `50 – 69` | **C** | `Medium` | **Trung bình:** Cấu hình hỗn hợp (`TKIP/CCMP`), tắt `PMF` hoặc phát hiện nhiễu/tỷ lệ khung phát lại cao cần theo dõi. |
| `30 – 49` | **D** | `High` | **Rủi ro cao:** Dùng `WPA-TKIP` cũ, mở `WPS`, có dấu hiệu hạ cấp bảo mật hoặc ML phát hiện bất thường khung quản lý/xác thực. |
| `0 – 29` | **F** | `Critical` | **Nguy hiểm:** Mạng `Open` không mã hóa, `WEP`, nghi ngờ cao là `Evil Twin / Rogue AP` hoặc đang chịu tấn công Lớp 2. |

---

## 4. Cấu trúc Thư mục Dự án

```text
wireless-mobile-security/
├── app.py                        # Ứng dụng Streamlit chính (tích hợp 3 tab & sidebar)
├── requirements.txt              # Danh sách thư viện Python
├── .env.example                  # Mẫu cấu hình biến môi trường (Gemini API Key tùy chọn)
├── config/
│   └── security_rules.py         # Bộ tiêu chí chấm điểm IEEE 802.11 & khuyến nghị chuẩn
├── core/
│   ├── wifi_scanner.py           # Quét Wi-Fi (netsh) & 3 kịch bản môi trường mô phỏng
│   ├── security_scorer.py        # Chấm điểm cấu hình tĩnh (0–100) & phát hiện Evil Twin
│   └── pcap_extractor.py         # Bóc tách RSN/WPS IE & 10 đặc trưng Layer-2 từ .pcap / .csv
├── ai_engine/
│   ├── feature_schema.py         # Định nghĩa lược đồ 10 đặc trưng 802.11 Layer-2
│   ├── anomaly_detector.py       # Mô hình ML đánh giá rủi ro lưu lượng, XAI & hợp nhất điểm
│   └── llm_advisor.py            # Trợ lý AI tư vấn khắc phục (Offline Expert & Gemini LLM)
├── ml_pipeline/
│   ├── train_model.py            # Pipeline chuẩn bị dữ liệu, huấn luyện & đánh giá Random Forest
│   └── saved_models/             # Lưu model, scaler và chỉ số đánh giá (metrics.json)
├── reports/
│   └── report_generator.py       # Xuất báo cáo kiểm toán an toàn mạng Wi-Fi (.md / .html)
├── ui/
│   ├── components.py             # Thành phần giao diện & biểu đồ dùng chung
│   ├── tab_live_scanner.py       # Tab 1: Quét Wi-Fi trực tiếp & chấm điểm cấu hình cơ sở
│   ├── tab_pcap_analyzer.py      # Tab 2: Phân tích sâu PCAP (RSN/WPS), đánh giá ML & XAI
│   └── tab_ai_advisor.py         # Tab 3: Trợ lý AI tư vấn khắc phục & xuất báo cáo
└── data/
    ├── datasets/                 # Tập dữ liệu đặc trưng 802.11 phục vụ huấn luyện & kiểm thử
    └── sample_pcaps/             # Các tệp .pcap kịch bản thực tế phục vụ kiểm thử & demo
```

---

## 5. Hướng dẫn Cài đặt & Khởi chạy

### Bước 1: Tạo môi trường ảo & cài đặt thư viện

**Trên macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Trên Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Bước 2: Huấn luyện mô hình Machine Learning
```bash
python ml_pipeline/train_model.py
```

### Bước 3: Khởi chạy giao diện Web Dashboard
```bash
streamlit run app.py
```
