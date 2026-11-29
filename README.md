# 🛡️ Công cụ AI Phân tích và Đánh giá Mức độ An toàn Mạng WiFi

Đồ án môn học **An toàn mạng không dây và di động** — Hệ thống phân tích cấu hình bảo mật chuẩn IEEE 802.11, phát hiện Access Point giả mạo (Evil Twin), nhận diện tấn công mạng không dây bằng Machine Learning (WIDS) và tư vấn khắc phục bằng AI.

---

## 1. Thành viên Nhóm & Phân chia Công việc

Dự án được thực hiện bởi nhóm **3 thành viên**, phân chia khối lượng công việc đồng đều (~33%/thành viên) theo 3 phân hệ cốt lõi từ xử lý lõi đến giao diện:

| STT | Họ và tên | MSSV | Vai trò chính | Tỷ trọng |
| :-: | :--- | :--- | :--- | :-: |
| 1 | *(Điền tên Thành viên 1)* | *(MSSV)* | Quét WiFi, Đánh giá An toàn 802.11 & Phát hiện Evil Twin | ~33% |
| 2 | *(Điền tên Thành viên 2)* | *(MSSV)* | Trích xuất Gói tin 802.11 & Mô hình Machine Learning (WIDS) | ~34% |
| 3 | *(Điền tên Thành viên 3)* | *(MSSV)* | Trợ lý AI Tư vấn, Xuất Báo cáo & Tích hợp Dashboard | ~33% |

### Chi tiết phân công từng thành viên

#### 👤 Thành viên 1 — Phân hệ Quét WiFi & Chấm điểm Cấu hình An toàn (Live Scanner & Scoring)
- **Thiết kế bộ luật đánh giá chuẩn IEEE 802.11** ([config/security_rules.py](config/security_rules.py)): Xây dựng tiêu chí chấm điểm cho chuẩn xác thực (`WPA3`, `WPA2`, `WPA`, `WEP`, `Open`), thuật toán mã hóa (`GCMP`, `CCMP/AES`, `TKIP`), cơ chế `802.11w PMF` và `WPS`.
- **Xây dựng bộ quét mạng WiFi** ([core/wifi_scanner.py](core/wifi_scanner.py)): Quét trực tiếp các điểm phát sóng xung quanh qua card mạng Windows (`netsh wlan show networks mode=bssid`), phân tích cú pháp dữ liệu đầu ra và xây dựng bộ kịch bản mô phỏng để kiểm thử.
- **Thuật toán chấm điểm & phát hiện Evil Twin** ([core/security_scorer.py](core/security_scorer.py)): Tính điểm an toàn thang `0–100` (xếp hạng `A–F`), phát hiện bất thường Access Point giả mạo (trùng SSID nhưng hạ cấp bảo mật).
- **Giao diện Tab 1** ([ui/tab_live_scanner.py](ui/tab_live_scanner.py)): Hiển thị kết quả quét trực tiếp, bảng đánh giá mức độ rủi ro và cảnh báo Evil Twin.

#### 👤 Thành viên 2 — Phân hệ Phân tích Gói tin & Mô hình Machine Learning (WIDS)
- **Thiết kế lược đồ đặc trưng 802.11** ([ai_engine/feature_schema.py](ai_engine/feature_schema.py)): Định nghĩa 9 đặc trưng vật lý và giao thức theo cửa sổ thời gian 1 giây (`packet_rate`, `deauth_ratio`, `beacon_ratio`, `eapol_ratio`, `arp_ratio`, `retry_ratio`, `rssi_std_dbm`, `seq_num_gap_avg`, `unique_bssid_count`).
- **Bộ trích xuất gói tin** ([core/pcap_extractor.py](core/pcap_extractor.py)): Đọc và trích xuất đặc trưng từ tệp bắt gói tin `.pcap` và `.csv`.
- **Dữ liệu & Pipeline huấn luyện ML** ([ml_pipeline/train_model.py](ml_pipeline/train_model.py), [data/](data/)): Xây dựng tập dữ liệu đặc trưng 802.11 (`awid_80211_features_dataset.csv`), bộ kịch bản mẫu (`sample_pcaps/`), chuẩn hóa dữ liệu (`StandardScaler`), huấn luyện và đánh giá mô hình **Random Forest Classifier**.
- **Bộ máy suy diễn phát hiện tấn công** ([ai_engine/anomaly_detector.py](ai_engine/anomaly_detector.py)): Tải mô hình đã huấn luyện và dự đoán 5 trạng thái lưu lượng (`Normal`, `Deauth_Flood`, `Evil_Twin_Beacon`, `Handshake_KRACK`, `ARP_Spoofing_MITM`).

#### 👤 Thành viên 3 — Phân hệ Trợ lý AI, Báo cáo & Tích hợp Hệ thống (AI Advisor & Dashboard)
- **Trợ lý AI tư vấn bảo mật** ([ai_engine/llm_advisor.py](ai_engine/llm_advisor.py)): Triển khai 2 chế độ hoạt động gồm **Offline Expert AI** (suy diễn cục bộ không cần Internet/API Key) và tích hợp **Google Gemini LLM** (khi cấu hình API Key).
- **Module xuất báo cáo** ([reports/report_generator.py](reports/report_generator.py)): Tổng hợp kết quả quét WiFi, cảnh báo WIDS và khuyến nghị khắc phục thành báo cáo Markdown (`.md`).
- **Giao diện phân tích WIDS & AI Advisor** ([ui/tab_pcap_analyzer.py](ui/tab_pcap_analyzer.py), [ui/tab_ai_advisor.py](ui/tab_ai_advisor.py), [ui/components.py](ui/components.py)): Xây dựng Tab 2 (biểu đồ phân tích lưu lượng & kết quả phát hiện tấn công), Tab 3 (tư vấn AI & tải báo cáo) cùng các thành phần UI dùng chung.
- **Tích hợp ứng dụng chính & cấu hình môi trường** ([app.py](app.py), [requirements.txt](requirements.txt), [.env.example](.env.example)): Ghép nối toàn bộ 3 tab trên Streamlit, quản lý sidebar cấu hình, hiển thị chỉ số mô hình và nút huấn luyện lại mô hình trực tiếp.

---

## 2. Tính năng Cốt lõi

1. **Quét & Chấm điểm An toàn WiFi Xung quanh (Live WiFi Security Scanner):**
   - Quét trực tiếp các mạng WiFi xung quanh thông qua card mạng (`netsh wlan show networks mode=bssid`) hoặc chạy bộ dữ liệu kịch bản mô phỏng.
   - Chấm điểm an toàn trên thang **0 – 100 điểm** (Xếp hạng **A, B, C, D, F**) dựa trên: Chuẩn xác thực (`WPA3`, `WPA2`, `WPA`, `WEP`, `Open`), Thuật toán mã hóa (`GCMP`, `CCMP/AES`, `TKIP`), trạng thái **802.11w PMF (Protected Management Frames)** và **WPS**.
   - Tự động phát hiện **Evil Twin / Rogue AP** (AP giả mạo trùng tên SSID nhưng hạ cấp bảo mật để lừa người dùng kết nối).

2. **Mô hình Machine Learning Phát hiện Tấn công Không dây (AI WIDS):**
   - Trích xuất 9 đặc trưng vật lý và giao thức 802.11 từ file bắt gói tin `.pcap` / `.csv` theo cửa sổ thời gian 1 giây.
   - Sử dụng mô hình **Random Forest Classifier** để nhận diện 5 trạng thái:
     - `Normal`: Lưu lượng bình thường
     - `Deauth_Flood`: Tấn công ngắt kết nối 802.11 Deauthentication / Disassociation
     - `Evil_Twin_Beacon`: Tấn công phát sóng AP giả mạo / Beacon Flood
     - `Handshake_KRACK`: Tấn công ép bắt gói xác thực EAPOL 4-way Handshake / KRACK
     - `ARP_Spoofing_MITM`: Tấn công đầu độc ARP nghe lén bên trong mạng WiFi

3. **Trợ lý AI Tư vấn Bảo mật & Xuất Báo cáo (AI Security Advisor):**
   - Hỗ trợ cả 2 chế độ: **Offline Expert AI** (chạy ngay không cần Internet/API Key) và **Google Gemini LLM** (khi nhập API Key).
   - Xuất báo cáo đánh giá rủi ro và hướng dẫn cấu hình khắc phục ra file Markdown (`.md`).

---

## 3. Cấu trúc Thư mục Dự án

```text
wireless & mobile security/
├── app.py                        # Ứng dụng Streamlit chính (tích hợp 3 tab & sidebar)
├── requirements.txt              # Danh sách thư viện Python cần thiết
├── .env.example                  # Mẫu cấu hình biến môi trường (Gemini API Key)
├── config/
│   └── security_rules.py         # Bộ luật chấm điểm bảo mật 802.11
├── core/
│   ├── wifi_scanner.py           # Quét WiFi qua netsh & dữ liệu mô phỏng
│   ├── security_scorer.py        # Chấm điểm an toàn & phát hiện Evil Twin
│   └── pcap_extractor.py         # Trích xuất đặc trưng từ file .pcap / .csv
├── ai_engine/
│   ├── feature_schema.py         # Định nghĩa 9 đặc trưng 802.11 cho mô hình WIDS
│   ├── anomaly_detector.py       # Suy diễn phát hiện 5 lớp tấn công không dây
│   └── llm_advisor.py            # Trợ lý tư vấn bảo mật (Offline Expert & Gemini LLM)
├── ml_pipeline/
│   ├── train_model.py            # Sinh dữ liệu & huấn luyện mô hình Random Forest
│   └── saved_models/             # Lưu model, scaler và metrics đã huấn luyện
├── reports/
│   └── report_generator.py       # Xuất báo cáo đánh giá bảo mật (.md)
├── ui/
│   ├── components.py             # Các thành phần giao diện dùng chung
│   ├── tab_live_scanner.py       # Giao diện Tab 1: Quét & chấm điểm WiFi
│   ├── tab_pcap_analyzer.py      # Giao diện Tab 2: Phân tích gói tin & WIDS
│   └── tab_ai_advisor.py         # Giao diện Tab 3: Trợ lý AI & xuất báo cáo
└── data/
    ├── datasets/                 # Tập dữ liệu huấn luyện 802.11
    └── sample_pcaps/             # Các file kịch bản lưu lượng mẫu để demo
```

---

## 4. Hướng dẫn Cài đặt & Chạy Công cụ

### Bước 1: Cài đặt thư viện
```powershell
pip install -r requirements.txt
```

### Bước 2: Huấn luyện mô hình Machine Learning & Sinh dữ liệu mẫu
```powershell
python ml_pipeline/train_model.py
```

### Bước 3: Khởi chạy giao diện Web Dashboard
```powershell
streamlit run app.py
```
