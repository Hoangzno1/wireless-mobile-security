# Tài liệu Khảo sát & Đặc tả Tập dữ liệu Lưu lượng IEEE 802.11 (FULL AWID3 + Open PCAP)

Tài liệu này mô tả chi tiết nguồn gốc học thuật, quyền sử dụng, quy trình gom cửa sổ 1 giây, phân bố nhãn trên **111 mã phiên (`session_id`)** và kết quả đối chiếu thực nghiệm 9 đặc trưng cho phân hệ học máy (**Thành viên 2**).

---

## 1. Nguồn dữ liệu thực nghiệm (~18,34 triệu khung IEEE 802.11 thật)

Để mô hình hoạt động chính xác trong thực tế trên **cả mạng doanh nghiệp tải cao lẫn mạng gia đình/phòng trọ tốc độ vừa phải** (và tuyệt đối không dùng dữ liệu sinh ngẫu nhiên để huấn luyện), tập dữ liệu [`datasets/wifi_80211_windows.csv`](datasets/wifi_80211_windows.csv) kết hợp trọn vẹn hai nguồn gói tin IEEE 802.11 thực tế:

### 1.1. Nguồn chính: Trọn bộ 369/369 phân mảnh không dây của AWID3 (254 cột — ~18,24 triệu khung)
- **Tác giả & Đơn vị công bố:** Efstratios Chatzoglou, Georgios Kambourakis, Constantinos Kolias — **Đại học Aegean (University of the Aegean, Hy Lạp)**.
- **Công bố khoa học:** *"Empirical Evaluation of Attacks Against IEEE 802.11 Enterprise Networks: The AWID3 Dataset"*, **IEEE Access**, Vol. 9, trang 34188–34205, năm 2021 (`https://icsdweb.aegean.gr/awid/`).
- **Kênh tải tái lập:** Bản trích xuất đầy đủ **254 trường giao thức gốc** (`suumia/awid3-dataset` qua Kaggle API), xử lý theo cơ chế cuốn chiếu (*Streaming Extract & Clean*: ghép giữ lại giây ranh giới giữa hai phân mảnh liên tiếp để không bị cắt đôi cửa sổ 1 giây, rồi tự xóa tệp CSV thô ngay sau khi tổng hợp để không phát tán lại dữ liệu thô trên kho GitHub công khai).
- **8 chiến dịch không dây & nội mạng WLAN (toàn bộ 369 phân mảnh):**
  1. `CSV/1.Deauth` (33/33 shards — `1,626,469` gói → `604` cửa sổ 1s)
  2. `CSV/2.Disas` (41/41 shards — `2,013,716` gói → `605` cửa sổ 1s)
  3. `CSV/3.(Re)Assoc` (37/37 shards — `1,843,935` gói → `610` cửa sổ 1s)
  4. `CSV/4.Rogue_AP` (40/40 shards — `1,973,185` gói → `606` cửa sổ 1s)
  5. `CSV/5.Krack` (29/29 shards — `1,438,488` gói → `630` cửa sổ 1s)
  6. `CSV/6.Kr00k` (59/59 shards — `2,900,440` gói → `603` cửa sổ 1s)
  7. `CSV/12.Evil_Twin` (76/76 shards — `3,778,690` gói → `904` cửa sổ 1s)
  8. `CSV/13.Website_spoofing` (54/54 shards — `2,668,567` gói → `623` cửa sổ 1s, thực thi ARP Spoofing MITM nội mạng)
  - *Lưu ý khoa học:* 5 chiến dịch còn lại của AWID3 (`SQL_Injection`, `SSH`, `Botnet`, `Malware`, `SSDP`) là tấn công tầng Ứng dụng TCP/HTTP không bộc lộ chữ ký khác biệt ở tiêu đề Layer-2 không giải mã nên không đưa vào bài toán phân tích Layer-2 để tránh nhiễu nhãn.
- **Phân khối phiên (`session_id`):** Mỗi chiến dịch liên tục được chia thành các khối không chồng lấn dài **60 giây** (`awid3_<chiến_dịch>_b00` .. `b15`), tổng cộng **93 khối phiên** từ AWID3.

### 1.2. Nguồn bổ trợ SOHO / Home: 18 Phiên PCAP 802.11 Giấy phép mở (~94.000 khung 802.11)
- **Wireshark Official SampleCaptures Wiki** (`GPL-2.0-or-later`, 6 phiên): Lưu lượng `WPA`, `WPA2-PSK 5 GHz`, `802.1X WPA-EAP-TLS`, `802.11n HTTP (PPI)`, `802.11s Mesh + ARP` hợp lệ.
- **Aircrack-ng Official Test Suite** (`GPL-2.0-or-later`, 10 phiên): Kết nối `WDS`, `802.11n`, `WPA`, `WPA3-SAE` hợp lệ và các phiên tấn công thực nghiệm `aireplay-ng -0` (Deauth Flood / Targeted Deauth), `aireplay-ng -3` (WEP PTW ARP Replay), lặp `EAPOL`.
- **Open-source 802.11 Deauth Detectors** (`s4ntrx/deauth-detector` & `Believe-sec-io/wifi-deauth-detector`, giấy phép `MIT`, 2 phiên): Lưu lượng `Radiotap RSSI` chuyển tiếp từ nền sang `Deauth Flood`.

---

## 2. Quy mô, Phân bố Nhãn và Cấu trúc 111 Phiên (`session_id`)

- **Tệp dữ liệu đầu ra (đã ẩn danh MAC/SSID/thời gian thực):** [`datasets/wifi_80211_windows.csv`](datasets/wifi_80211_windows.csv)
- **Phiên bản lược đồ:** `80211-win1s-v1` (cửa sổ không chồng lấn `1.0 giây`)
- **Tổng số cửa sổ 1 giây:** **`6.005`** cửa sổ trên **`111`** phiên (`93` khối phiên AWID3 + `18` phiên PCAP SOHO)
- **Phân bố nhãn nhị phân (`label`):**
  - `Normal`: **`4.069`** cửa sổ (**`67.76%`**) — bao gồm cả mạng rỗi (`1–150 gói/s`) lẫn **1.957 cửa sổ truyền tải hợp lệ tốc độ cao (`400 – 16.479 gói/s`)** giúp mô hình không báo động giả khi người dùng xem video / tải tệp nặng.
  - `Anomalous`: **`1.936`** cửa sổ (**`32.24%`**)
- **Phân bố theo 5 nhóm lưu lượng / kiểu tấn công (`attack_type`):**

| Nhóm lưu lượng (`attack_type`) | Nhãn nhị phân | Số cửa sổ (1s) | Tỷ lệ | Các kịch bản thực tế bao phủ |
| :--- | :---: | --: | --: | :--- |
| `Normal` | `Normal` | **4.069** | 67.76% | Lưu lượng WPA/WPA2/WPA3/802.1X doanh nghiệp tải cao & mạng SOHO/Home bình thường |
| `Evil_Twin_RogueAP` | `Anomalous` | **802** | 13.36% | Dựng điểm truy cập giả mạo `Evil Twin`, `Rogue AP` & tấn công ép liên kết lại `(Re)Association` |
| `Deauth_Disassoc` | `Anomalous` | **586** | 9.76% | `Deauthentication Flood`, `Disassociation Flood`, khai thác `Kr00k` & bắn tỉa Deauth ép rớt mạng |
| `ARP_Injection_MITM` | `Anomalous` | **368** | 6.13% | Đầu độc `ARP Spoofing MITM` nội mạng WLAN (AWID3) & bơm lặp gói `WEP PTW ARP Replay` |
| `KRACK_EAPOL` | `Anomalous` | **180** | 3.00% | Tấn công `KRACK` channel-based MITM phát lại khóa & ép lặp bắt tay `EAPOL 4-way Handshake` |

---

## 3. Đối chiếu thực nghiệm 9 đặc trưng trên 6.005 cửa sổ thực tế

| Đặc trưng | Min | Mean | Max | Tỷ lệ `> 0` | Ý nghĩa vật lý quan sát được trên dữ liệu thực |
| :--- | --: | --: | --: | --: | :--- |
| `packet_rate` | `1.00` | `3051.98` | `16479.00` | `100.0%` | Cả `Normal` lẫn `Anomalous` đều trải rộng từ vài gói/giây tới hàng chục nghìn gói/giây (`Normal` đạt tới `16.479 gói/s`), buộc mô hình học đặc trưng giao thức thay vì lệ thuộc tốc độ gói. |
| `deauth_ratio` | `0.00` | `0.0233` | `1.0000` | `14.7%` | Tăng rõ rệt trong `Deauth`, `Disas`, `Kr00k` và giai đoạn ép rớt mạng của `RogueAP` / `Evil_Twin`. |
| `beacon_ratio` | `0.00` | `0.0998` | `1.0000` | `89.4%` | Biến thiên theo mật độ AP quảng bá và lưu lượng dữ liệu nền. |
| `eapol_ratio` | `0.00` | `0.0065` | `1.0000` | `6.9%` | Tăng khi client bị ép xác thực lại (`4-way Handshake`) sau các đợt Deauth hoặc khi kết nối vào `Evil_Twin`. |
| `arp_ratio` | `0.00` | `0.0130` | `0.6647` | `48.2%` | Đạt đỉnh (`15% – 66.5%`) trong tấn công `ARP Spoofing MITM` (mạng mở hoặc đã giải mã); bằng `0.0` khi bắt Monitor Mode trên mạng mã hóa chưa giải mã. |
| `retry_ratio` | `0.00` | `0.0569` | `1.0000` | `76.2%` | Tăng vọt (`50% – 90%`) trong tấn công `KRACK` (channel-based MITM phát lại khung) và khi kênh truyền bị xung đột. |
| `rssi_std_dbm` | `0.00` | `11.0899` | `24.7525` | `86.9%` | Đo từ `wlan_radio.signal_dbm` / `Radiotap dBm_AntSignal`; phản ánh độ phân tán vị trí nguồn phát trong cửa sổ 1 giây. |
| `seq_num_gap_avg` | `0.00` | `271.99` | `3682.00` | `97.0%` | Tính modulo 4096 riêng theo từng MAC phát (`wlan.ta` / `addr2`); phát hiện nhảy số thứ tự khi giả mạo MAC hoặc chèn khung. |
| `unique_bssid_count` | `0.00` | `3.4788` | `143.0000` | `98.9%` | Tăng mạnh khi xuất hiện `Rogue AP`, `KRACK` clone kênh hoặc giả mạo hàng loạt BSSID. |

---

## 4. Chính sách bảo vệ dữ liệu & Lệnh tái lập

1. **Không commit dữ liệu thô & thông tin mạng riêng tư:** Các tệp `.pcap`/`.cap`/`.pcapng`/`.wcap` bị chặn trong `.gitignore`; thư mục tạm xử lý AWID3 đặt ngoài kho Git và tự động xóa tệp thô sau khi trích xuất.
2. **Ẩn danh hoàn toàn:** Tệp `datasets/wifi_80211_windows.csv` không chứa MAC, BSSID, SSID hay dấu thời gian thực.
3. **Lệnh tái lập trọn bộ 369/369 phân mảnh AWID3 + 18 phiên PCAP (yêu cầu cấu hình `~/.kaggle/access_token`):**
   ```bash
   python ml_pipeline/prepare_dataset.py
   ```
