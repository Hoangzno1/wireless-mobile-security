# Tài liệu Khảo sát & Đặc tả Tập dữ liệu FULL IEEE 802.11 (AWID3 369/369 Shards + 18 Open PCAPs)

Tài liệu này ghi nhận nguồn gốc học thuật, giấy phép sử dụng, quy trình tải & gom cửa sổ 1 giây cuốn chiếu trên **trọn bộ 100% 8 chiến dịch không dây của AWID3 (18,24 triệu khung)** kết hợp **18 phiên PCAP 802.11 SOHO giấy phép mở (~94.000 khung)**, phân bố nhãn trên **111 mã phiên (`session_id`)** và đối chiếu thực nghiệm 9 đặc trưng cho phân hệ học máy (**Thành viên 2**).

---

## 1. Nguồn dữ liệu thực nghiệm (~18,34 triệu khung IEEE 802.11 thật)

### 1.1. Nguồn chính: Trọn bộ 8 Chiến dịch Không dây AWID3 gốc 254 cột (`369 / 369` phân mảnh)
- **Tác giả & Đơn vị công bố:** Efstratios Chatzoglou, Georgios Kambourakis, Constantinos Kolias — **Đại học Aegean (University of the Aegean, Hy Lạp)**.
- **Công bố khoa học:** *"Empirical Evaluation of Attacks Against IEEE 802.11 Enterprise Networks: The AWID3 Dataset"*, **IEEE Access**, Vol. 9, trang 34188–34205, 2021 (`https://icsdweb.aegean.gr/awid/`).
- **Quy mô xử lý:** Xử lý **100% không cắt bớt (`369/369` file CSV 254 cột, tổng 18.243.490 khung 802.11 thật)** bằng cơ chế **Streaming Extract & Clean** (nối liền mạch ranh giới giây giữa `Shard k` và `Shard k+1`, chia khối thời gian 60 giây `awid3_<chiến_dịch>_b<NN>`, sau đó xóa ngay file thô để bảo vệ dung lượng đĩa và tuân thủ điều khoản phi thương mại không tái phân phối file thô AWID3 trên GitHub).

| STT | Chiến dịch AWID3 | Số phân mảnh | Tổng số gói 802.11 | Cửa sổ 1s | `Normal` | `Anomalous` | Số khối phiên (60s) | Nhóm tấn công ánh xạ |
| :-: | :--- | :-: | --: | --: | --: | --: | :-: | :--- |
| 1 | `CSV/1.Deauth` | 33/33 | 1.626.469 | 604 | 424 | 180 | 11 | `Deauth_Disassoc` |
| 2 | `CSV/2.Disas` | 41/41 | 2.013.716 | 605 | 423 | 182 | 11 | `Deauth_Disassoc` |
| 3 | `CSV/3.(Re)Assoc` | 37/37 | 1.843.935 | 610 | 429 | 181 | 11 | `Evil_Twin_RogueAP` |
| 4 | `CSV/4.Rogue_AP` | 40/40 | 1.973.185 | 606 | 431 | 175 | 11 | `Evil_Twin_RogueAP` |
| 5 | `CSV/5.Krack` | 29/29 | 1.438.488 | 630 | 454 | 176 | 11 | `KRACK_EAPOL` |
| 6 | `CSV/6.Kr00k` | 59/59 | 2.900.440 | 603 | 420 | 183 | 11 | `Deauth_Disassoc` |
| 7 | `CSV/12.Evil_Twin` | 76/76 | 3.778.690 | 904 | 458 | 446 | 16 | `Evil_Twin_RogueAP` |
| 8 | `CSV/13.Website_spoofing` *(ARP MITM)* | 54/54 | 2.668.567 | 623 | 358 | 265 | 11 | `ARP_Injection_MITM` |
| | **Tổng cộng AWID3 (8 chiến dịch)** | **369/369** | **18.243.490** | **5.185** | **3.397** | **1.788** | **93** | **Đủ 4 nhóm tấn công L2/WLAN** |

*(Ghi chú học thuật: 5 chiến dịch tầng ứng dụng TCP/HTTP còn lại trong AWID3 như `SQL_Injection`, `SSH`, `Botnet`, `Malware`, `SSDP` không được trộn vào bài toán phân loại 9 đặc trưng tầng 802.11 Layer-2 để đảm bảo tính nhất quán giữa đặc trưng và nhãn).*

### 1.2. Nguồn bổ trợ SOHO / Home: 18 Phiên PCAP 802.11 Giấy phép mở (~94.000 khung)
- **Wireshark SampleCaptures** (`GPL-2.0-or-later`, 6 phiên): `WPA`, `WPA2-PSK 5 GHz`, `802.1X EAP-TLS`, `802.11n HTTP (PPI)`, `802.11s Mesh + ARP`.
- **Aircrack-ng Official Test Suite** (`GPL-2.0-or-later`, 10 phiên): `WDS`, `802.11n`, `WPA`, `WPA3-SAE` và các đợt `aireplay-ng` Deauth / WEP PTW ARP Replay / EAPOL retry.
- **s4ntrx/deauth-detector & Believe-sec-io/wifi-deauth-detector** (`MIT`, 2 phiên): Lưu lượng `Radiotap RSSI` chuyển tiếp sang `Deauth Flood`.
- Đóng góp thêm **`820` cửa sổ 1 giây (`672 Normal`, `148 Anomalous`)** trên **`18` phiên độc lập (`pcap_01_*` .. `pcap_18_*`)**, giúp mô hình tổng quát hóa tốt ở cả môi trường Wi-Fi gia đình/phòng trọ mật độ thấp (`1–500 gói/s`) lẫn mạng doanh nghiệp mật độ cao (`500–16.000 gói/s`).

---

## 2. Phân bố nhãn tổng thể (`wifi_80211_windows.csv`)

- **Tệp dữ liệu đã ẩn danh hoàn toàn:** [`datasets/wifi_80211_windows.csv`](datasets/wifi_80211_windows.csv)
- **Phiên bản lược đồ:** `80211-win1s-v1`
- **Tổng số cửa sổ 1 giây:** **`6.005`** cửa sổ trên **`111`** mã phiên độc lập (`session_id`)
- **Phân bố nhãn nhị phân (`label`):**
  - `Normal`: **`4.053`** cửa sổ (**`67.49%`**) — gồm cả **`1.943` cửa sổ `Normal` tải tốc độ cao `> 400 gói/giây`** giúp triệt tiêu báo động giả khi xem video/tải tệp nặng. *(Lưu ý kiểm toán nhãn: đã phát hiện và hiệu chỉnh 16 cửa sổ chứa 91–312 khung Deauth/giây ở pha tiền tấn công chiến dịch `4.Rogue_AP` bị bộ lọc MAC gốc của AWID3 bỏ sót thành `Normal`).*
  - `Anomalous`: **`1.952`** cửa sổ (**`32.51%`**)
- **Phân bố 5 nhóm lưu lượng (`attack_type`):**

| Nhóm lưu lượng (`attack_type`) | Nhãn nhị phân | Số cửa sổ (1s) | Tỷ lệ |
| :--- | :---: | --: | --: |
| `Normal` | `Normal` | **4.053** | 67.49% |
| `Evil_Twin_RogueAP` | `Anomalous` | **802** | 13.36% |
| `Deauth_Disassoc` | `Anomalous` | **602** | 10.02% |
| `ARP_Injection_MITM` | `Anomalous` | **368** | 6.13% |
| `KRACK_EAPOL` | `Anomalous` | **180** | 3.00% |

---

## 3. Đối chiếu thực nghiệm 9 đặc trưng trên 6.005 cửa sổ thực tế

| Đặc trưng | Min | Mean | Max | Tỷ lệ `> 0` | Ghi nhận thực nghiệm |
| :--- | --: | --: | --: | --: | :--- |
| `packet_rate` | `1.00` | `3051.98` | `16479.00` | `100.0%` | Trải rộng từ mạng rỗi (`1 gói/s`) tới mạng doanh nghiệp cực đại (`16.479 gói/s`) ở cả 2 lớp `Normal` & `Anomalous`. |
| `deauth_ratio` | `0.00` | `0.0233` | `1.0000` | `14.7%` | Tăng rõ trong `Deauth`, `Disas`, `Kr00k` và pha ngắt kết nối của `RogueAP`/`Evil_Twin`. |
| `beacon_ratio` | `0.00` | `0.0998` | `1.0000` | `89.4%` | Phản ánh mật độ quảng bá khung quản lý so với tổng lưu lượng. |
| `eapol_ratio` | `0.00` | `0.0065` | `1.0000` | `6.9%` | Xuất hiện trong xác thực 4-way handshake hợp lệ lẫn các đợt ép bắt tay lại / `Evil_Twin`. |
| `arp_ratio` | `0.00` | `0.0130` | `0.6647` | `48.2%` | Tăng vọt (`15% – 66.5%`) trong `ARP Spoofing MITM` (AWID3); bằng `0.0` ở Monitor Mode chưa giải mã. |
| `retry_ratio` | `0.00` | `0.0569` | `1.0000` | `76.2%` | Tăng đột biến (`50% – 90%`) trong `KRACK` channel-based MITM phát lại khung. |
| `rssi_std_dbm` | `0.00` | `11.0899` | `24.7525` | `86.9%` | Đo từ `wlan_radio.signal_dbm` / `Radiotap dBm_AntSignal` chuẩn hóa 1 anten. |
| `seq_num_gap_avg` | `0.00` | `271.99` | `3682.00` | `97.0%` | Tính modulo 4096 riêng theo từng MAC phát (`wlan.ta` / `addr2`). |
| `unique_bssid_count` | `0.00` | `3.4788` | `143.0000` | `98.9%` | Tăng đột biến tới `143` BSSID/s trong các đợt giả mạo BSSID / `RogueAP` / `KRACK`. |

---

## 4. Chính sách bảo vệ dữ liệu & Lệnh tái lập

- Toàn bộ tệp `.pcap`/`.cap`/`.pcapng`/`.wcap` bị chặn trong `.gitignore`; tệp CSV thô AWID3 tự động xóa sau khi gom cửa sổ 1s (không lưu tệp thô trong kho Git).
- Dữ liệu [`datasets/wifi_80211_windows.csv`](datasets/wifi_80211_windows.csv) đã ẩn danh hoàn toàn MAC, BSSID, SSID và mốc thời gian thực.
- **Lệnh tái lập trọn bộ `369/369` phân mảnh AWID3 + `18` phiên PCAP:**
  ```bash
  python ml_pipeline/prepare_dataset.py --workers 4
  ```
