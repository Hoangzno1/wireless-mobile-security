# Tài liệu Khảo sát & Đặc tả Tập dữ liệu Lưu lượng IEEE 802.11

Tài liệu này ghi nhận kết quả khảo sát nguồn dữ liệu học thuật, giấy phép sử dụng, quy trình trích xuất cửa sổ 1 giây, phân bố nhãn theo từng mã phiên (`session_id`) và đối chiếu thực nghiệm 9 đặc trưng cho phân hệ học máy (**Thành viên 2**).

---

## 1. Kết quả khảo sát AWID và lựa chọn bộ dữ liệu thực nghiệm mở

### 1.1. Khảo sát bộ dữ liệu tham chiếu AWID (AWID2 / AWID3)
- **Nguồn quản lý:** Phòng thí nghiệm Bảo mật Hệ thống Thông tin và Truyền thông, **Đại học Aegean (University of the Aegean, Hy Lạp)** — cổng chính thức `https://icsdweb.aegean.gr/awid/`.
- **Phiên bản:**
  - **AWID2** *(Kolias et al., IEEE Communications Surveys & Tutorials, 2016)*: Tập trung vào mạng SOHO/WEP và các tấn công khung quản lý cơ bản (`Deauthentication`, `Beacon Flood`, `ARP Injection`).
  - **AWID3** *(Chatzoglou et al., IEEE Access, 2021)*: Mở rộng lên mạng WPA2/WPA3 Enterprise, `802.11w PMF` và các kịch bản `Deauth`, `Disassoc`, `Rogue AP`, `KRACK`, `Kr00k`.
- **Quyền sử dụng & lý do không đính kèm tệp AWID gốc lên kho mã nguồn công khai:**
  1. Điều khoản học thuật của Đại học Aegean yêu cầu đăng ký tài khoản tổ chức để cấp quyền tải và **không cho phép tự ý tái phân phối (re-host) các tệp `.pcap` / `.csv` gốc trên kho GitHub công khai**.
  2. Dung lượng tệp thô rất lớn (15–50 GB), không phù hợp để thành viên khác trong nhóm tải về tái lập thí nghiệm nhanh trên máy cá nhân.

### 1.2. Bộ dữ liệu thực nghiệm mở đa phiên (`wifi_80211_windows.csv`)
Để đảm bảo **100% dữ liệu huấn luyện/kiểm thử đến từ gói tin IEEE 802.11 thật** (tuân thủ nguyên tắc *"Dữ liệu mô phỏng chỉ phục vụ kiểm thử và demo"*), đồng thời **hợp pháp về bản quyền** và **tái lập được bằng một lệnh duy nhất**, hệ thống tổng hợp **18 phiên bắt gói 802.11 thực tế** từ các dự án mã nguồn mở có giấy phép tường minh (**`GPL-2.0-or-later`** và **`MIT`**):
1. **Wireshark Official SampleCaptures Wiki** (`GPL-2.0-or-later`) — 6 phiên hoạt động bình thường trên nhiều kiến trúc (`WPA`, `WPA2-PSK 5 GHz`, `802.1X WPA-EAP-TLS`, `802.11n HTTP`, `802.11s Mesh + ARP`).
2. **Aircrack-ng Official Test Suite** (`GPL-2.0-or-later`) — 10 phiên gồm cả lưu lượng kết nối chuẩn (`WDS`, `802.11n`, `WPA`, `WPA3-SAE`) và các phiên tấn công thực nghiệm (`aireplay-ng -0` Deauthentication Flood, ép bắt tay lại `EAPOL 4-way Handshake`, và `aireplay-ng -3` WEP PTW ARP Replay Flood).
3. **Open-source 802.11 Deauth Detectors** (`s4ntrx/deauth-detector` & `Believe-sec-io/wifi-deauth-detector`, giấy phép `MIT`) — 2 phiên có trường vật lý `Radiotap RSSI` ghi nhận quá trình chuyển tiếp từ lưu lượng nền sang tấn công `Deauthentication Flood`.

---

## 2. Phân bố nhãn và danh mục 18 mã phiên thu thập (`session_id`)

- **Tệp dữ liệu đã trích xuất & ẩn danh:** [`datasets/wifi_80211_windows.csv`](datasets/wifi_80211_windows.csv)
- **Phiên bản lược đồ đặc trưng:** `80211-win1s-v1` (cửa sổ không chồng lấn `1.0 giây`)
- **Tổng số cửa sổ 1 giây:** **`820`** cửa sổ (trích xuất từ hơn `94.000` khung IEEE 802.11 thực tế)
- **Phân bố nhãn tổng thể:**
  - `Normal`: **`672`** cửa sổ (**`81.95%`**)
  - `Anomalous`: **`148`** cửa sổ (**`18.05%`**)

| STT | Mã phiên (`session_id`) | Nguồn dự án | Giấy phép | SHA-256 (12 ký tự) | Tổng cửa sổ | `Normal` | `Anomalous` | Kịch bản thực tế |
| :-: | :--- | :--- | :---: | :---: | --: | --: | --: | :--- |
| 1 | `sess_01_ws_nokia_wpa` | Wireshark Wiki | `GPL-2.0+` | `8c65e7a88d1d` | 67 | 67 | 0 | Thiết bị gia nhập mạng, xác thực & truyền dữ liệu WPA |
| 2 | `sess_02_ws_wpa_data` | Wireshark Wiki | `GPL-2.0+` | `2b57dca7fa2c` | 41 | 41 | 0 | Phiên truyền dữ liệu WPA thông thường |
| 3 | `sess_03_ws_mesh_arp` | Wireshark Wiki | `GPL-2.0+` | `fc5e5aaf9830` | 23 | 23 | 0 | Mạng 802.11s có Radiotap RSSI & gói ARP rõ hợp lệ |
| 4 | `sess_04_ws_eap_tls` | Wireshark Wiki | `GPL-2.0+` | `520f7fb1cdab` | 13 | 13 | 0 | Xác thực doanh nghiệp 802.1X EAP-TLS & đổi khóa |
| 5 | `sess_05_ws_wpa2_5g` | Wireshark Wiki | `GPL-2.0+` | `69d6964b3bc5` | 5 | 5 | 0 | Kết nối WPA2-PSK 5 GHz tiêu chuẩn có RSSI |
| 6 | `sess_06_ws_http_11n` | Wireshark Wiki | `GPL-2.0+` | `4fc3ed1a0afe` | 2 | 2 | 0 | Duyệt HTTP qua 802.11n |
| 7 | `sess_07_ac_wds_bridge` | Aircrack-ng | `GPL-2.0+` | `2f89d7e3415f` | 31 | 31 | 0 | Cầu nối không dây WDS 4-địa-chỉ hợp lệ |
| 8 | `sess_08_ac_80211n_wpa2` | Aircrack-ng | `GPL-2.0+` | `e6f1648be416` | 20 | 20 | 0 | Bắt tay 4 bước & truyền dữ liệu 802.11n |
| 9 | `sess_09_ac_wpa_handshake` | Aircrack-ng | `GPL-2.0+` | `b8e1722b0b72` | 5 | 5 | 0 | Bắt tay EAPOL 4 bước ngắn hợp lệ |
| 10 | `sess_10_ac_wpa3_sae` | Aircrack-ng | `GPL-2.0+` | `1b421dbcbd27` | 2 | 2 | 0 | Xác thực WPA3-SAE hợp lệ |
| 11 | `sess_11_ac_wep_ptw_flood` | Aircrack-ng | `GPL-2.0+` | `a1a442ca2e80` | 95 | 0 | 95 | Bơm lặp gói WEP PTW (`aireplay-ng -3`) + Deauth |
| 12 | `sess_12_ac_wep_ptw_burst` | Aircrack-ng | `GPL-2.0+` | `ff100d00ffba` | 8 | 0 | 8 | Đoạn bơm gói WEP PTW cường độ cao (~637 gói/s) |
| 13 | `sess_13_ac_deauth_pmkid` | Aircrack-ng | `GPL-2.0+` | `166f1e615e2d` | 379 | 352 | 27 | Lưu lượng nền 380s xen kẽ nhiều đợt Deauth Flood |
| 14 | `sess_14_ac_eapol_retry` | Aircrack-ng | `GPL-2.0+` | `32463e55e506` | 77 | 76 | 1 | Lưu lượng có RSSI kèm đợt lặp khung EAPOL bất thường |
| 15 | `sess_15_ac_wpa_forced_hs` | Aircrack-ng | `GPL-2.0+` | `54972c4f6586` | 11 | 10 | 1 | Chùm Deauth ép client bắt tay lại trên WPA-PSK |
| 16 | `sess_16_ac_wpa2_forced_hs` | Aircrack-ng | `GPL-2.0+` | `e6a3a0f4ef45` | 11 | 9 | 2 | Chùm Deauth + ép lặp bắt tay EAPOL trên WPA2-PSK |
| 17 | `sess_17_mit_deauth_s4ntrx` | s4ntrx | `MIT` | `af2a69b3b1c0` | 20 | 10 | 10 | Nền Beacon có RSSI, 1 gói ngắt đơn lẻ & đợt Deauth Flood |
| 18 | `sess_18_mit_deauth_believe` | Believe-sec-io | `MIT` | `9b6facc44ec1` | 10 | 6 | 4 | Nền Beacon có RSSI chuyển sang đợt Deauth Flood |

---

## 3. Đối chiếu dữ liệu thực nghiệm với 9 đặc trưng dự kiến

Kết quả thống kê trực tiếp trên 820 cửa sổ thực tế khẳng định cả 9 đặc trưng trong [`ai_engine/feature_schema.py`](../ai_engine/feature_schema.py) đều tính toán nhất quán giữa lúc huấn luyện và lúc chạy ứng dụng, đồng thời bộc lộ rõ các đặc điểm vật lý cần lưu ý:

| Đặc trưng | Min | Mean | Max | Tỷ lệ `> 0` | Nhận xét đối chiếu thực nghiệm trên gói tin thật |
| :--- | --: | --: | --: | --: | :--- |
| `packet_rate` | `1.00` | `117.13` | `965.00` | `100.0%` | Phân hóa rõ giữa phiên rỗi/bình thường và phiên bơm gói/flood (`300–965` khung/s). |
| `deauth_ratio` | `0.00` | `0.0376` | `1.0000` | `7.0%` | Xuất hiện cả ở tấn công Deauth Flood lẫn các trường hợp client tự ngắt kết nối hợp lệ (1 khung đơn lẻ ở `sess_01`, `sess_02`, `sess_05`, `sess_07`, `sess_17`). |
| `beacon_ratio` | `0.00` | `0.1499` | `1.0000` | `22.7%` | Phản ánh mật độ quảng bá AP nền so với lưu lượng dữ liệu/tấn công. |
| `eapol_ratio` | `0.00` | `0.0278` | `1.0000` | `5.9%` | Xuất hiện trong cả bắt tay 4 bước hợp lệ (`sess_04`, `sess_08`, `sess_09`, `sess_10`) và đợt ép bắt tay lại (`sess_14`, `sess_16`). |
| `arp_ratio` | `0.00` | `0.0018` | `0.2029` | `1.2%` | **Giới hạn thực tế quan trọng:** Trên mạng WEP/WPA/WPA2/WPA3 bắt ở Monitor Mode không giải mã, payload Data bị mã hóa nên không đọc được header ARP (`arp_ratio = 0.0` ở 17/18 phiên, kể cả phiên WEP ARP Replay `sess_11`). Chỉ phiên không mã hóa `sess_03_ws_mesh_arp` đọc được ARP rõ. |
| `retry_ratio` | `0.00` | `0.0390` | `1.0000` | `33.8%` | Phản ánh xung đột kênh truyền và hiện tượng phát lại khung. |
| `rssi_std_dbm` | `0.00` | `0.6421` | `24.7525` | `9.4%` | Chỉ khác `0` khi card bắt gói ghi kèm header `Radiotap dBm_AntSignal` (`sess_03..05`, `sess_14`, `sess_17..18`); các tệp chuẩn `DLT_IEEE802_11` thuần không có Radiotap nhận giá trị quy ước `0.0`. |
| `seq_num_gap_avg` | `0.00` | `294.53` | `3682.00` | `78.2%` | Tính modulo 4096 riêng theo từng MAC nguồn (`addr2`); tăng cao khi có giả mạo MAC hoặc rớt/bơm xen khung. |
| `unique_bssid_count` | `0.00` | `0.9878` | `3.0000` | `91.8%` | Bằng `0` ở các giây chỉ xuất hiện khung Điều khiển (`ACK`/`RTS`/`CTS`) không mang trường BSSID. |

---

## 4. Chính sách bảo vệ dữ liệu & Lệnh tái lập

- **Không commit tệp bắt gói thô:** Thư mục `data/raw_pcaps/` và các đuôi `*.pcap`, `*.cap`, `*.pcapng` đã được chặn trong `.gitignore`.
- **Ẩn danh hóa:** Bảng `datasets/wifi_80211_windows.csv` không lưu bất kỳ địa chỉ MAC, BSSID, SSID hay dấu thời gian thực nào (toàn bộ `window_start` được dịch về mốc chuẩn hóa `2026-01-01T...Z`).
- **Tệp kiểm thử giao diện riêng biệt:** Thư mục [`samples/`](samples/) chứa `sample_valid_traffic.csv` và `sample_missing_columns.csv` (tiền tố `sim-*`) chỉ dùng để kiểm thử giao diện Tab 2, không tham gia huấn luyện hoặc đánh giá mô hình.

### Lệnh tái lập quá trình tải và trích xuất dữ liệu từ đầu
```bash
python ml_pipeline/prepare_dataset.py
```
