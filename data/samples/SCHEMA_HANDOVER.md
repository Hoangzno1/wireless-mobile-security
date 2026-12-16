# Tài liệu Bàn giao Định dạng CSV Lưu lượng 802.11 (TV2 → TV3)

Phiên bản lược đồ: **`80211-win1s-v2`** (định nghĩa trong [`ai_engine/feature_schema.py`](../../ai_engine/feature_schema.py)).

Mỗi dòng trong tệp CSV đại diện cho **một cửa sổ thời gian cố định 1.0 giây** trong một phiên thu thập lưu lượng không dây IEEE 802.11. Toàn bộ dữ liệu mẫu đã được ẩn danh định danh mạng thật.

---

## 1. Danh sách cột và quy ước kỹ thuật

### A. Cột Metadata (bắt buộc khi tải CSV lên Tab 2, **không** đưa vào vector đặc trưng dự đoán)

| Tên cột | Kiểu dữ liệu | Đơn vị / Định dạng | Quy tắc giá trị thiếu | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `session_id` | `string` | Chuỗi không rỗng | Từ chối tệp nếu rỗng/`NaN` | Mã định danh phiên thu thập (dùng để đối chiếu và tách tập Train/Test theo phiên). |
| `window_start` | `string` | ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) | Từ chối tệp nếu rỗng/`NaN` | Thời điểm bắt đầu của cửa sổ 1 giây. |

### B. 9 Cột Đặc trưng Mô hình (`FEATURE_COLUMNS` — đưa vào `predict_windows(features_df)`)

| STT | Tên cột | Kiểu | Đơn vị | Miền hợp lệ | Mẫu số / Công thức chuẩn hóa | Giá trị khi cửa sổ không có mẫu con |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `packet_rate` | `float64` | `frames/s` | `>= 0.0` | `total_frames / 1.0s` | `0.0` |
| 2 | `deauth_ratio` | `float64` | `ratio` | `[0.0, 1.0]` | `(count_deauth + count_disassoc) / total_frames` | `0.0` khi `total_frames == 0` |
| 3 | `beacon_ratio` | `float64` | `ratio` | `[0.0, 1.0]` | `count_beacon / total_frames` | `0.0` khi `total_frames == 0` |
| 4 | `eapol_ratio` | `float64` | `ratio` | `[0.0, 1.0]` | `count_eapol_0x888e / total_frames` | `0.0` khi `total_frames == 0` |
| 5 | `arp_ratio` | `float64` | `ratio` | `[0.0, 1.0]` | `count_arp_0x0806 / total_frames` | `0.0` (kể cả khi payload L2 đang mã hóa) |
| 6 | `retry_ratio` | `float64` | `ratio` | `[0.0, 1.0]` | `count_fc_retry / total_frames` | `0.0` khi `total_frames == 0` |
| 7 | `rssi_std_dbm` | `float64` | `dBm` | `>= 0.0` | Độ lệch chuẩn (`ddof=0`) các khung có `dBm_AntSignal` | `0.0` khi `< 2` khung có RSSI |
| 8 | `seq_num_gap_avg` | `float64` | `seq_units` | `[0.0, 4095.0]` | Trung bình `((seq_curr - seq_prev) mod 4096)` tính riêng theo từng `addr2` | `0.0` khi không có cặp khung cùng `addr2` |
| 9 | `unique_bssid_count` | `float64` | `count` | `>= 0.0` | Số địa chỉ `BSSID` hợp lệ duy nhất (bỏ `ff:ff:ff:ff:ff:ff`) | `0.0` |

### C. Cột Nhãn (`TARGET_COLUMN` — tùy chọn khi tải CSV lên Tab 2)

| Tên cột | Kiểu dữ liệu | Miền giá trị | Quy tắc sử dụng |
| :--- | :--- | :--- | :--- |
| `label` | `string` | `"Normal"` hoặc `"Anomalous"` | Chỉ dùng để huấn luyện và đánh giá mô hình; **không** đưa vào đầu vào `predict_windows()`. |
| `attack_type` | `string` | `"Normal"`, `"Deauth_Disassoc"`, `"Evil_Twin_RogueAP"`, `"KRACK_EAPOL"`, `"ARP_Injection_MITM"` | (Tùy chọn) Nhãn đa lớp chi tiết dùng để huấn luyện bộ phân loại nhóm tấn công; **không** đưa vào đầu vào dự đoán. |

### D. Đầu ra từ `predict_windows(features_df)`

| Tên cột đầu ra | Kiểu | Mô tả |
| :--- | :--- | :--- |
| `prediction` | `string` | `"Normal"` hoặc `"Anomalous"` theo ngưỡng xác suất tối ưu OOF. |
| `predicted_attack_type` | `string` | Nhóm tấn công cụ thể khi `prediction == "Anomalous"`, hoặc `"Normal"`. |
| `anomalous_probability` | `float64` | Xác suất bất thường ước tính trong `[0.0, 1.0]`. |
| `top_shap_factors` | `string` | Top 3 đặc trưng đóng góp mạnh nhất theo giá trị SHAP (`TreeExplainer`). |

---

## 2. Quy tắc xử lý giá trị thiếu và dữ liệu lỗi

1. **Khi trích xuất từ gói tin sang CSV:** Các trường hợp chia cho 0 hoặc cửa sổ có `< 2` gói RSSI / không có cặp gói cùng MAC phát được quy ước tường minh về `0.0` ngay tại bước trích xuất để không phát sinh `NaN`.
2. **Khi người dùng tải CSV lên ứng dụng:** Hệ thống **không tự động điền ngầm (silent imputation)** đối với ô trống, `NaN`, `Inf` hoặc chữ không phải số; cả giao diện Tab 2 và hàm `validate_feature_dataframe()` đều từ chối và báo rõ tên cột bị lỗi.

---

## 3. Ba tệp CSV mẫu phục vụ kiểm thử và demo giao diện Tab 2

- [`sample_valid_traffic.csv`](sample_valid_traffic.csv): 12 cửa sổ hợp lệ thuộc 2 phiên kiểm thử ẩn danh (`sim-check-normal-01`, `sim-check-attack-02`), đủ metadata + 9 đặc trưng + `label` + `attack_type`. *(Lưu ý: Tệp có tiền tố `sim-*` chỉ dùng kiểm thử giao diện, tách biệt hoàn toàn với tập huấn luyện/đánh giá).*
- [`sample_missing_columns.csv`](sample_missing_columns.csv): Tệp cố tình lược bỏ 2 cột `deauth_ratio` và `rssi_std_dbm` để kiểm thử thông báo lỗi thiếu cột trên Tab 2.
- [`test_heldout_sessions.csv`](test_heldout_sessions.csv): 1.232 cửa sổ thực tế từ **31 phiên Held-out Test độc lập** (bao phủ đủ 8 chiến dịch không dây AWID3 và 6 phiên PCAP SOHO, chưa từng xuất hiện trong tập Train), dùng để demo dự đoán thực tế và đối chiếu trường hợp dự đoán sai trên Tab 2 & Tab 4.
