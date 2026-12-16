# Kiểm thử độc lập mô hình phát hiện bất thường WiFi

**Mô hình** `random_forest-awid3full-win1s-v2.0` · Đơn vị đánh giá là một giây lưu lượng có ít nhất một khung.

Trên ba phiên ngoài bộ dữ liệu ban đầu, mô hình phát hiện 434/1.708 cửa sổ bất thường ở ngưỡng mặc định và 549/1.708 ở ngưỡng 0,41. Hạ ngưỡng phát hiện thêm 115 cửa sổ và tạo thêm 35 cảnh báo nhầm. Cả hai cấu hình đều bỏ sót phần lớn các cửa sổ được gán nhãn bất thường trong kịch bản Downgrade.

## Kết quả trên các cửa sổ có đặc trưng mới

Từ 1.013.005 khung, thu được 3.322 cửa sổ. Loại 54 cửa sổ bình thường có cả 9 đặc trưng trùng với ít nhất một dòng trong bộ gốc 6.005 cửa sổ, trong đó 45 trùng tập huấn luyện. Còn 1.560 cửa sổ bình thường và 1.708 bất thường. Sự trùng hợp về đặc trưng không tự chứng minh hai gói tin giống nhau.

| Ngưỡng | TP | TN | FP | FN | Accuracy | Precision | Recall | Báo nhầm | Macro F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0,50 | 434 | 1.538 | 22 | 1.274 | 60,34% | 95,18% | 25,41% | 1,41% | 55,23% |
| 0,41 | 549 | 1.503 | 57 | 1.159 | 62,79% | 90,59% | 32,14% | 3,65% | 59,32% |

TP là số cửa sổ bất thường phát hiện đúng. TN là số cửa sổ bình thường được nhận diện đúng. FP là báo nhầm và FN là bỏ sót. Recall tính trên số cửa sổ bất thường. Tỷ lệ báo nhầm tính trên số cửa sổ bình thường. Các tỷ lệ gộp được tính từ tổng số đếm của ba phiên.

| Nguồn, nhãn | Số cửa sổ | Bất thường | Phát hiện ở 0,50 | Phát hiện ở 0,41 | Báo nhầm ở 0,50 / 0,41 |
|---|---:|---:|---:|---:|---:|
| hsngccu, Downgrade | 1.257 | 904 | 15 (1,66%) | 18 (1,99%) | 1 / 3 |
| hsngccu, Deauth | 1.093 | 433 | 62 (14,32%) | 160 (36,95%) | 17 / 32 |
| Mendeley, Deauth | 918 | 371 | 357 (96,23%) | 371 (100%) | 4 / 22 |

Mức 100% ở đây là Recall nhị phân trong đúng một phiên. Trong 371 cửa sổ được cảnh báo ở ngưỡng 0,41, bộ phân loại thứ hai gán đúng nhóm Deauth_Disassoc cho 353. Hai phiên Deauth gộp lại cho Recall 419/804 (52,11%) ở ngưỡng 0,50 và 531/804 (66,04%) ở ngưỡng 0,41.

## Diễn giải

- Tác giả đặt tên thư mục là KRACK_DG nhưng nhãn gói tin là Downgrade. Chỉ 10/904 cửa sổ bất thường có đặc trưng EAPOL khác 0. Không dùng tỷ lệ 1,99% làm kết quả nhận dạng KRACK thuần túy. Cột krack_predictions chỉ đếm số dự đoán KRACK_EAPOL trong các cửa sổ bất thường được cảnh báo.
- Với cùng một loại Deauth, tỷ lệ phát hiện khác nhau đáng kể giữa hai nguồn. Không thể suy rộng kết quả của một phiên sang mọi mạng. Cần xem xét phân bố đặc trưng, cách ghi nhận khung và quy tắc gán nhãn trước khi kết luận nguyên nhân.
- Số giây không phải số sự cố riêng biệt. Các cửa sổ liền nhau có thể thuộc cùng một sự kiện. Không đánh giá khả năng phát hiện mọi loại tấn công bằng ba phiên này.
- Nên giữ nguyên bộ thử, bổ sung phiên từ nhiều môi trường vào tập phát triển riêng và dành một nguồn mới để đánh giá sau lần chỉnh mô hình tiếp theo.

## Nguồn và đối chiếu

1. [hsngccu, The WPA3 Dataset](https://github.com/hsngccu/WPA3-dataset/tree/e07113327e2012a861f3e273e10ed9b02f0491f4), MIT. Dùng 85 CSV thuộc KRACK_DG và 62 CSV thuộc Deauth. Tổng cộng 290.399 khung. Ghép các phân mảnh theo thời gian trước khi chia cửa sổ. Dùng nhãn trong CSV.
2. [Halbouni, Ong và Leow, WPA3 Attacks Dataset v3](https://doi.org/10.17632/cxx5t5nw7z.3), CC BY 4.0. Dùng Deauth.csv và Deauth.pcap. Đã khớp 722.606 khung theo số thứ tự, loại, loại con và thời gian tương đối với sai lệch lớn nhất dưới 0,000001 giây. Lấy thời gian chính xác, địa chỉ phát và BSSID từ PCAP, dùng cho việc tính đặc trưng. Tệp kết quả chỉ ghi đặc trưng tổng hợp, thời gian, nhãn và dự đoán.
3. [Munna, KRACK and Kr00k Attacks Datasets v1](https://doi.org/10.17632/x29ggnwghy.1), CC BY 4.0. **Loại khỏi đánh giá độc lập.** Trong Krackcus2.csv, 1.438.488 khung qua bước kiểm tra dữ liệu và 479.496 dòng không đáp ứng điều kiện thời gian hoặc loại khung. Trong 630 cửa sổ đọc được, 628 trùng cả 5 đặc trưng quan sát được với bộ gốc. Bốn đầu vào thiếu gồm tỷ lệ EAPOL, tỷ lệ ARP, khoảng cách sequence trung bình và số BSSID. Không gộp kết quả thử điền thiếu vào bất kỳ bảng nào phía trên.

## Quy trình và tái lập

Cố định mô hình và hai ngưỡng trước khi xem kết quả. Dùng hàm gom khung của nhóm cho từng giây UTC, một khung mang nhãn bất thường là đủ để gán nhãn bất thường cho giây đó. Chỉ đưa 9 đặc trưng vào mô hình. Không huấn luyện lại, thay đổi trọng số hoặc chọn ngưỡng dựa trên kết quả ngoài.

Tại thư mục gốc dự án, khi có đủ ba tệp WPA3-dataset-main.zip, Deauth.csv và Deauth.pcap trong thư mục tải xuống, chạy lệnh sau trong môi trường Python của ứng dụng.

```powershell
python -m ml_pipeline.wpa3_eval "D:\downloads"
```

- [audit.json](audit.json) lưu số khung, độ phủ trường, mã phiên bản và SHA-256. Kiểm tra có mục WPA3_Deauth vì mã có thể chạy riêng hai phiên GitHub nếu thiếu cặp tệp Mendeley.
- [scores.csv](scores.csv) lưu các chỉ số. Lọc source = combined và scope = unseen để khớp bảng tổng hợp. Scope = all giữ cả 54 cửa sổ có đặc trưng trùng.
- [predictions.csv](predictions.csv) ghi kết quả từng giây. Lọc shared_original = False để xem phần không trùng.
- [external_validation.csv](external_validation.csv) chứa 3.322 cửa sổ có nhãn để nhập vào mục Kiểm chứng trên bộ dữ liệu khác của Tab 4. Tab này dùng ngưỡng mặc định. Chọn kết quả riêng trên 3.268 dòng mới khi đối chiếu với báo cáo.
