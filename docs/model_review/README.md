# Đánh giá 9 đặc trưng và mô hình RF14

Phần tiếp theo [đánh giá RF 5 giây](temporal/README.md) bổ sung ngữ cảnh theo phiên, kiểm tra bốn phiên WPA3 khác và đối chiếu ba mô hình.

RF14 cải thiện rõ nhất ở phiên Deauth có lưu lượng thấp. Với ngưỡng 0,41, trên ba phiên ngoài ban đầu, RF14 phát hiện thêm 376 cửa sổ bất thường v2 bỏ qua nhưng mất 4 cửa sổ từng phát hiện đúng. Mức tăng ròng là 372, đổi lại có thêm 21 báo nhầm. Kết quả KRACK/EAPOL nội bộ vẫn thấp. Giữ v2 làm mặc định, dùng RF14 để so sánh trong AI Analyzer.

## Cách dùng và giới hạn

Trong **AI Analyzer**, tải PCAP 802.11 hoặc CSV đúng cấu trúc một giây, chọn ngưỡng rồi bấm **Phân tích lưu lượng**. Bật **So sánh với Random Forest 14 đặc trưng (thử nghiệm)**. Có thể lọc các dòng khác nhau và tải toàn bộ so sánh. RF14 dự đoán nhị phân. SHAP, phân nhóm tấn công và tư vấn hiện mô tả v2. Không dùng RF14 với chế độ Ethernet managed.

Một CSV tải trên mạng có thể ghi mỗi dòng là một khung hoặc một luồng. Cần ánh xạ trường, kiểm tra đơn vị và gom về cửa sổ một giây trước khi dùng. Đổi tên cột hay điền 0 mọi trường thiếu có thể làm sai nghĩa. Mô hình không nhận tên bộ dữ liệu, nhãn, mã phiên hay thời gian làm đầu vào. Cùng định dạng vẫn có thể khác hẳn về tải, thiết bị thu và thông tin quan sát được.

## Vì sao v2 bỏ sót

- Trung vị lưu lượng bất thường khi huấn luyện là 4.024 khung/giây. Với ba phiên ngoài, các trung vị lần lượt là 46 ở Deauth của hsngccu, 453 ở Deauth của Mendeley và 25 ở Downgrade. Đảo thứ tự cột tốc độ làm Macro F1 nội bộ giảm 14,68 điểm, còn bên ngoài hầu như không giúp phân biệt. Đây là dấu hiệu mô hình dựa vào mức tải đặc trưng của môi trường cũ.
- Ở ngưỡng 0,41, các cửa sổ Deauth bị bỏ sót của hsngccu có trung vị 9 khung Deauth/Disassoc ước tính, so với 20 ở nhóm phát hiện đúng và 236 trên phiên Mendeley. Có tín hiệu ngắt kết nối trong cả 433 cửa sổ bất thường của hsngccu. V2 chỉ cảnh báo 160 cửa sổ.
- Trong 904 cửa sổ bất thường của thư mục KRACK_DG, nhãn công bố là **Downgrade**. Chỉ 10 cửa sổ có EAPOL và 23 có Deauth/Disassoc. 886 trong 1.159 trường hợp bỏ sót của v2 thuộc phiên này. Một giây được gắn nhãn nếu có ít nhất một khung bất thường. Chín số tổng hợp không lưu thứ tự trao đổi hoặc thay đổi cơ chế bảo mật qua nhiều giây. Không thể dùng phiên này để kết luận về KRACK thuần.
- Cả ba phiên ngoài có ARP bằng 0 ở toàn bộ cửa sổ. Giá trị đó có thể do không quan sát được ARP. Mô hình không thể phân biệt thiếu dữ liệu với không phát sinh ARP chỉ từ cột này.

## Đánh giá từng đầu vào của v2

Số liệu là mức **giảm Macro F1 theo điểm phần trăm** khi xáo trộn riêng một cột 5 lần tại ngưỡng 0,41. Tập ngoài được xáo trộn trong từng phiên, tập nội bộ xáo trộn chung. Hai phép đo có phạm vi khác nhau. Giá trị âm nghĩa là điểm trung bình tăng khi xáo trộn. Cột có tương quan có thể thay thế nhau, nên số liệu này không xác lập nguyên nhân hay chứng minh cần xóa cột.

| Đặc trưng | Nội bộ | Ba phiên ngoài | Nhận xét và hướng xử lý |
|---|---:|---:|---|
| packet_rate | 14,68 | −0,40 | Tải thay đổi mạnh. Giữ làm mẫu số để ước tính số khung. |
| deauth_ratio | 19,26 | 18,60 | Tín hiệu mạnh ở cả hai tập. Bổ sung số khung ngắt kết nối. |
| beacon_ratio | 20,43 | 3,57 | Tỷ lệ biến động theo lưu lượng nền. Bổ sung số Beacon. |
| eapol_ratio | 0,53 | −0,09 | Thưa, thiếu trình tự bắt tay. Số khung vẫn chưa đủ để nhận biết bất thường nhiều bước. |
| arp_ratio | 10,06 | 0,00 | Có ích nội bộ, không biến thiên bên ngoài. Cần phân biệt khả năng quan sát ARP khi thu thập mới. |
| retry_ratio | 0,72 | 1,03 | Có thể chịu ảnh hưởng chất lượng kết nối. Giữ và bổ sung số lần truyền lại. |
| rssi_std_dbm | 4,54 | −2,16 | Nhạy với thiết bị và vị trí thu. Cần thử bỏ cột trên nhiều môi trường trước khi quyết định. |
| seq_num_gap_avg | 0,66 | 1,35 | Có ích hạn chế. Có thể bị ảnh hưởng bởi mất khung khi thu. |
| unique_bssid_count | 3,42 | 0,18 | Trung vị ngoài chỉ 1. Số lượng BSSID phản ánh bối cảnh môi trường. |

## Thiết kế và kết quả

RF14 giữ nguyên 9 cột, thêm 5 số đếm ước tính bằng cách làm tròn tích của tổng khung/giây và từng tỷ lệ Deauth/Disassoc, Beacon, EAPOL, ARP, Retry. Ví dụ 10% trong 100 khung và 10% trong 1.000 khung tương ứng 10 và 100 khung. Những cột này biểu diễn lại thông tin sẵn có, giúp cây phân loại đặt ngưỡng theo số lượng. Chỉ áp dụng khi mẫu số là tổng khung trong một giây.

Dùng 4.557 cửa sổ huấn luyện theo cách chia phiên của dự án. Không dùng dữ liệu ngoài để khớp cây. Tập nội bộ có 1.232 cửa sổ. Ba phiên ngoài dùng 3.268 cửa sổ sau khi loại 54 dòng có 9 giá trị trùng bộ gốc. Kiểm tra lại v2 khớp điểm dự đoán đã lưu. Vì đã xem kết quả trên ba phiên này khi lựa chọn phương án, nên coi chúng là dữ liệu so sánh phát triển.

| Tập | Mô hình | Ngưỡng | Đúng / bất thường | Bỏ sót | Báo nhầm / bình thường | Recall | Tỷ lệ báo nhầm | Macro F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Nội bộ | v2 | 0,50 | 485/642 | 157 | 6/590 | 75,55% | 1,02% | 86,68% |
| Nội bộ | RF14 | 0,50 | 553/642 | 89 | 8/590 | 86,14% | 1,36% | 92,12% |
| Nội bộ | v2 | 0,41 | 519/642 | 123 | 16/590 | 80,84% | 2,71% | 88,70% |
| Nội bộ | RF14 | 0,41 | 558/642 | 84 | 12/590 | 86,92% | 2,03% | 92,21% |
| Ba phiên ngoài | v2 | 0,50 | 434/1.708 | 1.274 | 22/1.560 | 25,41% | 1,41% | 55,23% |
| Ba phiên ngoài | RF14 | 0,50 | 818/1.708 | 890 | 49/1.560 | 47,89% | 3,14% | 69,91% |
| Ba phiên ngoài | v2 | 0,41 | 549/1.708 | 1.159 | 57/1.560 | 32,14% | 3,65% | 59,32% |
| Ba phiên ngoài | RF14 | 0,41 | 921/1.708 | 787 | 78/1.560 | 53,92% | 5,00% | 72,73% |

Đối chứng với cùng 250 cây Random Forest và seed 42, RF9 chỉ đạt recall 31,73% trên ba phiên ngoài ở ngưỡng 0,41. RF14 đạt 53,92%. ExtraTrees dùng 14 đặc trưng đạt 46,49% với tỷ lệ báo nhầm 3,85%. RF14 được chọn thử vì ưu tiên giảm bỏ sót. Điểm số giữa các mô hình chưa được hiệu chuẩn tương đương.

### Phân tích theo nhãn ở ngưỡng 0,41

| Nguồn | Nhãn | v2 | RF14 |
|---|---|---:|---:|
| Nội bộ | Deauth/Disassoc | 182/194 | 193/194 |
| Nội bộ | Evil Twin/Rogue AP | 214/251 | 242/251 |
| Nội bộ | KRACK/EAPOL | 32/90 | 32/90 |
| Nội bộ | ARP Injection/MITM | 91/107 | 91/107 |
| hsngccu | Deauth | 160/433 | 372/433 |
| Mendeley | Deauth | 371/371 | 371/371 |
| hsngccu, KRACK_DG | Downgrade | 18/904 | 178/904 |

Số đếm là phát hiện **bất thường** trên các cửa sổ thuộc nhóm, không đo việc gọi đúng tên loại tấn công. Với KRACK/EAPOL nội bộ, RF14 tìm thêm 6 nhưng bỏ mất 6. Ở ngưỡng 0,50, số phát hiện tăng từ 24 lên 27 trong 90.

### Hai phiên bổ sung sau khi cố định RF14

Hai phiên khác từ cùng kho hsngccu, chưa dùng để chọn RF14. Loại 76 dòng DG và 18 dòng BF trùng vectơ đặc trưng với bộ gốc hoặc các phiên đã xét trước đó. Đây là kiểm tra trên phiên mới trong cùng kho. Cần thêm nguồn và thiết bị độc lập trước khi triển khai mặc định.

| Phiên | Ngưỡng | Recall v2 → RF14 | Số báo nhầm v2 → RF14 |
|---|---:|---:|---:|
| Beacon Flood | 0,50 | 37/324 → 71/324 | 27 → 10 trên 238 |
| Beacon Flood | 0,41 | 65/324 → 98/324 | 47 → 24 trên 238 |
| Downgrade | 0,50 | 8/293 → 21/293 | 24 → 15 trên 473 |
| Downgrade | 0,41 | 12/293 → 26/293 | 33 → 27 trên 473 |

Ưu tiên tiếp theo là thu các phiên có nhãn KRACK và bắt tay bình thường, lưu ngữ cảnh nhiều giây, trạng thái xác thực và khả năng quan sát từng trường. Tách theo phiên, thiết bị và nguồn. Chọn ngưỡng trên tập xác thực theo ngân sách báo nhầm, rồi đo một lần trên nguồn chưa sử dụng. Các cửa sổ liền nhau có tương quan, không nên xem mỗi giây là một cuộc tấn công độc lập.

## Tái lập

Từ thư mục gốc dự án, dùng môi trường Python của ứng dụng. Lệnh đầu huấn luyện lại và ghi đè tệp RF14 thử nghiệm. Tệp v2 giữ nguyên. Lệnh cuối cần đường dẫn ZIP đã tải.

```powershell
python -m ml_pipeline.generalization
python -m ml_pipeline.check_rf14
python -m ml_pipeline.extra_campaigns "D:\downloads\WPA3-dataset-main.zip"
```

- [Nguồn, cách chuẩn hóa và loại mẫu trùng](../wpa3_external/README.md) và [dữ liệu công bố của hsngccu](https://github.com/hsngccu/WPA3-dataset).
- [Độ nhạy](permutation.csv), [phân bố](feature_profiles.csv), [40 tổ hợp đánh giá](experiments.csv) và [thay đổi từng nhóm](attack_groups.csv).
- [Dự đoán nội bộ](internal_paired.csv), [dự đoán ngoài](external_paired.csv), [hai phiên mới](additional_scores.csv) và [mã băm mô hình cùng nhãn gốc](additional_audit.json).
