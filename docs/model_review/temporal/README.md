# Phát hiện bất thường với tối đa 5 giây lưu lượng

RF 5 giây (RF5s) phát hiện 49/90 cửa sổ KRACK/EAPOL nội bộ, cao hơn RF14 với 32/90. Trên bốn phiên WPA3 mới, RF5s báo nhầm 798/2.386 cửa sổ bình thường. Ứng dụng giữ v2 làm mặc định. RF5s chỉ dùng để đối chiếu dự đoán nhị phân.

## Xem và kiểm tra trên ứng dụng

1. Chạy `python -m streamlit run app.py`. Trong **AI Analyzer**, tải CSV một giây hoặc PCAP 802.11 rồi chọn **Phân tích lưu lượng**. Có thể dùng [CSV bốn phiên WPA3](wpa3_windows.csv) để đối chiếu. Mẫu nhỏ tích hợp sẵn chỉ có tối đa hai giây liên tiếp.
2. Bật **So sánh với Random Forest 5 giây**. Bảng hiển thị số giây đã quan sát, số giây có EAPOL, số giây có khung ngắt kết nối và dự đoán. Bộ lọc chỉ ảnh hưởng bảng hiển thị. CSV tải xuống giữ toàn bộ dòng theo thứ tự tệp gốc và hai ngưỡng. SHAP, nhóm tấn công và tư vấn vẫn thuộc v2.
3. Trong **Model Evaluation**, mở **So sánh v2, RF14 và RF 5 giây theo bộ dữ liệu**. Chọn từng tập để xem kết quả đã lưu. Mở **Kiểm chứng trên bộ dữ liệu khác** để nạp CSV có nhãn, nguồn và căn cứ gán nhãn. Bật so sánh ba mô hình để đo lại sau khi loại các dòng trùng bộ gốc.

## Cách tính

RF5s dùng 23 đặc trưng. Ngoài [14 đặc trưng của RF14](../README.md), mô hình tính trung bình tốc độ khung và năm số đếm, đếm số giây có EAPOL và ngắt kết nối, đồng thời kiểm tra có EAPOL ở giây hiện tại sau một giây có ngắt kết nối hay không. Đây là tổng hợp toàn phiên thu trong đoạn thời gian ngắn. Hai loại khung có thể thuộc các thiết bị khác nhau. Mô hình không tái dựng trạng thái bắt tay của từng thiết bị.

Mỗi dòng chỉ dùng chính nó và tối đa bốn giây liền trước. Mã phiên và thời gian ISO 8601 dùng để sắp xếp, sau đó trả kết quả theo thứ tự đầu vào. Mã phiên, thời điểm tuyệt đối, nguồn, nhãn và số giây đã thu không đi vào cây. Chuỗi bắt đầu lại khi đổi phiên hoặc mất một giây. Từ chối các cửa sổ chồng lấn trong cùng phiên. Không áp dụng cho Ethernet managed. Với PCAP 802.11, giao diện hiển thị riêng độ phủ RSSI, khung dữ liệu có cờ bảo vệ, khung xác thực với mã trạng thái khác 0, EAPOL và ARP. Giá trị 0 có thể do giới hạn quan sát.

Huấn luyện 250 cây, seed 42, trên 4.557 cửa sổ gốc. Chia chéo 5 phần theo phiên, loại các cửa sổ huấn luyện cùng chiến dịch cách tập xác thực dưới 10 giây trước khi tính ngữ cảnh. Chọn ngưỡng tăng Recall tối đa trong giới hạn báo nhầm 5% trên dự đoán chéo. Ngưỡng 0,35 đạt 4,96% báo nhầm ở bước này. Không dùng dữ liệu ngoài để huấn luyện hoặc chỉnh ngưỡng.

## Kết quả kiểm thử

Mỗi ô ghi **Recall / tỷ lệ báo nhầm**. Dùng ngưỡng 0,41 cho v2 và RF14 để khớp chế độ ưu tiên phát hiện trong bảng trước. Mặc định của v2 vẫn là 0,50. Các điểm số giữa mô hình chưa được hiệu chuẩn tương đương.

| Tập | Cửa sổ | v2 | RF14 | RF5s |
|---|---:|---:|---:|---:|
| Nội bộ | 1.232 | 80,84% / 2,71% | 86,92% / 2,03% | 90,50% / 3,90% |
| Ba phiên ngoài ban đầu | 3.268 | 32,14% / 3,65% | 53,92% / 5,00% | 49,36% / 4,74% |
| Hai phiên bổ sung | 1.328 | 12,48% / 11,25% | 20,10% / 7,17% | 14,10% / 2,53% |
| Bốn phiên WPA3 mới | 5.016 | 5,25% / 7,80% | 38,06% / 30,18% | 41,41% / 33,45% |

Trên tập nội bộ, RF5s bỏ sót 61 và báo nhầm 23, so với 84 và 12 của RF14. Khi đối chiếu riêng ở cùng ngưỡng 0,41, RF5s bỏ sót 64, báo nhầm 17 và phát hiện 46/90 cửa sổ KRACK/EAPOL. Đây là phép đối chiếu sau khi chốt mô hình. Tập nội bộ đã được xem nhiều lần và gồm các khối thời gian từ cùng chiến dịch. Chưa có phiên KRACK thuần độc lập mới để kiểm chứng.

Bốn phiên mới lấy từ [The WPA3 Dataset của hsngccu](https://github.com/hsngccu/WPA3-dataset/tree/e07113327e2012a861f3e273e10ed9b02f0491f4), cùng kho đã khảo sát. Chốt mô hình trước khi đo bốn phiên. Dùng nhãn công bố, gom theo giây UTC và gán nhãn bất thường nếu có ít nhất một khung bất thường. Từ 5.549 cửa sổ, loại 533 dòng trùng cả 9 đặc trưng với bộ gốc, các phiên ngoài trước đó hoặc phiên mới đã xét trước. Giữ nguyên tên nhãn gốc trong cột `reference_attack`. Dữ liệu này kiểm tra chiến dịch mới trong cùng kho, chưa xác nhận khả năng khái quát sang thiết bị hay nguồn mới.

RF5s chỉ phát hiện 1/936 cửa sổ bất thường của SAE_AF. Trong TSC, RF5s phát hiện 705/711 nhưng báo nhầm 216/476 cửa sổ bình thường. Mỗi số đếm là một giây quan sát. Các giây liên tiếp có thể thuộc cùng sự kiện. Nhãn Downgrade của KRACK_DG được tách khỏi KRACK/EAPOL.

## Tái lập

Tại thư mục dự án, chạy `python -m ml_pipeline.temporal_review` để tính lại bảng bằng mô hình và CSV đã lưu. Thêm `--train` để huấn luyện lại và thay riêng tệp RF5s. Thêm `--archive "D:\downloads\WPA3-dataset-main.zip"` để tạo lại bốn phiên từ kho gốc. Chạy `python -m unittest discover -s tests -p test_temporal.py` để kiểm tra.

[Kết quả từng phiên](scores.csv) · [Phát hiện theo nhóm](groups.csv) · [Mã băm và kết quả chéo](audit.json) · [Nguồn và độ phủ trường](wpa3_audit.json)
