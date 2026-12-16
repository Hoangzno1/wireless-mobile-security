# Đánh giá lưu lượng WiFi và kịch bản demo

Áp dụng cho `random_forest-awid3full-win1s-v2.0` với 9 đặc trưng mỗi giây. Các chỉ số dưới đây chỉ áp dụng cho lưu lượng. Điểm bảo mật cấu hình AP được tính riêng.

## Kết quả trên 31 phiên kiểm thử

| Cấu hình | Ngưỡng | Phát hiện / 642 | Bỏ sót | Báo nhầm / 590 | Recall | Precision | Macro F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Mặc định | 0,50 | 485 | 157 | 6 | 75,55% | 98,78% | 86,68% |
| Ưu tiên phát hiện | 0,41 | 519 | 123 | 16 | 80,84% | 97,01% | 88,70% |
| Thử giới hạn 2,5% | 0,51 | 482 | 160 | 5 | 75,08% | 98,97% | 86,51% |

Hạ ngưỡng xuống 0,41 giúp phát hiện thêm 34 cửa sổ, đồng thời phát sinh thêm 10 cảnh báo nhầm. Tỷ lệ báo nhầm tăng từ 1,02% lên 2,71%. Đơn vị đếm là cửa sổ một giây. Nhiều cửa sổ có thể thuộc cùng một sự kiện.

Ngưỡng được chọn bằng dự đoán chéo trên 4.557 cửa sổ huấn luyện, chia 5 phần theo phiên. Mỗi lần huấn luyện loại các cửa sổ cùng chiến dịch cách phần xác thực dưới 10 giây. Mô hình dùng lại siêu tham số hiện tại. Trong các ngưỡng từ 0,01 đến 0,99 cách nhau 0,01, ưu tiên Recall cao nhất trong giới hạn báo nhầm, rồi ít báo nhầm hơn, rồi gần ngưỡng gốc hơn. Giới hạn 5% cho ngưỡng 0,41 với tỷ lệ báo nhầm chéo 4,81%. Mọi lần đánh giá trên 1.232 cửa sổ kiểm thử dùng cùng mô hình đã lưu.

Nhóm đã xem kết quả trên tập kiểm thử này nhiều lần. Có 26 cửa sổ trùng toàn bộ 9 giá trị với dữ liệu huấn luyện. Cần một tập mới trước khi kết luận hiệu quả triển khai thực tế.

## Phân loại theo nhóm ở ngưỡng 0,50

| Nhóm | Tổng | Bỏ sót | Đúng cả phát hiện và nhóm |
|---|---:|---:|---:|
| ARP_Injection_MITM | 107 | 16 | 91 |
| Deauth_Disassoc | 194 | 18 | 162 |
| Evil_Twin_RogueAP | 251 | 57 | 165 |
| KRACK_EAPOL | 90 | 66 | 17 |

Trong nhóm KRACK_EAPOL, 24/90 cửa sổ được phát hiện bất thường, 17/90 được gán đúng nhóm. Nên ưu tiên đối chiếu nhãn và bổ sung phiên độc lập cho nhóm này. Nhãn kịch bản chỉ là căn cứ đối chiếu.

## Demo và kiểm chứng

1. Chạy `python -m streamlit run app.py` từ thư mục dự án. Nếu thiếu thư viện, dùng `python -m pip install -r requirements.txt` trong cùng môi trường.
2. Trong WiFi Scanner, chọn mô phỏng hỗn hợp và chạy mô phỏng. Mở AI Analyzer để xem kết quả AP.
3. Trong AI Analyzer, chọn **Dùng mẫu CSV có sẵn**, bật **Ưu tiên phát hiện bất thường** và nhấn **Phân tích lưu lượng**. Kiểm tra ngưỡng 0,41 và 5/12 cửa sổ bất thường. Mẫu minh họa này không phải tập kiểm chứng độc lập.
4. Chọn một dòng để xem SHAP. Biểu đồ từng dòng quy đổi đóng góp sang log-odds, còn bảng kiểm tra ở Model Evaluation dùng điểm phần trăm xác suất. Đóng góp giải thích dự đoán và không xác nhận nguyên nhân sự cố.
5. Mở Security Advisor để đối chiếu tổng cửa sổ, ngưỡng trong báo cáo và tùy chọn xuất PDF.
6. Trong Model Evaluation, mở **Kiểm tra SHAP và khả năng phát hiện bất thường**. Chạy kiểm tra SHAP, sau đó so sánh hai ngưỡng ở giới hạn 5% và tải CSV. Thử nghiệm không ghi đè mô hình.
7. Trong **Kiểm chứng trên bộ dữ liệu khác**, tải mẫu CSV trống, dùng phiên thu mới có nhãn Normal và Anomalous do người kiểm chứng xác lập. Ghi nguồn trong `source_id` và căn cứ đối chiếu trong `label_reference`. Không dùng dự đoán của mô hình làm nhãn. Kiểm tra riêng kết quả sau khi loại các dòng trùng đặc trưng. Giữ nguyên ngưỡng trước khi xem kết quả.

Chạy kiểm thử bổ sung bằng `python -m unittest discover -s tests -p test_traffic_review.py`.
