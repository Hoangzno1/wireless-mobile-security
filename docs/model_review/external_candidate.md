# Mô hình thử nghiệm học thêm từ phiên ngoài

Chạy `python -m ml_pipeline.external_candidate` trong môi trường đã cài `requirements.txt` để tái tạo artifact và [bảng số liệu](external_candidate.json). Ứng dụng cho phép bật mô hình này trong Tab 2; mô hình v2 vẫn là mặc định.

Ứng viên dùng đúng cấu trúc Random Forest, chín đặc trưng và ngưỡng 0,50 của v2. Nó học từ 4.557 cửa sổ huấn luyện gốc và 3.268 cửa sổ của ba phiên WPA3 đã công bố trong `docs/wpa3_external/external_validation.csv`. Quy trình bỏ 54 cửa sổ có vectơ chín đặc trưng trùng bộ gốc. Bộ kiểm thử gốc 1.232 cửa sổ và hai phiên bổ sung `external_BF`, `external_DG` không được dùng để khớp mô hình hay chọn ngưỡng. Hai phiên bổ sung cũng được lọc để không trùng vectơ với dữ liệu huấn luyện.

| Tập đánh giá | Mô hình | Recall | Báo nhầm | Macro F1 |
|---|---|---:|---:|---:|
| 1.232 cửa sổ gốc giữ riêng | v2 | 75,55% | 1,02% | 86,68% |
| 1.232 cửa sổ gốc giữ riêng | ứng viên | 78,50% | 2,03% | 87,78% |
| 1.328 cửa sổ ở hai phiên bổ sung | v2 | 7,29% | 7,17% | 40,28% |
| 1.328 cửa sổ ở hai phiên bổ sung | ứng viên | 23,99% | 5,20% | 54,81% |

Ứng viên giúp giảm bỏ sót trên hai phiên bổ sung nhưng vẫn bỏ sót 469/617 cửa sổ bất thường. Các phiên bổ sung thuộc cùng kho hsngccu với hai phiên đã dùng khi huấn luyện, nên kết quả này chưa đo khả năng tổng quát sang nguồn và thiết bị mới. Các nhãn Downgrade và Beacon Flood cũng khác nhóm tấn công của bộ gốc. Để thay mô hình mặc định, cần thu thêm phiên có nhãn và chứng cứ đối chiếu từ nguồn độc lập, khóa tập kiểm thử đó trước khi thử điều chỉnh tiếp.

Ứng viên chỉ dự đoán nhị phân. Bộ phân loại nhóm tấn công của v2 không được tái sử dụng để gán tên loại tấn công cho cảnh báo của ứng viên.
