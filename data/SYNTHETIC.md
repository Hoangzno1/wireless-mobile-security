# Dữ liệu mô phỏng cho Tab 2

Ứng dụng Python đọc `ai_engine/artifacts/synthetic.json`. Tệp này chứa hai cây quyết định CART và thông tin đánh giá. Mô hình cũ trong `ap_tree.json` cùng 39 mẫu được giữ lại để đối chiếu. Thống kê công khai và lịch sử SQLite không được gán nhãn tự động để train hai cây.

## Cách tạo lại

Từ thư mục gốc của dự án, dùng Node.js 18 trở lên nếu cần sinh lại dữ liệu. Lệnh đầu ghi đè hai CSV mô phỏng và JSON tương ứng. Lệnh sau dùng môi trường Python của dự án.

```powershell
node ml_pipeline/generate_synthetic.mjs
python -m pytest tests/test_synthetic.py
```

Khởi động lại Streamlit để nạp mô hình mới. Chạy lại với cùng mã và seed 24162036 sẽ tạo cùng dữ liệu. Muốn mở rộng tập cấu hình, bổ sung các tổ hợp và quy tắc có căn cứ trong bộ sinh, đồng bộ mã hóa với dữ liệu máy quét và cập nhật kiểm thử. Thay seed chỉ tác động đến chuỗi hành vi.

## Cấu hình

`data/datasets/ap_synthetic.csv` chứa 184 tổ hợp khác nhau. Bản synthetic-cart-2 bổ sung 30 tổ hợp WPA/WPA2 hỗn hợp. Bộ sinh xếp chúng vào nhóm High theo giả định bảo thủ vì còn cho phép WPA đời đầu. Đây là nhãn mô phỏng. Tập train gồm 72 High, 12 Medium và 12 Low. 40 dòng kiểm thử giữ riêng WEP, WPA/WPA2-Enterprise và các cấu hình WPA2 dùng GCMP hoặc GCMP-256. 48 dòng Review thiếu thông tin quyết định nhãn được loại khỏi cả hai tập.

Trong Tab 4, mở phần kiểm chứng cấu hình để tải mẫu CSV. Mỗi hàng có authentication, encryption, pmf_status, wps_status và risk. Dùng Unknown khi thiếu dữ liệu, dùng High, Medium hoặc Low cho nhãn đánh giá độc lập. Chỉ dùng tệp không có định danh. Ứng dụng không tự huấn luyện trên tệp kiểm chứng. Ứng dụng loại cấu hình trùng cả bốn trường với bất kỳ dòng mô phỏng nào, gộp dòng lặp và từ chối nhãn mâu thuẫn. Việc loại trùng không đảm bảo độc lập về nguồn thu thập. Khi chưa tải tệp, 39 mẫu cũ chỉ còn 2 cấu hình khác bộ mới, cả hai cùng nhóm High. Không dùng kết quả này để kết luận về hiệu quả trên dữ liệu thực.

Nhãn được tạo bằng quy tắc. Macro F1 bằng 1 trên tập kiểm tra chỉ thể hiện mức khớp với quy tắc trong mô phỏng. Cần thêm dữ liệu thực được đánh giá độc lập để ước lượng hiệu quả ngoài thực tế.

## Hành vi

`data/datasets/ap_sequences.csv` gồm 100 phiên, mỗi phiên có một dòng khởi đầu và 50 lượt chuyển. Mỗi lượt chuyển dùng độ chênh tín hiệu tuyệt đối, thay đổi kênh, thay đổi băng tần và thay đổi cấu hình. Cột profile luân phiên giữa hai trạng thái, chỉ mô phỏng một trường cấu hình thay đổi. Cột event ghi nhận việc bộ sinh chủ động tạo biến động, không phải nhãn tấn công.

80 phiên train theo bốn nhóm tín hiệu, kênh, cấu hình và băng tần. 20 phiên kiểm tra trộn các dạng biến động này. Trong 600 lượt nền, cây đánh dấu 40 lượt có biến động. Trong 400 lượt có can thiệp, cây bỏ qua 15 lượt. Cảnh báo từ lịch sử thật được xử lý độc lập.

Tab 2, Tab 3 và PDF chi tiết dùng cùng tối đa 60 lượt trước của nguồn đang chọn và lượt hiện tại. Ứng dụng dùng SQLite khi lượt quét có mã lưu hợp lệ. Nếu không, ứng dụng dùng bộ nhớ phiên. Lượt thiếu xác nhận làm gián đoạn so sánh. Điểm lịch sử chỉ có từ khi dữ liệu điểm được lưu, không suy đoán cho các bản ghi cũ.
