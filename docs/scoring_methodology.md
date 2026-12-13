# Cách đọc điểm cấu hình WiFi

Điểm từ 0 đến 100 giúp nhóm ưu tiên kiểm tra cấu hình theo [bộ luật](../config/security_rules.py). Nhóm tự chọn trọng số và ngưỡng để phục vụ đồ án. Điểm này không thể hiện xác suất bị tấn công hay chứng nhận tuân thủ IEEE.

## Nguồn và điều kiện chấm điểm

Mỗi AP có bốn khóa trong `evidence` gồm `authentication`, `encryption`, `pmf_status` và `wps_status`. Giá trị `observed` lấy từ dữ liệu đầu vào thực, `simulated` lấy từ kịch bản, `inferred` do bộ luật suy luận và `unknown` khi chưa xác định. Nguồn cả lần quét nằm trong `scan_mode` dưới dạng `live_netsh` hoặc `simulation:<tên>`.

Thiếu một trong hai trường xác thực hoặc mã hóa thì AP nhận hạng N/A. Không tính AP đó vào trung bình, phân bố A–F, nhóm an toàn, nhóm rủi ro cao hoặc so sánh Evil Twin. Mã hóa `None` biểu thị giá trị đã biết là không mã hóa, khác với `Unknown`.

Khi chưa có PMF trực tiếp, quy tắc ước lượng Required cho WPA3, Capable cho WPA2/WPA3, Disabled cho Open, WEP hoặc WPA đời đầu. WPA2 riêng lẻ vẫn là Unknown. PMF cung cấp trực tiếp được ưu tiên. WPS không được suy luận. Điểm có thành phần suy luận hoặc chưa xác định chỉ dùng để tham khảo.

## Trọng số và cách cộng điểm

| Tiêu chí | Điểm theo giá trị | Lý do chọn trọng số |
|---|---|---|
| Xác thực (50) | WPA3 50, WPA2/WPA3 45, WPA2 Enterprise 44, Personal 40, WPA Enterprise 22, Personal 18, WEP 5, Open 0 | Chiếm một nửa vì quyết định cách kiểm soát truy cập. Nhóm ưu tiên thế hệ mới, giảm điểm chế độ tương thích và cộng nhẹ cho quản lý danh tính tập trung ở WPA/WPA2. |
| Mã hóa (30) | GCMP và GCMP-256 30, CCMP/AES 26, TKIP/CCMP 18, TKIP 10, WEP 2, None 0 | Phản ánh bảo vệ dữ liệu. Chế độ hỗn hợp vẫn cho phép thuật toán cũ nên nằm giữa hai mức đơn. |
| PMF (10) | Required 10, Capable 6, Unknown 4, Disabled 0 | Bảo vệ bổ sung cho khung quản lý. Hỗ trợ tùy chọn được ít điểm hơn bắt buộc. Mức 4 giữ dưới Capable khi thiếu bằng chứng. |
| WPS (10) | Disabled 10, Unknown 5, Enabled 0 | Đánh giá riêng cơ chế đăng ký thiết bị. Dùng điểm giữa khi chưa biết trạng thái. |

Ví dụ WPA2 Personal, CCMP, PMF và WPS chưa biết được 40 + 26 + 4 + 5 = **75 (B)**. Chín điểm tạm tính cần được đối chiếu với cấu hình AP. Hai AP có cùng điểm có thể có nguồn dữ liệu khác nhau.

## Cảnh báo nghi ngờ Evil Twin

So sánh các BSSID khác nhau cùng SSID hiện, đủ thông tin. Dùng AP có thứ bậc xác thực cao nhất làm mốc, nếu bằng nhau xét mã hóa. Các trường `legitimate_*` chỉ lưu mốc so sánh. AP có bậc xác thực thấp hơn hoặc cùng bậc nhưng mã hóa yếu hơn sẽ nhận cảnh báo. Tín hiệu cao hơn từ 20 điểm phần trăm chỉ là dấu hiệu phụ để ưu tiên xem xét chênh lệch lớn.

Mỗi AP nghi ngờ bị trừ một lần 40 điểm, tương đương trọng số WPA2 Personal, rồi giới hạn tối đa 25 để luôn vào nhóm cần xác minh trước. Điểm cuối không thấp hơn 0. Các mức phạt này là lựa chọn thận trọng của nhóm, chưa được hiệu chỉnh bằng thực nghiệm.

Ví dụ hai AP hợp lệ đang chuyển đổi từ WPA2 sang WPA3 có thể gây báo nhầm. Hãy xác minh cả hai BSSID và lịch thay đổi với quản trị viên. Hai AP cùng cấu hình chỉ khác cường độ tín hiệu sẽ không phát sinh cảnh báo theo luật này.

## Ngưỡng xếp hạng

| Hạng | Điểm | Cách diễn giải |
|---|---:|---|
| A | 85–100 | Vượt tổng tối đa 80 của hai tiêu chí chính, có thêm điểm bổ trợ. |
| B | 70–84 | Đạt mốc tham chiếu 40 + 30 của WPA2 Personal và GCMP. |
| C | 50–69 | Đạt ít nhất nửa thang điểm, cần rà soát các tiêu chí còn yếu. |
| D | 30–49 | Dưới nửa thang điểm, ưu tiên khắc phục. |
| F | 0–29 | Dưới trọng số tối đa của riêng mã hóa, hoặc chịu trần do cảnh báo. Ưu tiên xác minh ngay. |

Thống kê `safe_count` đếm A/B và `high_risk_count` đếm D/F. Các mốc chỉ phân nhóm điểm cộng dồn. Cần xem từng phát hiện trước khi kết luận.
