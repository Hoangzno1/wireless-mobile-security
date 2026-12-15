# Cấu hình AP quan sát công khai

Tệp `datasets/ap_public_counts.csv` lưu 22 tổ hợp cấu hình đã chuẩn hóa. Mỗi ô đếm biểu thị số AP trong từng nguồn. Không nhân bản một dòng theo số lượng để huấn luyện hay kiểm thử. Không cộng số lượt quan sát vào số AP.

## Nguồn và phạm vi

- [D. Dobrilovic và cộng sự, Acta Polytechnica Hungarica 13(6), 2016, Bảng 1 và 5](https://epa.oszk.hu/02400/02461/00068/pdf/EPA02461_acta_polytechnica_hungarica_2016_06_067-086.pdf). Dùng số lượng của 25 kiểu phổ biến trong Bảng 1, hai cột 2015/2016, sau đó gộp theo xác thực, mã hóa và cờ WPS. Tại Budapest có 13.818 AP thuộc các kiểu này trong tổng khảo sát 14.287 AP. Tại Belgrade có 17.197 trong 18.070 AP. Mẫu số trong giao diện chỉ gồm phần đã nhập. Không dùng cột 2013/2014 vì khác kỳ đo.
- [Bản ghi định dạng WiGLE công bố trên GitHub, ngày 27/10/2017](https://github.com/neorus616/OOP/blob/master/OOPNew/TestCSVFilesForAssigment1/WigleWifi_20171027164505.csv). Lọc Type=WIFI được 811 lượt, 374 BSSID phân biệt. Loại một bản ghi IBSS vì đây là mạng ngang hàng. 810 lượt còn lại ứng với 373 BSSID. Đếm mỗi BSSID một lần trong wigle_2017. Cột wigle_observations lưu tổng lượt và không phải số mẫu huấn luyện. Không lưu hay phân phối tệp gốc, SSID, MAC, tọa độ hoặc thời điểm của thiết bị. Không xác minh được giấy phép tái phân phối tệp gốc.

## Quy tắc chuẩn hóa

- PSK tương ứng Personal, EAP tương ứng Enterprise. Giữ WPA/WPA2 riêng khi thấy cả hai. TKIP và CCMP cùng xuất hiện được ghi là TKIP/CCMP. CCMP đơn lẻ được chuẩn hóa thành CCMP/AES. Bỏ cờ preauth và SEC80 khi nhóm.
- ESS đơn thuần hoặc WPS và ESS được xếp Open/None theo quy ước của Bảng 1. Cờ WPS rõ ràng được ghi Enabled, chỉ biểu thị quảng bá hỗ trợ WPS, không xác nhận PIN. Các trường hợp còn lại, kể cả WPS-AUTH đơn lẻ, được ghi Unknown. PMF luôn Unknown.
- Giao diện chỉ so sánh cặp xác thực và mã hóa. Các tổ hợp không xuất hiện, đặc biệt WPA3, nằm ngoài phạm vi tham chiếu. Không có nhãn rủi ro, không có kết luận tấn công, không đại diện môi trường Việt Nam hiện nay. Không coi mức phổ biến là mức an toàn.
- Dữ liệu này độc lập với ap_reference.csv (39 ví dụ gán nhãn thủ công). Mỗi bộ giữ mục đích và nguồn riêng. Không dùng bộ đếm tổng hợp để học hành vi của từng thiết bị.
