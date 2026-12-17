<div align="center">

<img src="https://cdn.jsdelivr.net/npm/lucide-static@0.468.0/icons/wifi.svg" width="84" alt="WiFi">

# 🛡️ Xây dựng công cụ AI phân tích và đánh giá mức độ an toàn mạng WiFi

**Đồ án môn An toàn mạng không dây và di động**

<img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white">
<img alt="Streamlit" src="https://img.shields.io/badge/Streamlit-D63B45?style=flat-square&logo=streamlit&logoColor=white">
<img alt="IEEE 802.11" src="https://img.shields.io/badge/IEEE-802.11-116C75?style=flat-square">
<img alt="Đang phát triển" src="https://img.shields.io/badge/Status-In_development-8657BA?style=flat-square">

[Thành viên](#team) · [Tính năng](#features) · [Chạy thử](#start) · [Nhiệm vụ](#tasks) · [Tích hợp](#integration) · [Lộ trình](#roadmap)

</div>

Ứng dụng giúp người dùng kiểm tra cấu hình điểm truy cập WiFi (AP), nhận diện dấu hiệu bất thường trong lưu lượng và chọn biện pháp khắc phục dựa trên kết quả phân tích.

> [!NOTE]
> **Có thể chạy trọn luồng 4 Tab ngoại tuyến (không cần API key):** Tab 1 quét WiFi trên Windows/macOS hoặc thử bốn kịch bản mô phỏng; Tab 2 tự phân tích từng AP từ Tab 1 và có thể phân tích thêm tệp lưu lượng; Tab 3 tổng hợp khuyến nghị & xuất báo cáo Markdown hoặc PDF; Tab 4 hiển thị số liệu so sánh mô hình và ma trận nhầm lẫn.

<a name="team"></a>

## 👥 1. Thành viên và phân công

| STT | Thành viên | MSSV | Phụ trách | Bàn giao đầu tiên |
|:---:|---|:---:|---|---|
| 1 | **Trần Phạm Đình Hoàng** | 24162036 | Quét WiFi, bộ luật, Tab 1 | Kết quả quét mẫu và kiểm thử dữ liệu thiếu |
| 2 | **Nguyễn Song Hoàng Phúc** | 24162096 | Dữ liệu, huấn luyện, đánh giá mô hình | CSV mẫu, mô tả cột và cách chia tập |
| 3 | **Nguyễn Đình Thanh Sơn** | 24162108 | Tích hợp Streamlit, tư vấn, báo cáo | Khung ứng dụng đọc được kết quả mẫu của hai phần |

<a name="features"></a>

## ✨ 2. Tính năng chính

| Phân hệ | Chức năng | Trạng thái |
|---|---|---|
| 📡 **Tab 1 · Live WiFi Scanner** | Quét AP, chấm điểm 0–100, cảnh báo nghi ngờ Evil Twin | 🟢 Đã có bản chạy thử |
| 📊 **Tab 2 · AI Analyzer** | Xếp mức rủi ro cấu hình từng AP và phân loại lưu lượng từ CSV hoặc PCAP | 🟢 Đã tích hợp predictor |
| 💬 **Tab 3 · Security Advisor** | Giải thích phát hiện, đề xuất khắc phục và xuất báo cáo Markdown hoặc PDF | 🟢 Đã có bản chạy thử |
| 📈 **Tab 4 · Model Evaluation** | So sánh mô hình, xem ma trận nhầm lẫn và đối chiếu từng phiên | 🟢 Đã có số liệu đánh giá |

**Thử nghiệm phân tích theo thời gian.** Sau khi phân tích CSV hoặc PCAP 802.11 trong **AI Analyzer**, bật **So sánh với Random Forest 5 giây**. Trong **Model Evaluation**, mở **So sánh v2, RF14 và RF 5 giây theo bộ dữ liệu** để xem cả kết quả nội bộ và các phiên WPA3. [Xem phương pháp, giới hạn và hướng dẫn tái lập](docs/model_review/temporal/README.md).

**Mô hình thử nghiệm học thêm từ dữ liệu ngoài.** Tab 2 cho phép bật ứng viên đã học thêm từ ba phiên ngoài. Trên hai phiên bổ sung, recall tăng từ 7,29% lên 23,99% nhưng còn bỏ sót nhiều và chưa được kiểm chứng trên nguồn độc lập mới. [Xem cách tái tạo, phép chia dữ liệu và giới hạn](docs/model_review/external_candidate.md).

### Mục tiêu bản demo đầu tiên

| Câu hỏi cần trả lời | Phương pháp | Kết quả cần hiển thị |
|---|---|---|
| Cấu hình AP có điểm yếu nào? | Chấm điểm theo luật | Điểm, lý do, dữ liệu còn thiếu và cảnh báo cần xác minh |
| Lưu lượng được cung cấp có bất thường không? | Mô hình học máy phân loại từng cửa sổ thời gian trong CSV | Nhãn `Normal` hoặc `Anomalous`, thời gian và số mẫu mỗi loại |
| Người dùng cần làm gì tiếp theo? | Tổng hợp phát hiện theo quy tắc cục bộ | Khuyến nghị theo mức ưu tiên và báo cáo Markdown |

Bản demo chạy ngoại tuyến không cần API key. Kết quả quét và tệp lưu lượng là hai nguồn độc lập. Chỉ liên hệ chúng khi đã xác minh cùng AP và thời gian.

### Từ lần quét đến đánh giá từng AP

Chạy Tab 1 rồi mở **AI Analyzer**. Tab 2 đọc kết quả mới nhất trong phiên Streamlit và tự dự đoán cho từng BSSID, kể cả khi hai AP cùng SSID. Không cần bật lịch sử, xuất tệp hoặc bấm thêm nút. Đổi chế độ, đổi kịch bản hoặc quét lỗi sẽ bỏ kết quả AP cũ. Tệp lưu lượng đang phân tích được giữ riêng. Tab 3 đưa kết quả cấu hình vào báo cáo và Tab 4 trình bày đánh giá của từng mô hình.

Cây quyết định thử nghiệm học từ 39 cấu hình mô phỏng do người xây dựng gán nhãn trong `data/datasets/ap_reference.csv`. Các mức Cao, Trung bình và Thấp minh họa mức ưu tiên kiểm tra. Những ví dụ có xác thực cũ hoặc mã hóa yếu thường mang nhãn Cao. Các cấu hình hiện đại thiếu xác nhận về PMF hay WPS có thể cùng được xếp Trung bình. Các nhãn này chưa được xác minh độc lập. Không suy ra xác suất bị tấn công từ nhãn hoặc điểm Macro F1.

Mô hình nhận bốn trường đã chuẩn hóa gồm xác thực, mã hóa, PMF và WPS. Bỏ qua giá trị suy luận, không dùng tên, địa chỉ, điểm theo luật hay phán đoán Evil Twin. Thiếu xác thực hoặc mã hóa thì hiển thị Chưa đủ dữ liệu. Tên và địa chỉ chỉ dùng để hiển thị, phân biệt AP. Tệp CSV/PCAP ở phần dưới Tab 2 vẫn dùng mô hình lưu lượng riêng.

Chạy `python -m ml_pipeline.train_ap` tại thư mục gốc để tái tạo `ai_engine/artifacts/ap_tree.json`. Mỗi lượt kiểm thử giữ lại một cấu hình và huấn luyện trên 38 cấu hình khác. Mô hình cuối học trên toàn bộ 39 cấu hình. Macro F1 chỉ đo mức khớp với nhãn mô phỏng. Tham khảo về chế độ bảo mật: [Apple](https://support.apple.com/en-ca/102766) và [FTC](https://consumer.ftc.gov/articles/how-secure-your-home-wi-fi-network). Hai tài liệu này không cung cấp nhãn huấn luyện.

### Phân tích từng AP theo ba lớp

Tab 2 dùng mô hình cấu hình mới và đối chiếu hai lượt quét liên tiếp với các kịch bản mô phỏng. Phần đánh giá 39 mẫu bên dưới là mốc so sánh của mô hình cũ. Xem [dữ liệu và cách huấn luyện lại](data/SYNTHETIC.md).

**Dữ liệu công khai**. Tab 2 đối chiếu xác thực và mã hóa với [bảng thống kê AP](data/datasets/ap_public_counts.csv). Tab 4 kiểm tra phạm vi áp dụng của cây quyết định trên từng nguồn. Có 22 tổ hợp chuẩn hóa từ ba mẫu lịch sử với tổng số đếm 31.388 AP. Đây là số liệu tổng hợp, không phải 31.388 nhãn huấn luyện. Xem [nguồn và giới hạn](data/AP_PUBLIC.md).

1. **Cấu hình**. Cây quyết định vẫn dựa trên 39 mẫu mô phỏng. Nếu PMF hoặc WPS chưa được xác minh, ứng dụng thử các giá trị đã biết. Khi kết quả không đồng nhất, bảng hiển thị “Chưa đủ dữ liệu” cùng các mức có thể xảy ra. Chỉ số của cây gốc trong Tab 4 không đánh giá bước này.
2. **Hành vi**. Dữ liệu bổ sung là tập quan sát theo thời gian, không gán nhãn tấn công. Bật lưu ở Tab 1 để dùng SQLite. Khi tắt lưu, bộ nhớ tạm chỉ dùng trong phiên. Mỗi nguồn quét được tách riêng. Lịch sử cũ thiếu tín hiệu vẫn có thể cho biết tần suất xuất hiện và thay đổi cấu hình. Phép so sánh dùng mã băm BSSID để phân biệt các AP cùng tên.
3. **Giải thích**. Chọn một AP ở Tab 2 để xem tín hiệu, số lần ghi nhận, thay đổi cấu hình và các nguy cơ có điều kiện. Gợi ý được tạo cục bộ bằng quy tắc. Không có dữ liệu về mật khẩu, chứng chỉ máy khách hay lưu lượng trực tiếp để kết luận mạng bị tấn công. Xem các gợi ý trong báo cáo Tab 3.

Mỗi lần quét mới bổ sung tỷ lệ tín hiệu, kênh, băng tần, chuẩn WiFi và nguồn bằng chứng cho mỗi AP. Isolation Forest sử dụng các cặp đo liên tiếp từ tối đa 60 lần quét trước, loại các lần có cảnh báo làm mới. Mỗi mẫu gồm chênh lệch tuyệt đối của tín hiệu, chỉ báo đổi kênh, chỉ báo đổi băng tần và số trường bảo mật đã xác minh bị thay đổi. Cần ít nhất 20 cặp đo có biến thiên trong nguồn, 5 cặp trước của AP và dữ liệu liên tiếp ở lần gần nhất. Di chuyển máy, thay đổi vùng phủ sóng hay bảo trì đều có thể làm thay đổi kết quả.

Tham khảo phòng vệ gồm [Cisco về PMF](https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-lan-wlan/212576-configure-802-11w-management-frame-prote.html), [CERT/CC về WPS PIN](https://www.kb.cert.org/vuls/id/723755), [FTC về WiFi công cộng và HTTPS](https://consumer.ftc.gov/articles/are-public-wi-fi-networks-safe-what-you-need-know).

### Phân tích và kiểm chứng AI

- **Tab 1** so sánh tổng AP với trung vị của 5–20 lần lưu trước cùng nguồn. Đánh dấu nếu lệch hơn cả 3 AP và 3 × 1,4826 × MAD (trung vị độ lệch tuyệt đối). Thống kê này chịu ảnh hưởng của vị trí và dữ liệu cũ.
- **Tab 2** chọn dòng theo thứ tự gốc trong tệp. Mặc định chọn dòng có xác suất bất thường cao nhất. Đóng góp từng đặc trưng được tính chính xác bằng **SHAP (`TreeExplainer`)** đối với mô hình cây (hoặc hệ số hồi quy đối với mô hình tuyến tính) và quy chiếu cộng tính sang thang log-odds.
- **Tab 3** dùng đặc trưng đóng góp dương mạnh nhất tại dòng ưu tiên để chọn gợi ý kiểm tra cục bộ. Gợi ý cũng xuất hiện trong PDF và Markdown. Không gửi lưu lượng ra API. Tệp Ethernet không có gợi ý chuyên biệt cho WiFi.
- **Tab 4** hiển thị số cửa sổ có đặc trưng trùng giữa các tập, kết quả trên phần còn lại, điểm Macro F1 phân loại 4 nhóm tấn công và ma trận nhóm kịch bản thử nghiệm. Chạy `python -m ml_pipeline.scenarios` để tái tạo mô hình phụ.

#### Bổ sung dữ liệu có nhãn

Tải mẫu CSV trống trong Tab 4, mục **Kiểm chứng trên bộ dữ liệu khác**. Dùng cửa sổ 1 giây và 9 đặc trưng theo `ai_engine/feature_schema.py`. Ghi nguồn ẩn danh vào `source_id`, căn cứ đối chiếu độc lập (ví dụ mã nhật ký và mốc thời gian) vào `label_reference`. Cần cả hai nhãn Normal và Anomalous, mã phiên mới và thời điểm hợp lệ. Công cụ không xác thực được nội dung chứng cứ hay quyền sử dụng dữ liệu.

Giữ riêng các phiên dùng để kiểm chứng. Với **các phiên khác dành cho huấn luyện**, đặt tệp đã rà soát trong `data/private_labels/` và chạy `python -m ml_pipeline.extend data/private_labels/reviewed.csv`. Kết quả nằm trong `data/private_candidates/` gồm dữ liệu ghép, nguồn, mô hình ứng viên và chỉ số. Hai thư mục này được Git bỏ qua. Sáu phiên kiểm thử gốc được giữ riêng. Không có bước tự thay mô hình chính.

### Chạy thử từ đầu đến cuối

1. Trong **WiFi Scanner**, chọn kịch bản thiếu dữ liệu. Khi đổi kịch bản hoặc chuyển sang quét trực tiếp, kết quả cũ sẽ được xóa. Nếu chưa đủ dữ liệu, báo cáo không tính điểm cho AP.
2. Trong **AI Analyzer**, kiểm tra số AP và mức rủi ro. Để thử thêm phần lưu lượng, tải `data/samples/sample_valid_traffic.csv`, nhấn **Phân tích lưu lượng** và kiểm tra 12 cửa sổ. Thử `sample_missing_columns.csv` để kiểm tra thông báo lỗi. Có thể dùng trực tiếp PCAP, PCAPNG, CAP hoặc WCAP được phép phân tích, tối đa 64 MB mỗi tệp (bóc tách đồng thời cả cửa sổ 1 giây lẫn bảng cấu hình bảo mật tầng 2 RSN / `802.11w PMF` / WPS từ khung Beacon). Ứng dụng đọc trong bộ nhớ và không ghi tệp bắt gói lên đĩa. Kết quả Ethernet chỉ để tham khảo vì thiếu trường vô tuyến 802.11.
3. Trong **Security Advisor**, kiểm tra nguồn dữ liệu và tải báo cáo. Mặc định ẩn SSID, BSSID, tên tệp và mã phiên. Thời điểm vẫn được giữ lại. PDF thống kê toàn bộ tệp và liệt kê tối đa 100 cửa sổ đầu tiên. Markdown liệt kê tất cả.
4. Trong **Model Evaluation**, bật đối chiếu từng phiên để chạy mô hình hiện tại trên `data/samples/test_heldout_sessions.csv` (1.232 cửa sổ thuộc 31 phiên Held-out Test độc lập). Mô hình Random Forest đạt `Precision = 98,78%`, `Recall = 75,55%`, `Macro F1 = 86,68%` và tỷ lệ báo động giả `FAR = 1,02%` (`6 / 590` cửa sổ Normal).

**Lịch sử cục bộ** mặc định tắt. Khi bật, SQLite giữ 100 lần quét gần nhất trong `data/scan_history.sqlite3` trên máy chạy ứng dụng, dùng chung giữa các phiên. Tên WiFi (SSID) được lưu và hiển thị cho người dùng chung máy chủ. BSSID được thay bằng mã băm có khóa để phân biệt các AP trùng tên. Bản ghi cũ thiếu SSID hiển thị “Chưa lưu SSID” hoặc tên tham khảo từ lần khác nếu chỉ có một tên đã biết cho cùng BSSID trong nguồn này. Cột Hạ cấp ghi “Không” khi chưa ghi nhận dấu hiệu giảm mức bảo mật, kể cả khi thiếu dữ liệu so sánh. Ứng dụng so sánh xác thực, mã hóa, PMF và WPS của cùng AP giữa hai lần lưu liên tiếp cùng nguồn. Thay đổi có thể do thiếu dữ liệu. Tắt tùy chọn để dừng ghi, dữ liệu đã lưu vẫn còn. Chỉ bật trên máy tin cậy.

Mở **Lịch sử quét WiFi trực tiếp** hoặc **Lịch sử mô phỏng** để xem bảng và biểu đồ, kể cả khi đã tắt ghi. Mỗi dòng so với lần lưu liền trước cùng nguồn. Dấu — ở dòng cũ nhất cho biết chưa có mốc đối chiếu. AP mới và AP không còn thấy được tính theo BSSID đã băm. Đổi cấu hình chỉ tính các AP có mặt ở cả hai lần. Chênh lệch là hiệu hai tổng AP. Chọn hai mốc để xem chi tiết và dấu hiệu giảm mức bảo mật theo bộ luật của ứng dụng. Xóa lịch sử cần xác nhận và chỉ áp dụng cho nguồn đang xem trên máy chủ.

<a name="start"></a>

## 🚀 3. Cài đặt và chạy thử

### Cài đặt và khởi chạy

Mở PowerShell tại thư mục gốc của dự án. Đã kiểm thử với Python 3.13. Dùng phiên bản này để tạo môi trường riêng. Chạy hai lệnh đầu trong lần cài đặt đầu tiên.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Chọn **Mô phỏng (Demo)** để chạy kịch bản, hoặc **Quét thực tế** để app tự nhận dạng Windows/macOS và chọn bộ quét tương ứng. Xem bảng điểm từng AP và mở phần chi tiết để kiểm tra lý do chấm điểm. Chế độ quét thực tế cần card WiFi và quyền truy cập phù hợp. Chỉ sử dụng trên mạng được phép đánh giá.

### Quét WiFi trực tiếp trên macOS

Trên macOS với Python 3.13 hoặc 3.14, mở Terminal ở thư mục dự án và chạy:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py
```

Trong Tab 1, chọn **Quét thực tế** và nhấn **Quét WiFi ngay**; app tự nhận dạng macOS. Lần đầu, ứng dụng tạo một helper macOS nhỏ tại `.build/WMSWiFiScanner.app` bằng Swift và có thể hiện hộp thoại xin quyền vị trí. Cấp **Location Services** cho **WMS WiFi Scanner** tại **System Settings → Privacy & Security → Location Services**. Quyền này thuộc app quét riêng, không cần cấp cho ChatGPT hoặc Terminal. Máy cần Xcode Command Line Tools (`xcode-select --install`) để tạo helper; có thể tạo trước bằng `./scripts/build_macos_helper.sh`. Sau khi cấp quyền, quét lại. Helper ghi kết quả vào tệp tạm cục bộ và xóa sau khi ứng dụng đọc; không gửi danh sách mạng đi nơi khác.

Nếu không tạo được helper, ứng dụng thử quét trực tiếp bằng PyObjC. Trường hợp macOS che toàn bộ BSSID, lượt quét thất bại với hướng dẫn quyền vị trí thay vì ghi dữ liệu rỗng thành dữ liệu thật.

CoreWLAN cung cấp tín hiệu, kênh và loại xác thực. Mã hóa, PMF và WPS chỉ được xác nhận khi macOS cung cấp Information Elements của AP. Trường thiếu dữ liệu hiển thị **Chưa xác minh**, có thể làm AP chưa đủ điều kiện xếp hạng. Tính năng này quét cấu hình AP; phân tích lưu lượng ở Tab 2 vẫn cần tệp PCAP/CSV được thu thập hợp pháp bằng công cụ riêng.

### Kiểm tra quét trực tiếp trên Windows

Chạy ứng dụng trên máy Windows có card WiFi. Trong Tab 1, chọn **Quét thực tế** rồi nhấn nút quét; app tự nhận dạng Windows. Ứng dụng yêu cầu Windows làm mới danh sách qua `WlanScan`, chờ thông báo tối đa 10 giây rồi đọc kết quả bằng `netsh`. Nếu Windows từ chối hoặc không xác nhận, kiểm tra cảnh báo trước khi sử dụng kết quả. Thời điểm đọc danh sách có thể khác thời điểm Windows cập nhật dữ liệu.

Tùy chọn **Tự động quét mỗi 60 giây** mặc định tắt và cần Streamlit có `st.fragment`. Khi bật, bộ đếm chờ 60 giây trước lần quét đầu. Muốn quét ngay, nhấn **Quét WiFi ngay**. Sau mỗi lần quét tự động hoặc thủ công, kể cả lần thất bại, bộ đếm bắt đầu lại từ 60 giây. Chuyển tab trong dashboard không làm quét sớm. Tắt tùy chọn để hủy lịch. Cảnh báo hết hạn được thay bằng thông báo thành công khi Windows xác nhận lần quét sau. Độ đầy đủ dữ liệu tính theo số tiêu chí quan sát trực tiếp trên tổng số 4 tiêu chí. Một SSID có thể xuất hiện trên nhiều dòng với BSSID khác nhau.

Chạy kiểm thử ngoại tuyến bằng `python -m unittest discover -s tests -p "test_windows_refresh.py" -v`.

### Kiểm tra bốn kịch bản mô phỏng

Nếu chưa cài giao diện, có thể chạy riêng bốn kịch bản bằng Python từ thư mục gốc.

```powershell
@"
from core.wifi_scanner import SIMULATED_SCENARIOS, load_simulated_networks
from core.security_scorer import evaluate_networks

for key in SIMULATED_SCENARIOS:
    result = evaluate_networks(load_simulated_networks(key))
    print(key, result["summary"])
"@ | python -
```

| Kịch bản | Số AP | Điểm trung bình | Cảnh báo nghi ngờ Evil Twin |
|---|---:|---:|---:|
| `mixed_campus` | 6 | 45,5 | 1 |
| `evil_twin_attack` | 4 | 45,5 | 2 |
| `secure_enterprise` | 3 | 95,7 | 0 |
| `missing_data` | 1 | — | 0 |

Đây là kết quả tham chiếu của bộ luật hiện tại trên dữ liệu mô phỏng. Khi thay đổi trọng số, hãy giải thích chênh lệch trong pull request. Bảng này không đo độ chính xác của mô hình học máy.

<a name="tasks"></a>

## 📋 4. Nhiệm vụ từng thành viên

### 📡 Hoàng — Đánh giá cấu hình WiFi

- [x] Xây dựng [bộ luật](config/security_rules.py), [bộ quét](core/wifi_scanner.py), [bộ chấm điểm](core/security_scorer.py) và [Tab 1](ui/tab_live_scanner.py).
- [x] Khi thiếu xác thực hoặc mã hóa, bỏ qua việc chấm điểm. Trả về “Chưa đủ dữ liệu” và loại các AP chưa thể xếp hạng khỏi thống kê AP an toàn.
- [x] Phân biệt giá trị quan sát được, suy luận và chưa xác định cho từng tiêu chí. Ghi rõ nguồn mô phỏng ở cấp lần quét. Hiện PMF có thể được suy luận từ chuẩn xác thực, còn WPS có thể chưa xác định.
- [x] Ghi căn cứ của từng trọng số, mức phạt và ngưỡng xếp hạng vào `docs/scoring_methodology.md`. Thang điểm 0–100 do nhóm thiết kế.
- [x] Viết kiểm thử cho dữ liệu rỗng, thiếu trường, hai AP hợp lệ cùng SSID và các kịch bản mô phỏng. Cảnh báo nghi ngờ Evil Twin cần nêu lý do và yêu cầu xác minh.

**Bàn giao TV1** · [Quy tắc chấm điểm](docs/scoring_methodology.md) · [Kiểm thử](tests/test_tv1.py)

Chạy `python -m unittest discover -s tests -v` tại thư mục gốc. Trên Tab 1, chọn **Thiếu dữ liệu bảo mật** để kiểm tra trạng thái chưa xếp hạng.

Khi tích hợp, đọc nguồn từng tiêu chí trong `scored_networks[i].evidence`. AP hạng `N/A` có `score` và `base_score` bằng `null` khi xuất JSON. Dùng `summary.rated_count` và `summary.unrated_count` để hiển thị số lượng. Nếu không AP nào được xếp hạng, `summary.average_score` cũng bằng `null`.

### 🧠 Phúc — Phân tích lưu lượng bằng học máy

- [x] Khảo sát và trích xuất trọn bộ **369/369 phân mảnh không dây của AWID3 Official** (254 cột, 8 chiến dịch WLAN = `18.243.490` khung 802.11 thực tế) kết hợp **18 phiên PCAP 802.11 SOHO giấy phép mở** (`GPL-2.0` / `MIT`), tổng hợp thành **6.005 cửa sổ 1 giây** thuộc **111 phiên thu thập**. Ghi đầy đủ nguồn, bản quyền, phân bố nhãn và quy trình kiểm toán nhãn vào [`data/README.md`](data/README.md).
- [x] Xây dựng bộ bóc tách trực tiếp `.pcap` / `.pcapng` / `.cap` / `.wcap` ([`core/pcap_extractor.py`](core/pcap_extractor.py)) hỗ trợ cả 802.11 Monitor Mode (kèm giải mã byte-level RSN IE / `802.11w PMF` / WPS) và Ethernet Managed Mode, đồng nhất 9 đặc trưng trong [`ai_engine/feature_schema.py`](ai_engine/feature_schema.py). Bàn giao CSV mẫu ([`data/samples/sample_valid_traffic.csv`](data/samples/sample_valid_traffic.csv), [`data/samples/test_heldout_sessions.csv`](data/samples/test_heldout_sessions.csv)), CSV thiếu cột ([`data/samples/sample_missing_columns.csv`](data/samples/sample_missing_columns.csv)) và đặc tả [`data/samples/SCHEMA_HANDOVER.md`](data/samples/SCHEMA_HANDOVER.md).
- [x] Chia tập chống rò rỉ nghiêm ngặt theo phiên kèm vùng cách ly thời gian **Purged Embargo 10 giây** (`80` phiên Train = `4.557` cửa sổ / `31` phiên Held-out Test = `1.232` cửa sổ, lọc bỏ `216` cửa sổ giáp ranh) trước khi học `StandardScaler` và tinh chỉnh siêu tham số 5-fold `StratifiedGroupKFold`.
- [x] So sánh Logistic Regression, Decision Tree và Random Forest trong [`ml_pipeline/train_model.py`](ml_pipeline/train_model.py); huấn luyện kèm bộ phân loại chi tiết 4 nhóm tấn công (`Deauth_Disassoc`, `Evil_Twin_RogueAP`, `KRACK_EAPOL`, `ARP_Injection_MITM`, `Macro F1 = 88,25%`) và xuất trọn bộ số liệu kiểm toán vào [`ai_engine/evaluation.json`](ai_engine/evaluation.json).
- [x] Bàn giao [`ai_engine/predictor.py`](ai_engine/predictor.py) tích hợp giải thích **SHAP (`TreeExplainer`)**, artifact mô hình [`ai_engine/artifacts/traffic_model.joblib`](ai_engine/artifacts/traffic_model.joblib), bộ kiểm thử [`tests/test_tv2.py`](tests/test_tv2.py) và lệnh tái lập thí nghiệm (`python ml_pipeline/train_model.py`).

**Bàn giao TV2** · [Đặc tả dữ liệu](data/README.md) · [Hợp đồng CSV](data/samples/SCHEMA_HANDOVER.md) · [Kiểm thử](tests/test_tv2.py)

Chạy `python ml_pipeline/train_model.py` để tái lập huấn luyện mô hình & số liệu đánh giá; chạy `python -m core.pcap_extractor <file.pcap> -o data/samples/custom_windows.csv --inspect-aps` để bóc tách trực tiếp từ tệp bắt gói `.pcap`/`.pcapng`/`.wcap`.

### 🖥️ Sơn — Tích hợp ứng dụng và báo cáo

- [x] Tạo `app.py`, `requirements.txt` và ghép Tab 1 qua `render_live_scanner_tab()`.
- [x] Tab 2 nhận CSV, kiểm tra schema/giá trị, xem trước dữ liệu và hiển thị dự đoán theo thời gian qua adapter `ai_engine.predictor.predict_windows()`. Báo lỗi khi thiếu mô hình, tệp rỗng hoặc sai định dạng.
- [x] Tab 3 tổng hợp phát hiện, giải thích căn cứ và xuất báo cáo Markdown hoặc PDF; vẫn xuất được kết quả quét khi chưa có dữ liệu lưu lượng.
- [x] Tab 4 hiển thị số liệu, phiên bản mô hình, tập đánh giá và ma trận nhầm lẫn khi có payload đánh giá.
- [x] Xóa kết quả cũ khi đổi CSV, CSV không hợp lệ hoặc dự đoán thất bại.
- [ ] Chạy kiểm tra cài đặt từ môi trường Python trống và kiểm tra thủ công toàn bộ luồng trên máy khác.

**Ghi chú bàn giao:** TV1 và TV2 đã bàn giao đủ code, dữ liệu mẫu, mô hình và số liệu đánh giá cho 4 Tab. Cần một thành viên khác chạy xác minh cài đặt từ môi trường Python mới trên máy khác trước khi chốt bảo vệ.

<a name="integration"></a>

## 🔗 5. Quy ước dữ liệu khi tích hợp

### Kết quả quét đã có

Tab 1 lưu vào `st.session_state["wifi_scan_result"]`. Các tab khác đọc bằng `st.session_state.get("wifi_scan_result")` để xử lý được trường hợp người dùng chưa quét.

| Trường | Nội dung |
|---|---|
| `scan_mode` | `live_netsh`, `live_corewlan` hoặc `simulation:<tên_kịch_bản>` |
| `scanned_at` | Thời điểm quét theo định dạng `YYYY-MM-DD HH:MM:SS` |
| `scored_networks` | Danh sách từ điển chứa kết quả từng AP |
| `evil_twin_alerts` | Danh sách cảnh báo cần xác minh |
| `summary` | Tổng số AP, điểm trung bình, số cảnh báo và phân bố hạng |

### Đầu vào và đầu ra học máy đề xuất

Phúc và Sơn chốt định dạng trước khi viết phần xử lý CSV. Mỗi dòng dự kiến đại diện cho một cửa sổ 1 giây trong một phiên. Giữ `session_id` và `window_start` để đối chiếu kết quả. Trường `label` chỉ dùng khi huấn luyện và đánh giá. Không đưa ba trường này vào đặc trưng dự đoán.

Chín đặc trưng dự kiến gồm `packet_rate`, `deauth_ratio`, `beacon_ratio`, `eapol_ratio`, `arp_ratio`, `retry_ratio`, `rssi_std_dbm`, `seq_num_gap_avg` và `unique_bssid_count`. Chỉ giữ các đặc trưng tính được nhất quán khi huấn luyện và khi chạy ứng dụng. Thống nhất kiểu dữ liệu, đơn vị, mẫu số của từng tỷ lệ và cách xử lý giá trị thiếu trong `ai_engine/feature_schema.py`.

Ví dụ minh họa cho `st.session_state["traffic_result"]` sau khi dự đoán thành công.

```json
{
  "source": "demo.csv",
  "model_version": "example-v1",
  "windows": [
    {"session_id": "demo-01", "window_start": "2026-01-01T09:00:00Z", "prediction": "Normal"},
    {"session_id": "demo-01", "window_start": "2026-01-01T09:00:01Z", "prediction": "Anomalous"}
  ]
}
```

Nếu thay đổi tên trường hoặc kiểu dữ liệu, cập nhật ví dụ, tệp mẫu và kiểm thử tích hợp trong cùng pull request.

<a name="roadmap"></a>

## 🗓️ 6. Lộ trình đề xuất trong bốn tuần

| Tuần | Mốc chung | Điều kiện chuyển bước |
|---|---|---|
| 1 | Chốt dữ liệu và ghép khung ứng dụng | Tab 1 chạy được, Tab 2 đọc được CSV mẫu và báo đúng lỗi thiếu cột |
| 2 | Huấn luyện và đánh giá | Có kết quả so sánh mô hình, kiểm tra tách phiên và chạy dự đoán trên tệp mới |
| 3 | Tích hợp và xuất báo cáo | Chạy trọn luồng ngoại tuyến, phân biệt rõ dữ liệu quét và dữ liệu tải lên |
| 4 | Kiểm thử chéo và chuẩn bị bảo vệ | Một thành viên khác cài lại từ đầu, chạy demo và tái lập kết quả theo tài liệu |

<a name="workflow"></a>

## 🌿 7. Quy trình làm việc với Git

1. Mỗi người phát triển trên nhánh riêng. Hoàng tiếp tục nhánh hiện tại. Phúc và Sơn có thể dùng `feature/member2-wids` và `feature/member3-dashboard`.
2. Mở pull request vào `main` theo từng phần nhỏ. Ghi rõ thay đổi, cách chạy thử, kết quả mong đợi và thay đổi định dạng dữ liệu nếu có.
3. Một thành viên khác chạy thử trước khi gộp. Ưu tiên gộp Tab 1 và mẫu dữ liệu sớm để các phần còn lại có thể tích hợp.
4. Cập nhật ô công việc, lệnh cài đặt và hướng dẫn chạy ngay khi phần tương ứng được gộp.

**Bảo vệ dữ liệu.** Chỉ dùng dữ liệu được phép xử lý. Không commit API key, tệp bắt gói thô hoặc thông tin nhận diện mạng thật. Ẩn danh dữ liệu mẫu trước khi chia sẻ. Nếu bổ sung Gemini, mặc định giữ dữ liệu cục bộ và cho người dùng xem nội dung đã ẩn danh trước khi gửi.

<a name="review"></a>

## 🎓 8. Kiểm tra trước khi bảo vệ

- [ ] Cài được trên máy mới theo README và chạy được khi không có API key.
- [ ] Demo được một mạng thiếu thông tin và giải thích vì sao chưa thể kết luận an toàn.
- [ ] Chỉ ra căn cứ của một cảnh báo nghi ngờ Evil Twin và một trường hợp có thể báo nhầm.
- [ ] Phân tích CSV bằng mô hình đã huấn luyện, giải thích một dự đoán sai trên tập kiểm thử.
- [ ] Xuất báo cáo có nguồn dữ liệu, thời điểm, phiên bản mô hình nếu có, giới hạn và khuyến nghị.
- [ ] Bổ sung đủ MSSV, rà soát dữ liệu nhạy cảm và kiểm tra lại các lệnh trên nhánh `main`.
