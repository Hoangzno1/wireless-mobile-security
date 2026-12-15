"""Conditional defensive guidance. No attack is inferred from a scan alone."""
from ai_engine.ap_model import inputs


def risk_notes(ap):
    (auth, cipher, pmf, wps), _ = inputs(ap)
    notes = []

    def add(name, condition, action, uncertain=False):
        notes.append({"name": name, "condition": condition, "action": action,
                      "basis": "Cần xác minh" if uncertain else "Có dấu hiệu cấu hình"})

    if cipher == "None":
        add("Nghe lén lưu lượng chưa mã hóa",
            "Liên kết WiFi không mã hóa. Nội dung được HTTPS bảo vệ vẫn có lớp mã hóa riêng.",
            "Ưu tiên mạng có mã hóa và kiểm tra HTTPS.")
    if auth == "WEP" or cipher == "WEP":
        add("Lộ khóa và truy cập trái phép", "WEP đã lỗi thời.",
            "Thay WEP bằng WPA2 với AES hoặc WPA3 nếu thiết bị hỗ trợ.")
    if auth in ("WPA-Personal", "WPA-Enterprise") or cipher in ("TKIP", "TKIP/CCMP"):
        add("Can thiệp lưu lượng trên kết nối cũ",
            "Có hỗ trợ WPA đời đầu hoặc TKIP. Chưa biết chế độ thực tế của từng máy khách.",
            "Kiểm tra thiết bị cũ và ưu tiên cấu hình WPA2/AES hoặc WPA3.")
    if auth in ("WPA2-Personal", "WPA-Personal", "WPA2/WPA3"):
        add("Dò mật khẩu WiFi", "Có thể liên quan nếu dùng mật khẩu chia sẻ yếu. "
            "Bản quét không đo được độ mạnh mật khẩu.",
            "Dùng mật khẩu dài, riêng biệt và ưu tiên WPA3 khi phù hợp.", True)
    if auth in ("WPA2-Enterprise", "WPA3-Enterprise", "WPA-Enterprise"):
        add("Giả mạo máy chủ xác thực",
            "Rủi ro phụ thuộc vào phương thức EAP và việc máy khách kiểm tra chứng chỉ.",
            "Đối chiếu tên máy chủ và chứng chỉ với cấu hình của đơn vị.", True)
    if ap.get("is_evil_twin_suspect"):
        add("Giả mạo điểm truy cập (Evil Twin)",
            "Tab 1 ghi nhận AP cùng tên có cấu hình khác nhau. Hệ thống nhiều AP hợp lệ cũng có thể như vậy.",
            "Xác minh thông tin AP với quản trị viên trước khi kết nối.", True)
    if pmf != "Required":
        condition = {"Disabled": "PMF được ghi nhận là tắt.",
                     "Capable": "PMF là tùy chọn. Chưa biết máy khách có sử dụng hay không."}
        add("Giả mạo khung ngắt kết nối",
            condition.get(pmf, "Chưa xác minh PMF. Chỉ liên quan nếu kết nối thiếu bảo vệ khung quản lý."),
            "Đối chiếu PMF trên AP và máy khách. Ưu tiên Required nếu tương thích.", pmf != "Disabled")
    if wps != "Disabled":
        add("Dò mã PIN WPS",
            ("WPS được bật. Chưa xác định có cho phép PIN hay không." if wps == "Enabled"
             else "Chưa có dữ liệu WPS. Cần kiểm tra xem chế độ PIN có được bật hay không."),
            "Tắt WPS nếu không cần và kiểm tra bản cập nhật thiết bị.", True)
    return notes


def describe(ap, prediction, behavior):
    (auth, cipher, _, _), _ = inputs(ap)
    parts = [f"Xác thực {auth}, mã hóa {cipher}. Có dữ liệu cho {prediction['coverage']}/4 trường."]
    if prediction["risk"] == "Chưa đủ dữ liệu":
        parts.append("Chưa thể chốt mức rủi ro cấu hình.")
    else:
        parts.append(f"Mức rủi ro cấu hình thử nghiệm: {prediction['risk']}.")
    if behavior["status"] == "Chưa xác nhận quét":
        parts.append("Windows chưa xác nhận quét mới. Tạm bỏ qua so sánh hành vi.")
        return " ".join(parts)
    if behavior["valid"]:
        parts.append(f"Đã thấy AP trong {behavior['seen']}/{behavior['valid']} lần quét trước có dữ liệu.")
    else:
        parts.append("Chưa có lần quét trước để đối chiếu.")
    if behavior["delta"] is not None:
        parts.append(f"Tín hiệu lệch {behavior['delta']:+g} điểm phần trăm so với trung vị trước đó.")
    if behavior["channel"]:
        parts.append("Kênh thay đổi " + behavior["channel"] + ".")
    if behavior["changes"]:
        parts.append("Thay đổi đã quan sát: " + ", ".join(behavior["changes"]) + ".")
    if behavior["flag"]:
        parts.append("Mẫu biến động khác thường. Kiểm tra việc di chuyển máy, nhiễu và lịch bảo trì.")
    elif behavior["status"] == "Chưa đủ lịch sử":
        parts.append("Chưa đủ mẫu để đánh giá bằng Isolation Forest.")
    return " ".join(parts)
