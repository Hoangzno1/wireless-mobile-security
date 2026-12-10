"""Bộ luật đánh giá cấu hình bảo mật chuẩn IEEE 802.11.

Định nghĩa thang điểm 0–100 (xếp hạng A–F) dựa trên 4 nhóm tiêu chí:
1. Chuẩn xác thực (Authentication): tối đa 50 điểm
2. Thuật toán mã hóa (Encryption / Cipher): tối đa 30 điểm
3. Bảo vệ khung quản lý 802.11w (PMF): tối đa 10 điểm
4. Trạng thái WPS (Wi-Fi Protected Setup): tối đa 10 điểm
"""

from __future__ import annotations

from typing import Dict, List, Tuple

# ---------------------------------------------------------------------------
# 1. Điểm chuẩn xác thực (Authentication) — Tối đa 50 điểm
# ---------------------------------------------------------------------------
AUTH_SCORES: Dict[str, int] = {
    "WPA3-Enterprise": 50,
    "WPA3-Personal": 50,
    "WPA3": 50,
    "WPA2/WPA3": 45,
    "WPA2-Enterprise": 44,
    "WPA2-Personal": 40,
    "WPA2": 40,
    "WPA-Enterprise": 22,
    "WPA-Personal": 18,
    "WPA": 18,
    "WEP": 5,
    "Open": 0,
    "Unknown": 10,
}

# Thứ bậc độ mạnh chuẩn xác thực (dùng để phát hiện hạ cấp bảo mật trong Evil Twin)
AUTH_STRENGTH_RANK: Dict[str, int] = {
    "Open": 0,
    "WEP": 1,
    "WPA": 2,
    "WPA-Personal": 2,
    "WPA-Enterprise": 2,
    "WPA2": 3,
    "WPA2-Personal": 3,
    "WPA2-Enterprise": 4,
    "WPA2/WPA3": 5,
    "WPA3": 6,
    "WPA3-Personal": 6,
    "WPA3-Enterprise": 7,
    "Unknown": -1,
}

# ---------------------------------------------------------------------------
# 2. Điểm thuật toán mã hóa (Encryption / Cipher) — Tối đa 30 điểm
# ---------------------------------------------------------------------------
ENCRYPTION_SCORES: Dict[str, int] = {
    "GCMP-256": 30,
    "GCMP": 30,
    "CCMP/AES": 26,
    "CCMP": 26,
    "AES": 26,
    "TKIP/CCMP": 18,
    "TKIP": 10,
    "WEP": 2,
    "None": 0,
    "Unknown": 8,
}

ENCRYPTION_STRENGTH_RANK: Dict[str, int] = {
    "None": 0,
    "WEP": 1,
    "TKIP": 2,
    "TKIP/CCMP": 3,
    "AES": 4,
    "CCMP": 4,
    "CCMP/AES": 4,
    "GCMP": 5,
    "GCMP-256": 6,
    "Unknown": -1,
}

# ---------------------------------------------------------------------------
# 3. Điểm 802.11w PMF (Protected Management Frames) — Tối đa 10 điểm
# ---------------------------------------------------------------------------
PMF_SCORES: Dict[str, int] = {
    "Required": 10,   # Chống tấn công Deauth/Disassoc hiệu quả nhất
    "Capable": 6,     # Hỗ trợ tùy chọn, vẫn có nguy cơ bị hạ cấp với client cũ
    "Unknown": 4,     # Không trích xuất được trực tiếp từ netsh
    "Disabled": 0,    # Dễ bị tấn công Deauthentication Flood
}

# ---------------------------------------------------------------------------
# 4. Điểm trạng thái WPS (Wi-Fi Protected Setup) — Tối đa 10 điểm
# ---------------------------------------------------------------------------
WPS_SCORES: Dict[str, int] = {
    "Disabled": 10,   # An toàn: không bị khai thác Pixie Dust / brute-force PIN
    "Unknown": 5,     # Không rõ trạng thái từ netsh
    "Enabled": 0,     # Rủi ro: dễ bị tấn công dò mã PIN WPS (Reaver/Bully)
}

# ---------------------------------------------------------------------------
# 5. Quy tắc xếp hạng A–F và mức độ rủi ro
# ---------------------------------------------------------------------------
# Mỗi phần tử: (ngưỡng_tối_thiểu, xếp_hạng, mức_rủi_ro, nhãn_tiếng_việt, màu_hiển_thị)
GRADE_THRESHOLDS: List[Tuple[int, str, str, str, str]] = [
    (85, "A", "Low", "An toàn cao", "#16a34a"),
    (70, "B", "Low-Medium", "An toàn", "#22c55e"),
    (50, "C", "Medium", "Trung bình", "#eab308"),
    (30, "D", "High", "Rủi ro cao", "#f97316"),
    (0, "F", "Critical", "Nguy hiểm", "#dc2626"),
]

# Mức trừ điểm khi AP bị nghi ngờ là Evil Twin / Rogue AP
EVIL_TWIN_PENALTY: int = 40

# Ngưỡng chênh lệch tín hiệu (%) đáng ngờ giữa AP giả mạo và AP hợp lệ (dấu hiệu phụ)
EVIL_TWIN_SIGNAL_DIFF_THRESHOLD: int = 20

# ---------------------------------------------------------------------------
# 6. Khuyến nghị bảo mật chuẩn theo từng lỗ hổng
# ---------------------------------------------------------------------------
SECURITY_RECOMMENDATIONS: Dict[str, str] = {
    "OPEN_NETWORK": (
        "Mạng không mã hóa (Open): Không truyền dữ liệu nhạy cảm, sử dụng VPN nếu bắt buộc kết nối, "
        "và nâng cấp cấu hình Router lên WPA2-AES hoặc WPA3."
    ),
    "WEP_DEPRECATED": (
        "Chuẩn WEP đã bị phá vỡ hoàn toàn trong vài phút: Tắt ngay WEP và chuyển sang WPA2-Personal (CCMP/AES) "
        "hoặc WPA3-Personal."
    ),
    "WPA_LEGACY": (
        "Chuẩn WPA đời cũ có nhiều lỗ hổng: Nâng cấp lên WPA2-Personal (AES) hoặc WPA3."
    ),
    "TKIP_WEAK": (
        "Thuật toán mã hóa TKIP yếu và không còn an toàn: Chuyển cipher sang CCMP (AES) hoặc GCMP."
    ),
    "PMF_DISABLED": (
        "Cơ chế 802.11w PMF đang tắt: Bật PMF (Capable hoặc Required) trên Access Point để chống tấn công "
        "Deauthentication / Disassociation Flood."
    ),
    "WPS_ENABLED": (
        "WPS đang bật: Tắt WPS trong trang quản trị Router để tránh tấn công dò mã PIN (Pixie Dust / Brute-force)."
    ),
    "EVIL_TWIN_SUSPECTED": (
        "Cảnh báo Evil Twin: Phát hiện AP trùng tên SSID nhưng hạ cấp bảo mật. Tuyệt đối không kết nối, "
        "kiểm tra địa chỉ MAC (BSSID) hợp lệ với quản trị mạng và bật 802.11w PMF / WPA3."
    ),
}


# ---------------------------------------------------------------------------
# 7. Các hàm chuẩn hóa thông số từ đầu ra netsh hoặc dữ liệu mô phỏng
# ---------------------------------------------------------------------------
def normalize_auth(raw_auth: str | None) -> str:
    """Chuẩn hóa chuỗi xác thực về khóa chuẩn trong AUTH_SCORES."""
    if not raw_auth:
        return "Unknown"
    val = raw_auth.strip().upper()

    if "OPEN" in val or val in {"NONE", "MỞ"}:
        return "Open"
    if "WEP" in val:
        return "WEP"
    if "WPA3" in val and "WPA2" in val:
        return "WPA2/WPA3"
    if "WPA3" in val:
        if "ENTERPRISE" in val or "802.1X" in val:
            return "WPA3-Enterprise"
        return "WPA3-Personal"
    if "WPA2" in val:
        if "ENTERPRISE" in val or "802.1X" in val:
            return "WPA2-Enterprise"
        return "WPA2-Personal"
    if "WPA" in val:
        if "ENTERPRISE" in val or "802.1X" in val:
            return "WPA-Enterprise"
        return "WPA-Personal"
    return "Unknown"


def normalize_encryption(raw_enc: str | None) -> str:
    """Chuẩn hóa chuỗi thuật toán mã hóa về khóa chuẩn trong ENCRYPTION_SCORES."""
    if not raw_enc:
        return "Unknown"
    val = raw_enc.strip().upper()

    if val in {"NONE", "KHÔNG", "OPEN", ""}:
        return "None"
    if "GCMP-256" in val or "GCMP256" in val:
        return "GCMP-256"
    if "GCMP" in val:
        return "GCMP"
    if "TKIP" in val and ("CCMP" in val or "AES" in val):
        return "TKIP/CCMP"
    if "CCMP" in val or "AES" in val:
        return "CCMP/AES"
    if "TKIP" in val:
        return "TKIP"
    if "WEP" in val:
        return "WEP"
    return "Unknown"


def normalize_pmf(raw_pmf: str | None, normalized_auth: str = "Unknown") -> str:
    """Chuẩn hóa trạng thái 802.11w PMF; tự suy diễn hợp lý nếu netsh không cung cấp."""
    if raw_pmf:
        val = raw_pmf.strip().upper()
        if val in {"REQUIRED", "MANDATORY", "BẮT BUỘC", "YES", "TRUE"}:
            return "Required"
        if val in {"CAPABLE", "OPTIONAL", "TÙY CHỌN"}:
            return "Capable"
        if val in {"DISABLED", "NONE", "NO", "FALSE", "TẮT"}:
            return "Disabled"

    # Suy diễn theo chuẩn 802.11 khi quét thực tế qua netsh không trả trường PMF
    if normalized_auth.startswith("WPA3"):
        return "Required"
    if normalized_auth == "WPA2/WPA3":
        return "Capable"
    if normalized_auth in {"Open", "WEP", "WPA", "WPA-Personal", "WPA-Enterprise"}:
        return "Disabled"
    return "Unknown"


def normalize_wps(raw_wps: str | bool | None) -> str:
    """Chuẩn hóa trạng thái WPS."""
    if isinstance(raw_wps, bool):
        return "Enabled" if raw_wps else "Disabled"
    if not raw_wps:
        return "Unknown"
    val = str(raw_wps).strip().upper()
    if val in {"ENABLED", "ON", "YES", "TRUE", "BẬT"}:
        return "Enabled"
    if val in {"DISABLED", "OFF", "NO", "FALSE", "TẮT"}:
        return "Disabled"
    return "Unknown"


def get_grade_info(score: int) -> Dict[str, str]:
    """Trả về thông tin xếp hạng A–F, mức rủi ro và mã màu theo thang điểm 0–100."""
    clamped = max(0, min(100, int(score)))
    for min_score, grade, risk_level, risk_label_vi, color in GRADE_THRESHOLDS:
        if clamped >= min_score:
            return {
                "grade": grade,
                "risk_level": risk_level,
                "risk_label": risk_label_vi,
                "color": color,
            }
    return {
        "grade": "F",
        "risk_level": "Critical",
        "risk_label": "Nguy hiểm",
        "color": "#dc2626",
    }
