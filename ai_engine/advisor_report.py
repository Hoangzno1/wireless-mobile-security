"""Build advisor data without persisting network identifiers or traffic samples."""
from collections import Counter
from statistics import mean
from datetime import datetime
from hashlib import sha256
from math import isfinite

from ai_engine.ap_model import CODES, LEVELS, UNKNOWN, inputs


def _safe_fields(ap):
    values, _ = inputs(ap)
    codes = ({**CODES[0], "WPA/WPA2-Personal": 2.5, "WPA/WPA2-Enterprise": 2.75}, *CODES[1:])
    return tuple(v if v in mapping else "Unknown" for v, mapping in zip(values, codes))

def number(value, maximum=100):
    try:
        value = float(value)
        return value if isfinite(value) and 0 <= value <= maximum else None
    except (TypeError, ValueError):
        return None


def clean(value):
    return " ".join(str(value or "").split())[:100]


def identity(ap):
    from core.scan_history import trackable
    if ap.get("source") == "live_macos" and not trackable(ap):
        return None
    value = ap.get("bssid") or ap.get("ap_id") or ap.get("bssid_hash")
    value = clean(value).lower()
    if value in ("", "unknown", "n/a", "ẩn", "00:00:00:00:00:00"):
        return None
    return sha256(value.encode()).hexdigest()


def recommendations(values):
    auth, cipher, pmf, wps = values
    issues = []
    if auth == "Open" or cipher == "None":
        issues.append(("Cao", "Mạng mở, có nguy cơ lộ dữ liệu truyền không mã hóa",
                       "Bật WPA2-AES hoặc WPA3. Người dùng nên chọn mạng đã xác minh."))
    elif auth in ("WEP", "WPA-Personal", "WPA-Enterprise", "WPA/WPA2-Personal",
                  "WPA/WPA2-Enterprise") or cipher in ("WEP", "TKIP", "TKIP/CCMP"):
        issues.append(("Cao", "Cơ chế bảo vệ cũ làm giảm khả năng bảo mật dữ liệu",
                       "Tắt WEP, WPA đời đầu và TKIP. Chuyển sang WPA2-AES hoặc WPA3."))
    if wps == "Enabled":
        issues.append(("Vừa", "WPS bật thêm một phương thức đăng ký thiết bị",
                       "Tắt WPS nếu không cần và rà soát thiết bị đã đăng ký."))
    if pmf == "Disabled" and auth != "Open":
        issues.append(("Vừa", "Thiếu bảo vệ một số khung quản lý, có nguy cơ gián đoạn kết nối",
                       "Kiểm tra tương thích và bật PMF trên bộ phát."))
    if pmf == "Capable":
        issues.append(("Theo dõi", "PMF được hỗ trợ nhưng có thể chưa bắt buộc",
                       "Xác minh thiết bị đang dùng PMF trước khi chuyển sang bắt buộc."))
    missing = [name for name, value in zip(("xác thực", "mã hóa", "PMF", "WPS"), values)
               if value in (None, "", "Unknown", "N/A")]
    if missing:
        issues.append(("Xác minh", "Chưa xác định " + ", ".join(missing),
                       "Kiểm tra trực tiếp cấu hình quản trị. Thiếu dữ liệu không có nghĩa là đã tắt."))
    if not issues:
        issues.append(("Theo dõi", "Chưa thấy vấn đề theo các tiêu chí đã xét",
                       "Duy trì cập nhật firmware và kiểm tra định kỳ các thay đổi."))
    return issues


def clock(scan):
    for key in ("scanned_at", "timestamp", "scan_time", "created_at", "captured_at", "scan_timestamp", "time"):
        value = scan.get(key)
        if value:
            try:
                return datetime.fromisoformat(str(value)).isoformat(sep=" ")
            except ValueError:
                continue
    return ""


def build_rows(aps, predictions, observations):
    counts = Counter(identity(ap) for ap in aps)
    rows = []
    for i, ap in enumerate(aps):
        values = _safe_fields(ap)
        result = predictions[i] if i < len(predictions) else {}
        risk = result.get("risk", UNKNOWN)
        if risk not in LEVELS.values():
            risk = UNKNOWN
        grade = clean(ap.get("grade") or ap.get("security_grade")).upper()
        detail = observations[i] if i < len(observations) else {}
        key = identity(ap)
        issues = recommendations(values)
        if (grade in ("D", "F") or risk == "Cao") and not any(x[0] == "Cao" for x in issues):
            issues.insert(0, ("Cao", "Điểm quét hoặc mô hình đánh dấu rủi ro cao",
                              "Đối chiếu bằng chứng trong Tab 1 và Tab 2 trước khi thay đổi cấu hình."))
        rows.append(dict(
            ref=f"AP-{i+1:03d}", key=key if counts[key] == 1 else None,
            name=clean(ap.get("ssid")) or "SSID ẩn",
            mac=clean(ap.get("bssid")), grade=grade if grade in ("A","B","C","D","F","A+") else "—",
            score=number(ap.get("score", ap.get("security_score"))),
            signal=number(ap.get("signal_percent")), channel=number(ap.get("channel"), 233),
            fields=values, risk=risk, issues=issues, status=clean(detail.get("status")),
            pairs=detail.get("pairs"), pattern=detail.get("synthetic_pattern")))
    return rows


def scan_series(records, keys, scan, stale):
    """Project the same history as Tab 2 onto APs in this scan, without SSIDs."""
    aps = scan["scored_networks"]
    counts = Counter(keys)
    lookup = {key: identity(ap) for key, ap in zip(keys, aps) if key and counts[key] == 1}
    series, trend = [], {}
    current = {k: ap for k, ap in zip(keys, aps) if k in lookup}
    observations = list(records)
    if not stale:
        observations.append((scan.get("scanned_at"), current))
    for stamp, snapshot in observations:
        when = clock({"scanned_at": stamp})
        if not when or not snapshot or any(ap.get("unconfirmed") for ap in snapshot.values()):
            series.append((when, None))
            continue
        samples = {}
        scores = []
        for key, ap in snapshot.items():
            score = number(ap.get("score", ap.get("security_score")))
            if score is not None:
                scores.append(score)
            if not lookup.get(key):
                continue
            fields = _safe_fields(ap)
            samples[lookup[key]] = (fields, number(ap.get("channel"), 233),
                                    number(ap.get("signal_percent")), score)
        if scores:
            trend[when] = mean(scores)
        series.append((when, samples))
    return series, trend


def timeline(series, key):
    events, previous = [], None
    for stamp, snapshot in series:
        if snapshot is None or not key:
            previous = None
            continue
        current = snapshot.get(key)
        if current is None:
            if previous is not None:
                events.append((stamp, "Không thấy trong lượt này", "Theo dõi"))
            previous = None
            continue
        fields, channel, signal, score = current
        if previous is None:
            events.append((stamp, "Ghi nhận lại" if events else "Lần đầu trong khoảng hiển thị", "Thông tin"))
        else:
            old, ch, strength, _ = previous
            changes = []
            for name, a, b in zip(("Xác thực", "Mã hóa", "PMF", "WPS"), old, fields):
                if a != b and a and b and "Unknown" not in (a,b):
                    changes.append(f"{name} {a} → {b}")
            if changes:
                events.append((stamp, " · ".join(changes), "Xác minh"))
            if channel and ch and channel != ch:
                events.append((stamp, f"Kênh {ch:g} → {channel:g}", "Thông tin"))
            if strength is not None and signal is not None and abs(signal-strength) >= 20:
                events.append((stamp, f"Tín hiệu {strength:g}% → {signal:g}%", "Theo dõi"))
        previous = current
    return events
