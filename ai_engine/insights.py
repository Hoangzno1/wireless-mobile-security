"""Local explanations for the deployed binary classifier and scan history."""
from statistics import median
from pathlib import Path
import json

import numpy as np
from ai_engine.feature_schema import FEATURE_COLUMNS, validate_feature_dataframe
from ai_engine.predictor import load_model_bundle

FEATURE_NAMES = {
    "packet_rate": "Số khung mỗi giây", "deauth_ratio": "Tỷ lệ khung ngắt kết nối",
    "beacon_ratio": "Tỷ lệ Beacon", "eapol_ratio": "Tỷ lệ EAPOL",
    "arp_ratio": "Tỷ lệ ARP", "retry_ratio": "Tỷ lệ truyền lại",
    "rssi_std_dbm": "Độ lệch chuẩn tín hiệu", "seq_num_gap_avg": "Khoảng cách số thứ tự",
    "unique_bssid_count": "Số BSSID",
}

ADVICE = {
    "packet_rate": "Đối chiếu mức tải với thời gian sao lưu, cập nhật hoặc sử dụng cao điểm.",
    "deauth_ratio": "Kiểm tra nhật ký ngắt kết nối và chuyển vùng trên bộ điều khiển WiFi.",
    "eapol_ratio": "Đối chiếu nhật ký xác thực và các lần thiết bị kết nối lại.",
    "retry_ratio": "Xem lại độ phủ sóng và tình trạng nhiễu tại thời điểm này.",
    "rssi_std_dbm": "Xem xét việc thiết bị di chuyển hoặc thay đổi vị trí đo.",
    "beacon_ratio": "Kiểm tra thay đổi trong danh sách AP và độ đầy đủ của bản ghi.",
    "arp_ratio": "Đối chiếu biến động thiết bị trong mạng với nhật ký quản trị.",
    "seq_num_gap_avg": "Kiểm tra tình trạng mất khung và chất lượng bản ghi.",
    "unique_bssid_count": "Đối chiếu danh sách AP với sơ đồ triển khai WiFi.",
}


def explain_window(row, expected_version):
    bundle = load_model_bundle()
    pipe = bundle["pipeline"]
    clf = pipe.named_steps["clf"]
    if bundle["model_version"] != expected_version:
        raise ValueError("Mô hình đã đổi. Hãy phân tích lại tệp.")
    if not hasattr(clf, "coef_") or clf.coef_.shape != (1, len(FEATURE_COLUMNS)):
        raise ValueError("Phiên bản này chỉ hỗ trợ giải thích hồi quy logistic nhị phân.")
    values = validate_feature_dataframe(row[FEATURE_COLUMNS])
    if len(values) != 1:
        raise ValueError("Chọn đúng một cửa sổ.")
    scaler = pipe.named_steps["scaler"]
    contributions = scaler.transform(values)[0] * clf.coef_[0]
    features = []
    for i in np.argsort(-np.abs(contributions)):
        key = FEATURE_COLUMNS[i]
        features.append({"key": key, "name": FEATURE_NAMES[key], "value": float(values.iloc[0, i]),
                         "mean": float(scaler.mean_[i]), "effect": float(contributions[i])})
    return {"features": features, "base": float(clf.intercept_[0]),
            "score": float(pipe.decision_function(values)[0]),
            "probability": float(pipe.predict_proba(values)[0, 1])}


def advise(explanation):
    top = next((f for f in explanation["features"] if f["effect"] > 0), None)
    if top is None or explanation["score"] <= 0:
        return "Mô hình nghiêng về bình thường. Vẫn cần đối chiếu nhật ký khi có dấu hiệu bất thường."
    return (f"{top['name']} góp phần nhiều nhất theo hướng bất thường. "
            + ADVICE[top["key"]] + " Đây là gợi ý kiểm tra, chưa xác nhận sự cố.")


def history_trend(rows):
    """Robust deviation from previous observations only, newest snapshot first."""
    if len(rows) < 6:
        return None
    baseline = [r.total for r in rows[1:21]]
    center = median(baseline)
    mad = median(abs(x - center) for x in baseline)
    delta = rows[0].total - center
    return {"n": len(baseline), "median": center, "delta": delta,
            "flag": abs(delta) > max(3, 3 * 1.4826 * mad)}


SCENARIO_PATH = Path(__file__).resolve().parent / "artifacts" / "scenarios.json"


def scenario_model():
    model = json.loads(SCENARIO_PATH.read_text(encoding="utf8"))
    if model["columns"] != FEATURE_COLUMNS:
        raise ValueError("Sai thứ tự đặc trưng của mô hình thử nghiệm.")
    return model


def scenario_predictions(frame, model):
    x = validate_feature_dataframe(frame[FEATURE_COLUMNS]).to_numpy()
    z = (x - model["mean"]) / model["scale"]
    logits = z @ np.asarray(model["coef"]).T + model["bias"]
    return np.asarray(model["labels"])[logits.argmax(axis=1)]
