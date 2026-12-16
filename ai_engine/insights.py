"""Local explanations for the deployed binary classifier (SHAP TreeExplainer & Linear) and scan history."""
from __future__ import annotations

import json
from pathlib import Path
from statistics import median
from typing import Any

import numpy as np

from ai_engine.feature_schema import FEATURE_COLUMNS, validate_feature_dataframe
from ai_engine.predictor import load_model_bundle

FEATURE_NAMES = {
    "packet_rate": "Số khung mỗi giây",
    "deauth_ratio": "Tỷ lệ khung ngắt kết nối",
    "beacon_ratio": "Tỷ lệ Beacon",
    "eapol_ratio": "Tỷ lệ EAPOL",
    "arp_ratio": "Tỷ lệ ARP",
    "retry_ratio": "Tỷ lệ truyền lại",
    "rssi_std_dbm": "Độ lệch chuẩn tín hiệu",
    "seq_num_gap_avg": "Khoảng cách số thứ tự",
    "unique_bssid_count": "Số BSSID",
}

ADVICE = {
    "packet_rate": "Đối chiếu mức tải với thời gian sao lưu, cập nhật hoặc sử dụng cao điểm.",
    "deauth_ratio": "Kiểm tra nhật ký ngắt kết nối, cấu hình 802.11w PMF và chuyển vùng trên bộ điều khiển WiFi.",
    "eapol_ratio": "Đối chiếu nhật ký xác thực WPA2/WPA3 và các lần thiết bị bắt tay EAPOL lặp lại.",
    "retry_ratio": "Xem lại độ phủ sóng, tình trạng nhiễu kênh hoặc dấu hiệu khung giả mạo gây truyền lại.",
    "rssi_std_dbm": "Xem xét biến động nguồn phát (nhiều nguồn phát giả danh MAC hoặc thiết bị di chuyển).",
    "beacon_ratio": "Kiểm tra thay đổi trong danh sách AP phát Beacon và độ đầy đủ của bản ghi.",
    "arp_ratio": "Đối chiếu bảng ARP/DHCP snooping và biến động thiết bị nội mạng với nhật ký quản trị.",
    "seq_num_gap_avg": "Kiểm tra bước nhảy Sequence Number bất thường (nghi giả mạo MAC) hoặc mất khung.",
    "unique_bssid_count": "Đối chiếu danh sách BSSID hoạt động cùng kênh với sơ đồ triển khai WiFi.",
}

_TREE_EXPLAINER_CACHE: dict[int, Any] = {}


def _get_tree_explainer(clf: Any) -> Any:
    key = id(clf)
    explainer = _TREE_EXPLAINER_CACHE.get(key)
    if explainer is None:
        try:
            import shap
        except ImportError as exc:
            raise RuntimeError(
                "Không thể tải SHAP. Hãy chạy python -m pip install -r requirements.txt rồi khởi động lại ứng dụng."
            ) from exc
        explainer = shap.TreeExplainer(clf)
        _TREE_EXPLAINER_CACHE[key] = explainer
    return explainer


def _extract_positive_shap(raw_sv: Any, expected_value: Any) -> tuple[np.ndarray, float]:
    """Chuẩn hóa đầu ra shap_values cho lớp dương (Anomalous = index 1) trên mọi phiên bản SHAP."""
    if isinstance(raw_sv, list):
        pos_sv = np.asarray(raw_sv[1], dtype=np.float64)[0]
    else:
        arr = np.asarray(raw_sv, dtype=np.float64)
        pos_sv = arr[0, :, 1] if arr.ndim == 3 else arr[0]

    ev_arr = np.asarray(expected_value, dtype=np.float64).ravel()
    base_prob = float(ev_arr[1]) if ev_arr.size > 1 else float(ev_arr[0])
    return pos_sv, base_prob


def explain_window(row, expected_version, model_path=None):
    bundle = load_model_bundle(model_path)
    pipe = bundle["pipeline"]
    clf = pipe.named_steps["clf"]
    if bundle["model_version"] != expected_version:
        raise ValueError("Mô hình đã đổi. Hãy phân tích lại tệp.")

    values = validate_feature_dataframe(row[FEATURE_COLUMNS])
    if len(values) != 1:
        raise ValueError("Chọn đúng một cửa sổ.")

    scaler = pipe.named_steps["scaler"]
    x_scaled = scaler.transform(values)

    if hasattr(clf, "coef_") and clf.coef_.shape == (1, len(FEATURE_COLUMNS)):
        contributions = x_scaled[0] * clf.coef_[0]
        base = float(clf.intercept_[0])
        score = float(pipe.decision_function(values)[0])
        probability = float(pipe.predict_proba(values)[0, 1])
    elif hasattr(clf, "estimators_") or hasattr(clf, "tree_"):
        # Giải thích chính xác mô hình cây (Random Forest / Decision Tree) bằng SHAP TreeExplainer
        explainer = _get_tree_explainer(clf)
        phi_prob, base_prob_raw = _extract_positive_shap(
            explainer.shap_values(x_scaled),
            explainer.expected_value,
        )
        raw_prob = float(pipe.predict_proba(values)[0, 1])

        eps = 1e-7
        p = float(np.clip(raw_prob, eps, 1.0 - eps))
        p0 = float(np.clip(base_prob_raw, eps, 1.0 - eps))
        base = float(np.log(p0 / (1.0 - p0)))
        score = float(np.log(p / (1.0 - p)))
        probability = p

        # Chiếu bảo toàn dấu, tỷ lệ Shapley và tính cộng tính chính xác sang thang log-odds:
        # base + sum(contributions) == score và sigmoid(score) == probability
        sum_phi = float(np.sum(phi_prob))
        if abs(sum_phi) > 1e-12:
            # Nếu p hoặc p0 chạm biên clip eps, co nhẹ vector phi_prob để tổng xác suất khớp (p - p0)
            phi_adj = phi_prob * ((p - p0) / sum_phi)
        else:
            phi_adj = phi_prob

        if abs(p - p0) > 1e-12:
            secant_slope = (score - base) / (p - p0)
        else:
            secant_slope = 1.0 / (p0 * (1.0 - p0))
        contributions = phi_adj * secant_slope
    else:
        raise ValueError("Phiên bản này chỉ hỗ trợ giải thích mô hình cây (SHAP) hoặc hồi quy logistic nhị phân.")

    features = []
    for i in np.argsort(-np.abs(contributions)):
        key = FEATURE_COLUMNS[i]
        features.append(
            {
                "key": key,
                "name": FEATURE_NAMES[key],
                "value": float(values.iloc[0, i]),
                "mean": float(scaler.mean_[i]),
                "effect": float(contributions[i]),
            }
        )
    return {
        "features": features,
        "base": base,
        "score": score,
        "probability": probability,
    }


def advise(explanation, threshold=0.5):
    """Use the same operating threshold as the prediction shown to the user."""
    top = next((f for f in explanation["features"] if f["effect"] > 0), None)
    if top is None and explanation.get("probability", 0) >= threshold:
        return "Đã đạt ngưỡng cảnh báo. Cần đối chiếu thêm với nhật ký cùng thời điểm."
    if top is None or explanation.get("probability", float(explanation.get("score", 0) >= 0)) < threshold:
        return "Mô hình nghiêng về bình thường. Vẫn cần đối chiếu nhật ký khi có dấu hiệu bất thường."
    return (
        f"{top['name']} góp phần nhiều nhất theo hướng bất thường. "
        + ADVICE[top["key"]]
        + " Đây là gợi ý kiểm tra, chưa xác nhận sự cố."
    )


def history_trend(rows):
    """Robust deviation from previous observations only, newest snapshot first."""
    if len(rows) < 6:
        return None
    baseline = [r.total for r in rows[1:21]]
    center = median(baseline)
    mad = median(abs(x - center) for x in baseline)
    delta = rows[0].total - center
    return {
        "n": len(baseline),
        "median": center,
        "delta": delta,
        "flag": abs(delta) > max(3, 3 * 1.4826 * mad),
    }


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
