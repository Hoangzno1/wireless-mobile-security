"""Offline AP configuration classification, independent of behavioral history."""
from functools import lru_cache
from itertools import product
from pathlib import Path
import json

ARTIFACT = Path(__file__).parent / "artifacts/ap_tree.json"
FIELDS = ("authentication", "encryption", "pmf_status", "wps_status")
NAMES = ("Xác thực", "Mã hóa", "PMF", "WPS")
LEVELS = {"High": "Cao", "Medium": "Trung bình", "Low": "Thấp"}
UNKNOWN = "Chưa đủ dữ liệu"
# Ordinal encodings are independent of Tab 1 scores and grades.
CODES = (
    {"Open": 0, "WEP": 1, "WPA-Personal": 2, "WPA-Enterprise": 2,
     "WPA2-Personal": 3, "WPA2-Enterprise": 3, "WPA2/WPA3": 4,
     "WPA3-Personal": 5, "WPA3-Enterprise": 5},
    {"None": 0, "WEP": 1, "TKIP": 2, "TKIP/CCMP": 2, "CCMP/AES": 3, "GCMP": 4, "GCMP-256": 4},
    {"Disabled": 0, "Unknown": 1, "Capable": 2, "Required": 3},
    {"Enabled": 0, "Unknown": 1, "Disabled": 2},
)


def inputs(ap, encodings=CODES):
    evidence = ap.get("evidence", {})
    values = [ap.get(k, "Unknown") if evidence.get(k) not in ("inferred", "unknown")
              else "Unknown" for k in FIELDS]
    return values, [codes.get(value) for codes, value in zip(encodings, values)]


@lru_cache(maxsize=1)
def load_model():
    model = json.loads(ARTIFACT.read_text(encoding="utf8"))
    if model["fields"] != list(FIELDS) or model["codes"] != list(CODES):
        raise ValueError("Cần huấn luyện lại mô hình cấu hình AP.")
    return model


def classify(ap, model):
    codeset = model.get("codes", CODES)
    values, vector = inputs(ap, codeset)
    # Legacy security stays high risk even with contradictory PMF reports.
    legacy = (model.get("version") == "synthetic-cart-2" and None not in vector
              and min(vector[:2]) < 3)
    if legacy:
        vector[2] = 0
    missing = [name for name, value in zip(NAMES, values) if value == "Unknown"]
    coverage = 4 - len(missing)
    if None in vector:
        return {"risk": UNKNOWN, "coverage": coverage,
                "reason": "Thiếu hoặc chưa hỗ trợ " + ", ".join(
                    name for name, v in zip(NAMES, vector) if v is None) + "."}
    # Evaluate all known possibilities for missing optional fields. An unknown
    # value must not produce a confident middle-risk label by itself.
    if missing:
        options = [[code] if value != "Unknown" else
                   sorted({v for k, v in codes.items() if k != "Unknown"})
                   for value, code, codes in zip(values, vector, codeset)]
        if legacy:
            options[2] = [0]
        outcomes = {_leaf(candidate, model)[0] for candidate in product(*options)}
        if len(outcomes) > 1:
            levels = " hoặc ".join(label for label in LEVELS.values() if label in outcomes)
            return {"risk": UNKNOWN, "coverage": coverage,
                    "reason": f"{values[0]} · {values[1]} · Chưa xác minh {', '.join(missing)}. "
                              f"Tùy cấu hình, mô hình có thể xếp {levels}."}
    risk, used = _leaf(vector, model)
    if missing:
        risk = next(iter(outcomes))
    reason = " · ".join(f"{NAMES[i]}: {values[i]}" for i in used if values[i] != "Unknown")
    if missing:
        reason += " · Chưa xác minh " + ", ".join(missing)
    return {"risk": risk, "coverage": coverage, "reason": reason}


def _leaf(vector, model):
    node = model["tree"]
    used = []
    while "field" in node:
        i = node["field"]
        if i not in used:
            used.append(i)
        node = node["left" if vector[i] <= node["threshold"] else "right"]
    return LEVELS[node["risk"]], used


def analyze_scan(scan):
    from core.runtime import experiments_enabled
    mode = scan.get("scan_mode", "")
    if (mode and not mode.startswith("simulation:")) or (not mode and not experiments_enabled()):
        return {"version": "observed-config-rules-v1",
                "results": [assess_observed_config(ap) for ap in scan["scored_networks"]]}
    from ai_engine.synthetic import expanded_model
    model = expanded_model()
    return {"version": model["version"],
            "results": [classify(ap, model) for ap in scan["scored_networks"]]}


def assess_observed_config(ap):
    """Assess observed configuration using explicit rules, not synthetic ML."""
    from config.security_rules import AUTH_STRENGTH_RANK, ENCRYPTION_STRENGTH_RANK
    values, _ = inputs(ap)
    auth, cipher, pmf, wps = values
    coverage = sum(value != "Unknown" for value in values)
    a, c = AUTH_STRENGTH_RANK.get(auth), ENCRYPTION_STRENGTH_RANK.get(cipher)
    missing = [name for name, value in zip(NAMES, values) if value == "Unknown"]
    if (a is not None and 0 <= a < 3) or cipher in {"None", "WEP", "TKIP", "TKIP/CCMP"}:
        risk, reason = "Cao", "Quan sát mạng mở hoặc cơ chế xác thực/mã hóa cũ."
    elif a is None or a < 0 or c is None or c < 0:
        risk, reason = UNKNOWN, "Chưa xác minh xác thực hoặc mã hóa."
    elif wps == "Enabled" or pmf == "Disabled":
        risk, reason = "Trung bình", "Quan sát WPS bật hoặc PMF tắt; cần rà soát cấu hình."
    elif missing:
        risk, reason = UNKNOWN, "Chưa đủ dữ liệu để kết luận cấu hình ít rủi ro."
    else:
        risk, reason = "Thấp", "Chưa thấy cơ chế bảo mật cũ, WPS bật hoặc PMF tắt trong dữ liệu đã quan sát."
    if missing:
        reason += " Chưa xác minh " + ", ".join(missing) + "."
    return dict(risk=risk, coverage=coverage, reason=reason, method="observed_rules")
