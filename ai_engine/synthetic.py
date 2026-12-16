"""Offline synthetic models. No scan records are written or used for fitting here."""
import json
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def bundle():
    path = Path(__file__).with_name("artifacts") / "synthetic.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["version"] != "synthetic-cart-2" or data["config"]["fields"] != [
        "authentication", "encryption", "pmf_status", "wps_status"
    ]:
        raise ValueError("Sai phiên bản mô hình mô phỏng")
    return data


def expanded_model():
    data = bundle()
    return dict(data["config"], version=data["version"])


def predict_transition(vector):
    if len(vector) != 4 or any(v is None for v in vector):
        return None
    try:
        node = bundle()["behavior"]["tree"]
        while "field" in node:
            value = vector[node["field"]]
            node = node["left" if value <= node["threshold"] else "right"]
        return node["risk"]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return None
