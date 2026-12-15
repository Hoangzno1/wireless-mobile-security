"""Public configuration frequencies, separate from supervised risk labels."""
from csv import DictReader
from functools import lru_cache
from pathlib import Path

PATH = Path(__file__).resolve().parents[1] / "data/datasets/ap_public_counts.csv"
SOURCES = {
    "budapest_2015_16": "Budapest 2015–2016",
    "belgrade_2015_16": "Belgrade 2015–2016",
    "wigle_2017": "WiGLE 2017",
}


@lru_cache(maxsize=1)
def profiles():
    with PATH.open(encoding="utf-8-sig", newline="") as f:
        rows = list(DictReader(f))
    keys = set()
    for row in rows:
        key = tuple(row[k] for k in ("authentication", "encryption", "pmf_status", "wps_status"))
        if key in keys or row["pmf_status"] != "Unknown":
            raise ValueError("Cấu hình trùng hoặc dữ liệu PMF không có nguồn.")
        keys.add(key)
        for col in (*SOURCES, "wigle_observations"):
            row[col] = int(row[col])
            if row[col] < 0:
                raise ValueError("Số lượng AP không hợp lệ.")
    if not rows or any(sum(r[c] for r in rows) == 0 for c in SOURCES):
        raise ValueError("Thiếu số liệu tham chiếu.")
    return tuple(rows)


def frequencies(ap):
    rows = profiles()
    matching = [r for r in rows if r["authentication"] == ap.get("authentication")
                and r["encryption"] == ap.get("encryption")]
    if not matching:
        return []
    results = []
    for col, name in SOURCES.items():
        total = sum(r[col] for r in rows)
        count = sum(r[col] for r in matching)
        results.append({"Nguồn": name, "Cùng xác thực và mã hóa": count,
                        "AP trong mẫu": total, "Tỷ lệ trong mẫu": f"{count / total:.1%}"})
    return results
