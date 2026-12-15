"""Evaluate a frozen AP model, excluding repeated profiles and training rows."""
import csv
from io import StringIO
from pathlib import Path

from ai_engine.ap_model import FIELDS, LEVELS, UNKNOWN, classify
from ai_engine.synthetic import expanded_model

DATA = Path(__file__).resolve().parents[1] / "data" / "datasets"
COLUMNS = (*FIELDS, "risk")


def validate_profiles(payload):
    if len(payload) > 2_000_000:
        raise ValueError("CSV vượt quá 2 MB.")
    reader = csv.DictReader(StringIO(payload.decode("utf-8-sig")), strict=True)
    if tuple(reader.fieldnames or ()) != COLUMNS:
        raise ValueError("Cần đúng 5 cột như tệp mẫu, không kèm định danh.")
    profiles = {}
    repeated = 0
    for i, row in enumerate(reader, 2):
        if i > 10001 or None in row or any(not (row[c] or "").strip() for c in COLUMNS):
            raise ValueError(f"Kiểm tra dòng {i}. Dùng Unknown cho trường chưa rõ, tối đa 10.000 dòng.")
        key = tuple(row[c].strip() for c in FIELDS)
        label = row["risk"].strip()
        if label not in LEVELS:
            raise ValueError(f"Nhãn dòng {i} cần là High, Medium hoặc Low.")
        if key in profiles:
            if profiles[key] != label:
                raise ValueError(f"Dòng {i} có nhãn mâu thuẫn với cùng cấu hình.")
            repeated += 1
        profiles[key] = label
    if not profiles:
        raise ValueError("Chưa có cấu hình để đánh giá.")
    with (DATA / "ap_synthetic.csv").open(encoding="utf-8-sig", newline="") as source:
        splits = {tuple(r[c] for c in FIELDS): r["split"] for r in csv.DictReader(source)}
    model = expanded_model()
    matrix = {level: {p: 0 for p in (*LEVELS.values(), UNKNOWN)} for level in LEVELS.values()}
    overlap = 0
    for key, label in profiles.items():
        if key in splits:
            overlap += 1
            continue
        result = classify(dict(zip(FIELDS, key)), model)["risk"]
        matrix[LEVELS[label]][result] += 1
    total = len(profiles) - overlap
    decided = total - sum(row[UNKNOWN] for row in matrix.values())
    correct = sum(matrix[label][label] for label in matrix)
    return dict(matrix=matrix, overlap=overlap, repeated=repeated, total=total,
                decided=decided, correct=correct)
