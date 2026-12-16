import csv
from collections import Counter
from pathlib import Path

from ai_engine.ap_model import LEVELS, UNKNOWN, analyze_scan, classify
from ai_engine.synthetic import bundle, expanded_model, predict_transition

DATA = Path(__file__).resolve().parents[1] / "data" / "datasets"


def rows(name):
    path = Path(__file__).resolve().parents[1] / "data" / "datasets" / name
    with path.open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def test_config_split_and_predictions():
    data = rows("ap_synthetic.csv")
    model = expanded_model()
    assert Counter(r["split"] for r in data) == {"train": 96, "test": 40, "review": 48}
    groups = {part: {(r["authentication"], r["encryption"]) for r in data
                     if r["split"] == part} for part in ("train", "test")}
    assert groups["train"].isdisjoint(groups["test"])
    assert analyze_scan({"scored_networks": []})["version"] == model["version"]
    for row in data:
        if row["split"] == "test":
            assert LEVELS[row["risk"]] == classify(row, model)["risk"]
    incomplete = dict(authentication="WPA2-Personal", encryption="CCMP/AES")
    assert UNKNOWN in classify(incomplete, model).values()


def test_behavior_replay():
    model = bundle()["behavior"]
    previous, split, recipes = {}, {}, {}
    counts = Counter()
    matrix = [[0, 0], [0, 0]]
    for row in rows("ap_sequences.csv"):
        session, part = row["session"], row["split"]
        assert split.setdefault(session, part) == part
        assert recipes.setdefault(row["scenario"], part) == part
        current = [int(row[k]) for k in ("signal_percent", "channel", "band_ghz", "profile")]
        step = int(row["step"])
        if step:
            last_step, last = previous[session]
            assert last_step == step - 1
            vector = [abs(current[0] - last[0])] + [
                int(a != b) for a, b in zip(current[1:], last[1:])]
            event = int(row["event"])
            counts[part, event] += 1
            if part == "test":
                matrix[event][model["labels"].index(predict_transition(vector))] += 1
        else:
            assert session not in previous and row["event"] == ""
        previous[session] = step, current
    assert len(previous) == 100 and all(step == 50 for step, _ in previous.values())
    assert counts == {("train", 0): 2400, ("train", 1): 1600,
                      ("test", 0): 600, ("test", 1): 400}
    assert matrix == model["matrix"]


def test_external_validation():
    from ai_engine.ap_validation import validate_profiles
    summary = validate_profiles((DATA / "ap_reference.csv").read_bytes())
    assert (summary["overlap"], summary["total"], summary["correct"]) == (37, 2, 2)
    raw = ("authentication,encryption,pmf_status,wps_status,risk\n"
           "Unknown,None,Disabled,Unknown,High\n"
           "Unknown,None,Disabled,Unknown,High\n"
           "Open,None,Disabled,Disabled,High\n")
    result = validate_profiles(raw.encode())
    assert result["overlap"] == result["repeated"] == result["total"] == 1
    assert result["decided"] == 0
    assert result["matrix"][LEVELS["High"]][UNKNOWN] == 1


def test_mixed_profiles():
    model = expanded_model()
    for auth in ("WPA/WPA2-Personal", "WPA/WPA2-Enterprise"):
        assert classify(dict(authentication=auth, encryption="CCMP/AES"), model)["risk"] == LEVELS["High"]
