"""Defensive analysis of local scan snapshots, with no raw packet processing."""
from statistics import median
import sqlite3

import numpy as np
from sklearn.ensemble import IsolationForest

from core import scan_history
from ai_engine.ap_model import FIELDS, NAMES

MIN_PAIRS = 20
MIN_AP_PAIRS = 5


def _valid(row):
    return bool(row) and not any(v.get("unconfirmed") for v in row.values())


def _signal(ap):
    value = ap.get("signal_percent")
    return value if isinstance(value, (int, float)) and 0 <= value <= 100 else None


def _known(ap, field):
    value = ap.get(field)
    if value in (None, 0, "", "Unknown") or ap.get("evidence", {}).get(field) in ("unknown", "inferred"):
        return None
    return value


def _changed(a, b, field):
    left, right = _known(a, field), _known(b, field)
    return left is not None and right is not None and left != right


def _pair(a, b):
    if _signal(a) is None or _signal(b) is None:
        return None
    return [abs(_signal(b) - _signal(a)), int(_changed(a, b, "channel")),
            int(_changed(a, b, "band")),
            sum(_changed(a, b, f) for f in FIELDS)]


def _describe(history, key, ap):
    series = [row.get(key) if _valid(row) else None for row in history]
    seen = [x for x in series if x is not None]
    valid = sum(_valid(row) for row in history)
    signals = [_signal(v) if v else None for v in series]
    measured = [x for x in signals if x is not None]
    changes, unknown = [], []
    for field, name in zip(FIELDS, NAMES):
        left = next((_known(v, field) for v in reversed(seen) if _known(v, field) is not None), None)
        right = _known(ap, field)
        if left is None or right is None:
            unknown.append(name)
        elif left != right:
            changes.append(f"{name}: {left} → {right}")
    channel = None
    if seen and _changed(seen[-1], ap, "channel"):
        channel = f"{seen[-1]['channel']} → {ap['channel']}"
    current = _signal(ap)
    delta = current - median(measured) if measured and current is not None else None
    pairs = [_pair(a, b) for a, b in zip(series, series[1:]) if a and b]
    detail = {
        "seen": len(seen), "valid": valid, "signals": signals + [current],
        "median": median(measured) if measured else None, "delta": delta,
        "changes": changes, "unknown": unknown, "channel": channel,
        "pairs": sum(pair is not None for pair in pairs),
        "status": "Chưa đủ lịch sử", "flag": False,
    }
    if valid and not seen:
        detail["status"] = "Lần đầu ghi nhận"
    elif changes:
        detail["status"] = "Đổi cấu hình"
    return detail, _pair(series[-1], ap) if series and series[-1] else None


def analyze(history, keys, aps, stale=False):
    """Use only earlier consecutive observations to fit a shared local baseline."""
    history = history[-60:]
    samples = []
    for before, after in zip(history, history[1:]):
        if not _valid(before) or not _valid(after):
            continue
        for key in sorted(before.keys() & after.keys()):
            sample = _pair(before[key], after[key])
            if sample is not None:
                samples.append(sample)
    records, eligible, vectors = [], [], []
    for i, ap in enumerate(aps):
        key = keys[i] if i < len(keys) else None
        detail, current = _describe(history, key, ap)
        detail["has_current_pair"] = current is not None and not stale
        detail["synthetic_pattern"] = None
        if ap.get("source") == "simulation" and current is not None and not stale:
            from ai_engine.synthetic import predict_transition
            detail["synthetic_pattern"] = predict_transition(current)
        records.append(detail)
        if stale:
            detail.update(status="Chưa xác nhận quét", changes=[], channel=None, delta=None)
            detail["signals"][-1] = None
        elif current is not None and detail["pairs"] >= MIN_AP_PAIRS:
            eligible.append(i)
            vectors.append(current)
    if eligible and len(samples) >= MIN_PAIRS and len(set(map(tuple, samples))) > 1:
        forest = IsolationForest(n_estimators=64, random_state=42, n_jobs=1)
        forest.fit(np.asarray(samples, dtype=float))
        for i, label in zip(eligible, forest.predict(vectors)):
            record = records[i]
            record["flag"] = bool(label == -1)
            record["status"] = ("Cần đối chiếu" if record["flag"] else
                                "Đổi cấu hình" if record["changes"] else "Chưa thấy bất thường")
    return {"results": records, "training_pairs": len(samples),
            "varied": len(set(map(tuple, samples))) > 1}


def readiness(detail, behavior):
    pairs = detail.get("pairs", 0)
    total = behavior.get("training_pairs", 0)
    reasons = []
    if pairs < MIN_AP_PAIRS:
        reasons.append(f"AP còn thiếu {MIN_AP_PAIRS - pairs} cặp đo trước")
    if total < MIN_PAIRS:
        reasons.append(f"nguồn còn thiếu {MIN_PAIRS - total} cặp đo")
    elif not behavior.get("varied", True):
        reasons.append("các cặp đo của nguồn chưa có biến thiên")
    if not detail.get("has_current_pair", detail.get("synthetic_pattern") is not None):
        reasons.append("cần hai lượt liên tiếp có tín hiệu được xác nhận")
    return reasons


def _with_timeline(records, keys, scan, origin, stale):
    from ai_engine.advisor_report import scan_series
    aps = scan["scored_networks"]
    result = analyze([snapshot for _, snapshot in records], keys, aps, stale)
    result["origin"] = origin
    result["series"], result["trend"] = scan_series(records, keys, scan, stale)
    return result


def update_history(scan, state):
    """If saving is disabled, retain measurements only in this Streamlit session."""
    source = scan["scan_mode"]
    aps = scan["scored_networks"]
    stale = scan_history.is_stale(scan)
    if scan.get("history_id"):
        try:
            history, keys = scan_history.prior_observations(scan, with_stamps=True)
            if keys:
                return _with_timeline(history, keys, scan, "SQLite", stale)
        except (sqlite3.Error, ValueError):
            pass
    # Session-only keys avoid retaining SSIDs or raw addresses in the rolling buffer.
    from hashlib import blake2b
    from secrets import token_bytes
    if "ap_session_salt" not in state:
        state["ap_session_salt"] = token_bytes(32)
    salt = state["ap_session_salt"]
    keys = []
    current = {}
    for ap in aps:
        address = ap.get("bssid", "").strip().lower()
        if not scan_history.trackable(ap):
            keys.append(None)
            continue
        key = blake2b(address.encode(), key=salt, digest_size=16).hexdigest()
        keys.append(key)
        current[key] = scan_history.observation(ap)
        if stale:
            current[key]["unconfirmed"] = True
    buffer_key = "ap_buffer_" + source
    history = state.get(buffer_key, [])
    stamp_key = "ap_times_" + source
    stamps = state.get(stamp_key, [])
    timed = list(zip(stamps, history)) if len(stamps) == len(history) else [
        ("", row) for row in history]
    result = _with_timeline(timed, keys, scan, "Phiên hiện tại", stale)
    state[stamp_key] = ([t for t, _ in timed] + [scan.get("scanned_at", "")])[-60:]
    state[buffer_key] = (history + [current])[-60:]
    return dict(result, origin="Phiên hiện tại")
