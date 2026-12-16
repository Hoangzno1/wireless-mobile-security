"""Group existing predictions; never relabel quiet windows."""
import pandas as pd


def summarize_traffic(windows, gap_seconds=5):
    if gap_seconds < 1:
        raise ValueError("gap_seconds must be >= 1")
    frame = pd.DataFrame(windows)
    if frame.empty:
        return [], []
    sessions, bursts = [], []
    for session, group in frame.groupby("session_id", sort=False, dropna=False):
        alerts = group[group.prediction.astype(str).str.lower().eq("anomalous")].copy()
        sessions.append(dict(session_id=session, windows=len(group), alert_windows=len(alerts),
                             has_alert=bool(len(alerts))))
        alerts["_time"] = pd.to_datetime(alerts.window_start, utc=True, errors="coerce")
        alerts = alerts.dropna(subset=["_time"]).sort_values("_time")
        groups = alerts["_time"].diff().dt.total_seconds().gt(gap_seconds).cumsum()
        for _, burst in alerts.groupby(groups):
            bursts.append(dict(session_id=session, start=burst.iloc[0].window_start,
                               end=(burst.iloc[-1]._time + pd.Timedelta(seconds=1)).isoformat(),
                               duration_seconds=(burst.iloc[-1]._time - burst.iloc[0]._time).total_seconds() + 1,
                               alert_windows=len(burst)))
    return sessions, bursts


def evaluate_labeled_traffic(windows, gap_seconds=5):
    """Evaluate sessions and events using actual alert seconds, not bridged gaps."""
    frame = pd.DataFrame(windows).copy()
    required = {"session_id", "window_start", "label", "prediction"}
    if frame.empty or not required.issubset(frame.columns):
        raise ValueError("Cần cửa sổ có session_id, window_start, label và prediction.")
    for field in ("label", "prediction"):
        if not frame[field].isin(["Normal", "Anomalous"]).all():
            raise ValueError(f"Nhãn không hợp lệ: {field}")
    frame["_time"] = pd.to_datetime(frame.window_start, utc=True, errors="raise")
    if frame.duplicated(["session_id", "_time"]).any():
        raise ValueError("Trùng cửa sổ thời gian trong cùng phiên.")
    ratio = lambda n, d: float(n / d) if d else None
    tp = fp = fn = tn = 0
    for _, group in frame.groupby("session_id"):
        actual = group.label.eq("Anomalous").any()
        predicted = group.prediction.eq("Anomalous").any()
        tp += int(actual and predicted)
        fp += int(not actual and predicted)
        fn += int(actual and not predicted)
        tn += int(not actual and not predicted)
    truth = frame.copy()
    truth["prediction"] = truth["label"]
    _, events = summarize_traffic(truth.to_dict("records"), gap_seconds=1)
    _, bursts = summarize_traffic(frame.to_dict("records"), gap_seconds=gap_seconds)
    def overlaps(a, b):
        if a["session_id"] != b["session_id"]:
            return False
        start = max(pd.Timestamp(a["start"]), pd.Timestamp(b["start"]))
        end = min(pd.Timestamp(a["end"]), pd.Timestamp(b["end"]))
        return bool(((frame.session_id == a["session_id"]) & frame.prediction.eq("Anomalous")
                     & (frame._time >= start) & (frame._time < end)).any())
    matched = sum(any(overlaps(b, e) for e in events) for b in bursts)
    latencies = []
    for event in events:
        alerts = frame[(frame.session_id == event["session_id"])
                       & frame.prediction.eq("Anomalous")
                       & (frame._time >= pd.Timestamp(event["start"]))
                       & (frame._time < pd.Timestamp(event["end"]))]
        if not alerts.empty:
            latencies.append((alerts._time.min() - pd.Timestamp(event["start"])).total_seconds())
    normal_hours = frame.label.eq("Normal").sum() / 3600
    return {
        "session_confusion": {"TP": tp, "FP": fp, "FN": fn, "TN": tn},
        "session_precision": ratio(tp, tp + fp),
        "session_recall": ratio(tp, tp + fn),
        "session_far": ratio(fp, fp + tn),
        "true_events": len(events), "predicted_bursts": len(bursts),
        "burst_precision": ratio(matched, len(bursts)),
        "event_recall": ratio(len(latencies), len(events)),
        "false_bursts": len(bursts) - matched,
        "normal_observation_hours": float(normal_hours),
        "false_bursts_per_normal_hour": ratio(len(bursts) - matched, normal_hours),
        "median_detection_seconds": float(pd.Series(latencies).median()) if latencies else None,
    }
