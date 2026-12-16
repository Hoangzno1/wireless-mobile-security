"""Validate live snapshots and infer only newly completed one-second windows."""
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from uuid import uuid4

import pandas as pd

from ai_engine.feature_schema import FEATURE_COLUMNS, METADATA_COLUMNS, validate_traffic_csv_dataframe
from ai_engine.predictor import predict_windows


def read_native_snapshot(state, since, search_dir=Path("/var/tmp"), now=None):
    """Follow new Radiotap PCAP bytes written by Wireless Diagnostics.

    Keep partial records for the next poll; never replay an old capture as live.
    """
    from core.live_capture import LiveWindows, MonitorStreamParser
    now = time.time() if now is None else now
    candidates = [p for p in Path(search_dir).glob("*.pcap") if p.stat().st_mtime >= since]
    if not candidates:
        raise FileNotFoundError("Chưa có bản thu mới sau khi bật theo dõi.")
    path = max(candidates, key=lambda p: p.stat().st_mtime)
    stat = path.stat()
    identity = (str(path), stat.st_ino)
    if state.get("identity") != identity or stat.st_size < state.get("offset", 0):
        state.clear()
        state.update(identity=identity, offset=0, parser=MonitorStreamParser(),
                     collector=LiveWindows("native-" + uuid4().hex))
    with path.open("rb") as stream:
        stream.seek(state["offset"])
        chunk = stream.read(2_000_000)
    state["offset"] += len(chunk)
    collector = state["collector"]
    for packet in state["parser"].feed(chunk):
        collector.add(packet)
    caught_up = state["offset"] >= stat.st_size
    # macOS may flush delayed chunks: close a second only when a later packet
    # timestamp arrives (LiveWindows.add), not merely because wall time passed.
    # A file's existence is not evidence that capture is still running.
    stale = now - stat.st_mtime > 10
    return dict(schema_version=1, session_id=collector.session_id, interface="Sniffer macOS",
                status="running", stale=stale, capture_mode="802.11_monitor",
                updated_at=datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                windows=list(collector.windows), aps=collector.access_points(now),
                total_packets=collector.total_packets, last_packet_at=collector.last_packet_at,
                dropped_packets=0, late_packets=collector.late_packets,
                diagnostics=state["parser"].diagnostics(), capture_messages=[],
                capture_source=path.name, catching_up=not caught_up)


def read_snapshot(path, now=None):
    path = Path(path)
    if path.stat().st_size > 2_000_000:
        raise ValueError("Snapshot vượt giới hạn 2 MB.")
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    if snapshot.get("schema_version") != 1 or snapshot.get("capture_mode") != "802.11_monitor":
        raise ValueError("Nguồn chưa cung cấp khung 802.11 monitor; không dùng Ethernet thay thế.")
    if snapshot.get("status") not in {"running", "stopped", "error"}:
        raise ValueError("Trạng thái nguồn không hợp lệ.")
    stamp = datetime.fromisoformat(snapshot["updated_at"])
    now = now or datetime.now(timezone.utc)
    age = (now - stamp).total_seconds()
    snapshot["stale"] = age > 10 or age < -5 or snapshot["status"] != "running"
    return snapshot


def analyze_snapshot(snapshot, previous=None):
    previous = previous or {}
    if snapshot.get("stale"):
        return previous or None
    if not snapshot.get("windows"):
        return previous or None
    frame = validate_traffic_csv_dataframe(pd.DataFrame(snapshot["windows"]))
    if not frame.session_id.eq(snapshot["session_id"]).all():
        raise ValueError("Mã phiên của cửa sổ không khớp nguồn thu thập.")
    previous_windows = previous.get("windows", []) if previous.get("session_id") == snapshot["session_id"] else []
    seen = {(row["session_id"], row["window_start"]) for row in previous_windows}
    fresh = frame.loc[[(row.session_id, row.window_start) not in seen for row in frame.itertuples()]]
    if fresh.empty:
        return previous
    predictions = predict_windows(fresh[FEATURE_COLUMNS], include_shap=False)
    output = pd.concat([fresh[METADATA_COLUMNS].reset_index(drop=True), predictions.reset_index(drop=True)], axis=1)
    windows = (previous_windows + output.to_dict("records"))[-120:]
    return dict(source=f"Wi-Fi trực tiếp · {snapshot['interface']}", session_id=snapshot["session_id"],
                capture_mode="802.11_monitor", model_version=predict_windows.MODEL_VERSION,
                updated_at=snapshot["updated_at"], windows=windows, live=True)
