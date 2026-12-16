"""Private, atomic storage of the most recent real capture result."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile


def result_path():
    root = os.environ.get("WIFI_STATE_DIR")
    return (Path(root) if root else Path.home() / ".local" / "share" / "wifi-security-analyzer") / "last_capture.json"


def save_capture(traffic, aps, path=None):
    path = Path(path) if path else result_path()
    if not traffic.get("windows"):
        raise ValueError("Không lưu kết quả rỗng thay cho bản thu trước.")
    payload = dict(schema_version=1, saved_at=datetime.now(timezone.utc).isoformat(),
                   traffic=dict(traffic, live=False, restored=True), aps=aps)
    raw = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".capture-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(raw)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return payload


def load_capture(path=None):
    path = Path(path) if path else result_path()
    if not path.exists():
        return None
    if path.stat().st_size > 4_000_000:
        raise ValueError("Bản kết quả lưu vượt giới hạn kích thước.")
    data = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("schema_version") != 1
            or not isinstance(data.get("traffic"), dict)
            or not isinstance(data["traffic"].get("windows"), list)
            or not isinstance(data.get("aps"), list)):
        raise ValueError("Bản kết quả lưu không đúng định dạng.")
    required = {"session_id", "window_start", "prediction", "anomalous_probability"}
    if any(not isinstance(row, dict) or not required.issubset(row) for row in data["traffic"]["windows"]):
        raise ValueError("Bản kết quả thiếu dữ liệu dự đoán.")
    data["traffic"].update(live=False, restored=True)
    return data
