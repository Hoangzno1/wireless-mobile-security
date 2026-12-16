import json
import os
from pathlib import Path
import pytest
from streamlit.testing.v1 import AppTest

from core.result_store import save_capture, load_capture, result_path


def traffic():
    return dict(source="real-capture", model_version="fixture", session_id="native-test", live=True,
                capture_mode="802.11_monitor", windows=[
                    dict(session_id="native-test", window_start="2026-12-16T11:00:00Z",
                         prediction="Normal", anomalous_probability=.16)])


def test_save_restore_without_live_flag(tmp_path):
    path = tmp_path / "last.json"
    original = traffic()
    save_capture(original, [dict(ssid="LocalLab")], path)
    restored = load_capture(path)
    assert restored["traffic"]["windows"] == original["windows"]
    assert restored["traffic"]["live"] is False
    assert restored["traffic"]["restored"] is True
    assert original["live"] is True
    assert restored["aps"][0]["ssid"] == "LocalLab"
    if os.name != "nt":
        assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(ValueError):
        save_capture(dict(windows=[]), [], path)
    assert load_capture(path) == restored


def test_corrupted_file_does_not_get_overwritten(tmp_path):
    path = tmp_path / "last.json"
    path.write_text("{corrupt", encoding="utf8")
    with pytest.raises(ValueError):
        load_capture(path)
    assert path.read_text() == "{corrupt"


def test_new_app_session_restores_archive_and_does_not_start_capture():
    save_capture(traffic(), [])
    root = Path(__file__).resolve().parents[1]
    first = AppTest.from_file(str(root / "app.py"), default_timeout=30).run()
    assert not first.exception
    second = AppTest.from_file(str(root / "app.py"), default_timeout=30).run()
    assert not second.exception
    assert second.session_state["saved_live_capture"]["traffic"]["windows"] == traffic()["windows"]
    assert not second.session_state["live_monitor_enabled"]
    assert any("không phải đang thu trực tiếp" in item.value for item in second.info)
    assert any(m.label == "Cửa sổ đã lưu" and m.value == "1" for m in second.metric)
