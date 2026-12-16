from pathlib import Path
from unittest.mock import patch
import pytest
from streamlit.testing.v1 import AppTest
from ai_engine.ap_model import analyze_scan, assess_observed_config
from ai_engine.behavior import analyze


def test_real_config_never_loads_synthetic_model(monkeypatch):
    monkeypatch.delenv("WIFI_ENABLE_EXPERIMENTS", raising=False)
    ap = dict(authentication="WPA2-Personal", encryption="CCMP/AES",
              pmf_status="Required", wps_status="Disabled")
    with patch("ai_engine.synthetic.expanded_model", side_effect=AssertionError("synthetic")):
        result = analyze_scan(dict(scan_mode="live_monitor", scored_networks=[ap]))
    assert result["version"] == "observed-config-rules-v1"
    assert result["results"][0]["risk"] == "Thấp"
    assert assess_observed_config({})["risk"] == "Chưa đủ dữ liệu"
    assert assess_observed_config(dict(ap, evidence={"encryption": "inferred"}))["risk"] == "Chưa đủ dữ liệu"
    assert assess_observed_config(dict(ap, authentication="Open"))["risk"] == "Cao"


def test_real_behavior_does_not_use_synthetic_transition():
    ap = dict(source="live_netsh", signal_percent=60)
    with patch("ai_engine.synthetic.predict_transition", side_effect=AssertionError("synthetic")):
        result = analyze([{"x": ap}], ["x"], [dict(ap, signal_percent=70)])
    assert result["results"][0]["synthetic_pattern"] is None


@pytest.mark.parametrize("os_name,backend,source", [
    ("Darwin", "scan_wifi_macos_with_status", "live_macos"),
    ("Windows", "scan_wifi_windows_with_status", "live_netsh"),
])
def test_real_mode_automatically_selects_os(os_name, backend, source):
    with patch("ui.tab_live_scanner._scan_platform", return_value=os_name), \
         patch("ui.tab_live_scanner." + backend, return_value=([], None, None)) as scan:
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=30).run()
        app.button[0].click().run()
    assert not app.exception
    scan.assert_called_once()
    assert app.session_state["wifi_scan_result"]["scan_mode"] == source


def test_production_defaults_to_real_with_explicit_demo_fallback(monkeypatch):
    monkeypatch.delenv("WIFI_ENABLE_EXPERIMENTS", raising=False)
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=30).run()
    assert not app.exception
    assert app.radio(key="live_scanner_mode").value == "Chạy thực tế"
    assert app.radio(key="live_scanner_mode").options == ["Chạy demo", "Chạy thực tế"]
    assert not any("mẫu mô phỏng" in x.value for x in app.markdown)
    assert not any("scenario_preview" == x.key for x in app.checkbox)
    with patch("ui.tab_live_scanner.scan_wifi_macos_with_status", side_effect=AssertionError("real scan")), \
         patch("ui.tab_live_scanner.scan_wifi_windows_with_status", side_effect=AssertionError("real scan")):
        app.radio(key="live_scanner_mode").set_value("Chạy demo").run()
        app.button[0].click().run()
    assert not app.exception
    result = app.session_state["wifi_scan_result"]
    assert result["scan_mode"].startswith("simulation:")
    assert result["scored_networks"]
    assert result["ap_analysis"]["version"] == "synthetic-cart-2"
    assert any("Dữ liệu mô phỏng" in info.value for info in app.info)
