"""Existing offline regression fixtures explicitly opt into experimental UI."""
import pytest


@pytest.fixture(autouse=True)
def offline_experiments(monkeypatch, tmp_path):
    monkeypatch.setenv("WIFI_ENABLE_EXPERIMENTS", "1")
    monkeypatch.setenv("WIFI_STATE_DIR", str(tmp_path / "app-state"))
