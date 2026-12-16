"""Explicit opt-in for offline experiments; disabled in normal use."""
import os


def experiments_enabled():
    return os.environ.get("WIFI_ENABLE_EXPERIMENTS") == "1"
