from ai_engine.advisor_report import (
    build_rows, recommendations, timeline,
)
from ai_engine.behavior import update_history, readiness
from core import scan_history


def sample(mac="AA:BB:CC:DD:EE:01", signal=70, channel=6):
    return dict(ssid="ExampleSecret", bssid=mac, authentication="WPA2-Personal",
                encryption="CCMP/AES", wps_status="Unknown", pmf_status="Unknown",
                score=80, grade="B", signal_percent=signal, channel=channel)


def test_missing_evidence_and_weak_security():
    assert recommendations(("Open", "None", "Unknown", "Unknown"))[0][0] == "Cao"
    issues = recommendations(("WPA2-Personal", "CCMP/AES", "Unknown", "Unknown"))
    assert [issue[0] for issue in issues] == ["Xác minh"]
    assert len(recommendations(("WPA2-Personal", "CCMP/AES", "Disabled", "Enabled"))) == 2


def scan(minute, source="live_netsh", **kwargs):
    return dict(scanned_at=f"2026-12-15 21:{minute:02d}:00", scan_mode=source,
                scored_networks=[sample(**kwargs)], summary={"total_aps": 1, "high_risk_count": 0})


def test_saved_history_shared_after_restart(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    monkeypatch.setattr(scan_history, "DB", path)
    latest = scan(19, signal=35, channel=149)
    for entry in [scan(17), scan(18, source="simulation:office"), latest]:
        scan_history.record(entry, path, store_ssid=True)
    report = update_history(latest, {})
    assert report["origin"] == "SQLite"
    rows = build_rows(latest["scored_networks"], [], report["results"])
    assert rows[0]["status"] == report["results"][0]["status"]
    assert len(report["series"]) == len(report["trend"]) == 2
    events = timeline(report["series"], rows[0]["key"])
    assert len(events) == 3 and "149" in events[1][1]
    assert report["series"] == update_history(latest, {})["series"]
    assert "ExampleSecret" not in repr(report["series"])
    assert "AA:BB" not in repr(report["series"])


def test_session_history_skips_unconfirmed_without_false_events():
    state = {}
    update_history(scan(17), state)
    warning = dict(scan(18, signal=5), refresh_warning="timeout")
    update_history(warning, state)
    latest = scan(19, signal=15)
    report = update_history(latest, state)
    assert report["series"][1][1] is None
    rows = build_rows(latest["scored_networks"], [], report["results"])
    assert all("Tín hiệu" not in e[1] for e in timeline(report["series"], rows[0]["key"]))
    assert readiness(report["results"][0], report)
    assert len(update_history(scan(20, source="simulation:lab"), state)["series"]) == 1


def test_same_ssid_unique_and_ambiguous_identifiers():
    rows = build_rows([sample(), sample("AA:BB:CC:DD:EE:02"), sample("")], [], [])
    assert rows[0]["key"] != rows[1]["key"] and rows[2]["key"] is None
    assert all(row["key"] is None for row in build_rows([sample(), sample()], [], []))


def test_pdf_anonymous_and_named(monkeypatch):
    import pytest
    pytest.importorskip("reportlab")
    from reportlab.platypus import SimpleDocTemplate
    from ui.advisor_pdf import pdf_report
    collected = []
    original = SimpleDocTemplate.build

    def inspect_document(self, story, *args, **kwargs):
        def collect(items):
            for item in items:
                if hasattr(item, "getPlainText"):
                    collected.append(item.getPlainText())
                elif hasattr(item, "_content"):
                    collect(item._content)
        collect(story)
        return original(self, story, *args, **kwargs)

    monkeypatch.setattr(SimpleDocTemplate, "build", inspect_document)
    state = {}
    update_history(scan(17), state)
    latest = scan(18, channel=149)
    report = update_history(latest, state)
    rows = build_rows(latest["scored_networks"], [], report["results"])
    assert pdf_report(rows, report["series"], latest["scanned_at"]).startswith(b"%PDF")
    assert "Kênh 6 → 149" in str(collected) and "2 lượt hợp lệ" in str(collected)
    assert "ExampleSecret" not in str(collected) and "AA:BB" not in str(collected)
    assert pdf_report(rows, [], "", False).startswith(b"%PDF")
    assert "ExampleSecret" in str(collected) and "AA:BB" in str(collected)


def test_pdf_without_reportlab():
    from ui.advisor_pdf import _sections
    from ui.advisor_print import render
    rows = build_rows([sample()], [], [])
    parts = _sections(rows, [], "", True, "SQLite", False)
    assert "ExampleSecret" not in str(parts) and "AA:BB" not in str(parts)
    assert "SQLite" in str(parts)
    assert render(parts, True).startswith(b"%PDF")
    assert "ExampleSecret" in str(_sections(rows, [], "", False, "SQLite", False))
