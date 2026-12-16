"""Optional local scan snapshots. Store names only when requested and always hash device addresses."""
from contextlib import closing
from dataclasses import dataclass
from hashlib import blake2b
import json
from pathlib import Path
import secrets
import sqlite3

from config.security_rules import (
    AUTH_STRENGTH_RANK, ENCRYPTION_STRENGTH_RANK, PMF_SCORES, WPS_SCORES,
)

DB = Path(__file__).resolve().parents[1] / "data" / "scan_history.sqlite3"
FIELDS = ("authentication", "encryption", "pmf_status", "wps_status")


def trackable(ap):
    """Temporary macOS addresses must never join observations across scans."""
    address = (ap.get("bssid") or "").strip().lower()
    return bool(address and address not in {"unknown", "n/a", "00:00:00:00:00:00"}
                and not (ap.get("source") == "live_macos" and address.startswith("02:ca:fe:00:")))


def is_stale(scan):
    """Honor explicit scan status while accepting snapshots from older versions."""
    return scan.get("scan_status") == "unconfirmed" if "scan_status" in scan else bool(scan.get("refresh_warning"))


def observation(ap):
    """Store measurements separately from the four fields compared by the history table."""
    values = {k: ap[k] for k in FIELDS}
    for field in ("signal_percent", "channel", "band", "radio_type", "evidence", "score"):
        if field in ap:
            values[field] = ap[field]
    return values


def record(scan, path=DB, *, store_ssid=False):
    """Compare only observations of the same AP from the same scan source."""
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, salt BLOB)")
        db.execute("INSERT OR IGNORE INTO settings VALUES(1, ?)", (secrets.token_bytes(32),))
        salt = db.execute("SELECT salt FROM settings WHERE id=1").fetchone()[0]
        db.execute("""CREATE TABLE IF NOT EXISTS scans
                   (id INTEGER PRIMARY KEY, source TEXT, stamp TEXT, total INTEGER,
                    high INTEGER, changed INTEGER, snapshot TEXT)""")
        source = scan["scan_mode"]
        row = db.execute("SELECT snapshot FROM scans WHERE source=? ORDER BY id DESC LIMIT 1",
                         (source,)).fetchone()
        previous = json.loads(row[0]) if row else {}
        current, changes = {}, []
        for ap in scan["scored_networks"]:
            address = ap.get("bssid", "").strip().lower()
            if not trackable(ap):
                continue
            token = blake2b(address.encode(), key=salt, digest_size=16).hexdigest()
            current[token] = observation(ap)
            if is_stale(scan):
                current[token]["unconfirmed"] = True
            if store_ssid:
                current[token]["ssid"] = ap.get("ssid") or ""
            if token in previous:
                diff = [f"{k}: {previous[token][k]} → {ap[k]}" for k in FIELDS
                        if previous[token][k] != ap[k]]
                if diff:
                    changes.append(f"{address} · " + ", ".join(diff))
        summary = scan["summary"]
        cursor = db.execute("INSERT INTO scans(source, stamp, total, high, changed, snapshot) VALUES(?,?,?,?,?,?)",
                   (source, scan["scanned_at"], summary["total_aps"], summary["high_risk_count"],
                    len(changes), json.dumps(current)))
        db.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT 100)")
        scan["history_id"] = cursor.lastrowid
        return changes


def prior_observations(scan, path=None, *, with_stamps=False):
    """Return earlier snapshots and per-row join keys; never expose keys to the UI."""
    path = DB if path is None else path
    if not scan.get("history_id") or not path.exists():
        return [], []
    with closing(sqlite3.connect(path)) as db:
        row = db.execute("SELECT salt FROM settings WHERE id=1").fetchone()
        if not row:
            return [], []
        keys = []
        for ap in scan["scored_networks"]:
            address = ap.get("bssid", "").strip().lower()
            keys.append(blake2b(address.encode(), key=row[0], digest_size=16).hexdigest()
                        if trackable(ap) else None)
        raw = db.execute("SELECT snapshot, stamp FROM scans WHERE source=? AND id<? ORDER BY id DESC LIMIT 60",
                         (scan["scan_mode"], scan["history_id"]))
        history = [(stamp, json.loads(snapshot)) if with_stamps else json.loads(snapshot)
                   for snapshot, stamp in raw]
    return list(reversed(history)), keys


@dataclass
class Snapshot:
    id: int
    stamp: str
    total: int
    high: int
    aps: dict


@dataclass
class Comparison:
    added: set
    missing: set
    changed: dict
    weaker: set


RANKS = dict(zip(FIELDS, (AUTH_STRENGTH_RANK, ENCRYPTION_STRENGTH_RANK, PMF_SCORES, WPS_SCORES)))
LABELS = dict(zip(FIELDS, ("Xác thực", "Mã hóa", "PMF", "WPS")))


def compare(before: Snapshot, after: Snapshot) -> Comparison:
    old, new = before.aps, after.aps
    changed, weaker = {}, set()
    for token in old.keys() & new.keys():
        for field, ranks in RANKS.items():
            left, right = old[token][field], new[token][field]
            if left == right:
                continue
            changed.setdefault(token, []).append(f"{LABELS[field]}: {left} → {right}")
            if "Unknown" not in (left, right) and left in ranks and right in ranks:
                if ranks[right] < ranks[left]:
                    weaker.add(token)
    return Comparison(new.keys() - old.keys(), old.keys() - new.keys(), changed, weaker)


def recent(source, path=DB):
    if not path.exists():
        return []
    with closing(sqlite3.connect(path)) as db:
        rows = db.execute("SELECT id, stamp, total, high, snapshot FROM scans "
                          "WHERE source=? ORDER BY id DESC", (source,))
        return [Snapshot(i, stamp, total, high, json.loads(raw))
                for i, stamp, total, high, raw in rows]


def clear(source, through_id, path=DB):
    """Keep other sources and any scans recorded after the confirmation was shown."""
    if not path.exists():
        return 0
    with closing(sqlite3.connect(path)) as db, db:
        return db.execute("DELETE FROM scans WHERE source=? AND id<=?", (source, through_id)).rowcount
