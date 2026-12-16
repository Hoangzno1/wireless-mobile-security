"""Evaluate frozen traffic_model on labeled WPA3 traffic. See docs/wpa3_external/README.md."""
from datetime import datetime, timezone
import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import numpy as np
import pandas as pd

from ai_engine.feature_schema import FEATURE_COLUMNS, validate_feature_dataframe
from ai_engine.predictor import DEFAULT_MODEL_PATH, load_model_bundle
from ml_pipeline.prepare_dataset import WANTED_AWID3_COLS, _aggregate_completed_seconds
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, split_by_session
from ml_pipeline.traffic_review import rates

REPO = "https://github.com/hsngccu/WPA3-dataset"
THRESHOLDS = (0.50, 0.41)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for data in iter(lambda: f.read(1048576), b""):
            h.update(data)
    return h.hexdigest()


def load_campaign(z, folder):
    names = sorted(n for n in z.namelist() if n.endswith(".csv")
                   and "/The_WPA3_Dataset_csv/" + folder + "/" in n)
    if not names:
        raise ValueError("Missing " + folder)
    pieces = []
    for name in names:
        with z.open(name) as f:
            pieces.append(pd.read_csv(f, usecols=sorted(WANTED_AWID3_COLS), dtype=str))
    rows = pd.concat(pieces, ignore_index=True)
    return rows, len(names)


def paired_deauth(directory):
    """Match the published labels to the radio frames by frame number, with timestamp checks."""
    from scapy.utils import RawPcapReader

    columns = sorted((WANTED_AWID3_COLS - {"wlan.bssid", "wlan.ta", "wlan_radio.signal_dbm"})
                     | {"frame.number", "frame.time_relative", "radiotap.dbm_antsignal"})
    df = pd.read_csv(directory / "Deauth.csv", usecols=columns, dtype=str)
    np.testing.assert_array_equal(pd.to_numeric(df["frame.number"]), np.arange(1, len(df)+1))
    macs = {}
    times = []
    types = []
    subs = []
    addresses = []
    senders = []
    with RawPcapReader(str(directory / "Deauth.pcap")) as reader:
        if reader.linktype != 127:
            raise ValueError("Expected IEEE 802.11 with radiotap")
        for data, meta in reader:
            times.append(meta.sec + meta.usec / (1e9 if reader.nano else 1e6))
            header_size = int.from_bytes(data[2:4], "little")
            fc = data[header_size]
            typ = (fc >> 2) & 3
            types.append(typ)
            subs.append(fc >> 4)
            if typ in (0, 2) and len(data) >= header_size + 24:
                ds = data[header_size + 1] & 3
                addr = header_size + (16, 4, 10, 10)[ds]
                bssid = data[addr:addr+6]
                sender = data[header_size+10:header_size+16]
                addresses.append(macs.setdefault(bssid, bssid.hex(":")))
                senders.append(macs.setdefault(sender, sender.hex(":")))
            else:
                addresses.append(None)
                senders.append(None)
    if len(times) != len(df):
        raise ValueError(f"Capture {len(times)} differs from CSV {len(df)}")
    rel_error = np.abs(np.asarray(times) - times[0] - pd.to_numeric(df["frame.time_relative"]).to_numpy())
    if not np.isfinite(rel_error).all() or rel_error.max() > 0.001:
        raise ValueError(f"Frame alignment mismatch {rel_error.max()}")
    np.testing.assert_array_equal(pd.to_numeric(df["wlan.fc.type"]), types)
    np.testing.assert_array_equal(pd.to_numeric(df["wlan.fc.subtype"]), subs)
    df["frame.time_epoch"] = times
    df["wlan.ta"] = senders
    df["wlan.bssid"] = addresses
    df["wlan_radio.signal_dbm"] = df["radiotap.dbm_antsignal"].str.split(",").str[0]
    return df, float(rel_error.max())


def windows(raw, name, kind, file_count, *, expected_label=None):
    timestamp = pd.to_numeric(raw["frame.time_epoch"], errors="raise")
    if not timestamp.between(1e9, 2e9).all():
        raise ValueError("Check timestamps")
    labels = raw["Label"].str.strip()
    if labels.isna().any() or labels.eq("").any():
        raise ValueError("Missing reference labels")
    counts = labels.value_counts().to_dict()
    expected = expected_label or {"KRACK_DG": "Downgrade", "DG": "Downgrade",
                "BF": "BeaconFlood"}.get(name, "Deauth")
    if set(counts) != {"Normal", expected}:
        raise ValueError(f"Verify {name}: {counts}")
    raw = raw.assign(epoch_sec=np.floor(timestamp).astype("int64"), time_sort=timestamp)
    for col in ("wlan.fc.type", "wlan.fc.subtype", "wlan.fc.retry"):
        if pd.to_numeric(raw[col], errors="coerce").isna().any():
            raise ValueError(f"Invalid {name} {col} values")
    raw = raw.sort_values("time_sort", kind="stable")
    raw["Label"] = np.where(raw.Label.str.strip().eq("Normal"), "Normal",
                            "Krack" if kind == "KRACK_EAPOL" else "Deauth")
    start = int(raw.epoch_sec.min())
    stamp = datetime.fromtimestamp(start, tz=timezone.utc)
    reduced = pd.DataFrame(_aggregate_completed_seconds(raw, name, start, stamp))
    reduced["session_id"] = "external_" + name
    reduced["source_id"] = name
    reduced["label_reference"] = "Published Label, any positive frame in UTC second"
    targets = raw.Label.ne("Normal").groupby(raw.epoch_sec).any()
    np.testing.assert_array_equal(targets.to_numpy(), reduced.label.eq("Anomalous").to_numpy())
    # The aggregator accepts AWID labels. Restore the actual published attack
    # after checking the binary targets independently at one-second resolution.
    if expected != "Deauth":
        reduced.loc[reduced.label.eq("Anomalous"), "attack_type"] = expected
    assert int(reduced.packet_rate.sum()) == len(raw)
    audit = dict(files=file_count, labels=counts, packets=len(raw), windows=len(reduced),
                 start=stamp.isoformat(), span=int(raw.epoch_sec.max()-start+1),
                 positives=int(targets.sum()), source_type=expected,
                 has_eapol=int(((reduced.eapol_ratio > 0) & reduced.label.eq("Anomalous")).sum()),
                 has_deauth=int(((reduced.deauth_ratio > 0) & reduced.label.eq("Anomalous")).sum()),
                 present={key: int(raw[key].notna().sum()) for key in sorted(WANTED_AWID3_COLS)})
    return reduced, audit


def overlap(data, reference):
    keys = pd.MultiIndex.from_frame(reference[FEATURE_COLUMNS])
    return pd.MultiIndex.from_frame(data[FEATURE_COLUMNS]).isin(keys)


def evaluate(inputs, out):
    original = pd.read_csv(DEFAULT_DATASET_PATH)
    train, _ = split_by_session(original)
    model = load_model_bundle()
    audit = {"model": model["model_version"], "model_sha256": sha(DEFAULT_MODEL_PATH),
             "reference_sha256": sha(DEFAULT_DATASET_PATH), "repo": REPO,
             "reference_size": len(original), "training_size": len(train)}
    frames = []
    with ZipFile(inputs / "WPA3-dataset-main.zip") as z:
        audit["repo_revision"] = z.comment.decode(errors="replace")
        audit["zip_sha256"] = sha(inputs / "WPA3-dataset-main.zip")
        for folder, tag, kind in [("8. KRACK_DG", "KRACK_DG", "KRACK_EAPOL"),
                                  ("2. Deauth", "Deauth", "Deauth_Disassoc")]:
            raw, count = load_campaign(z, folder)
            frame, audit[tag] = windows(raw, tag, kind, count)
            frames.append(frame)
            del raw
    if (inputs / "Deauth.csv").is_file() and (inputs / "Deauth.pcap").is_file():
        raw, delta = paired_deauth(inputs)
        frame, audit["WPA3_Deauth"] = windows(raw, "WPA3_Deauth", "Deauth_Disassoc", 1)
        audit["WPA3_Deauth"].update(doi="10.17632/cxx5t5nw7z.3", max_alignment_error_s=delta,
                                     csv_sha256=sha(inputs/"Deauth.csv"), pcap_sha256=sha(inputs/"Deauth.pcap"))
        frames.append(frame)
        del raw
    data = pd.concat(frames, ignore_index=True)
    x = validate_feature_dataframe(data[FEATURE_COLUMNS])
    data["shared_training"] = overlap(data, train)
    data["shared_original"] = overlap(data, original)
    data["probability"] = model["pipeline"].predict_proba(x)[:, 1]
    audit["shared_training"] = int(data.shared_training.sum())
    audit["shared_original"] = int(data.shared_original.sum())
    predicted_group = model["attack_type_pipeline"].predict(x)
    summary = []
    for t in THRESHOLDS:
        column = f"prediction_{t:.2f}"
        detection = data.probability >= t
        data[column] = np.where(detection, "Anomalous", "Normal")
        data[f"type_{t:.2f}"] = np.where(detection, predicted_group, "Normal")
        correct = detection & (predicted_group == data.attack_type)
        for tag in [*data.source_id.unique(), "combined"]:
            keep = data.source_id.eq(tag) if tag != "combined" else data.source_id.notna()
            for scope, mask in [("all", keep), ("unseen", keep & ~data.shared_original)]:
                y = data.loc[mask, "label"].eq("Anomalous").to_numpy()
                flag = detection[mask].to_numpy()
                row = dict(source=tag, scope=scope, threshold=t, count=len(y),
                           positives=int(y.sum()), alerts=int(flag.sum()),
                           tp=int((y & flag).sum()), tn=int((~y & ~flag).sum()),
                           fp=int((~y & flag).sum()), fn=int((y & ~flag).sum()),
                           correct_type=int(correct[mask].sum()) if tag in ("Deauth", "WPA3_Deauth") else None,
                           krack_predictions=int((mask & detection & data.label.eq("Anomalous")
                                                  & (predicted_group == "KRACK_EAPOL")).sum()))
                if len(set(y)) == 2:
                    row.update(rates(y, flag), accuracy=float((y == flag).mean()))
                summary.append(row)
    out.mkdir(exist_ok=True, parents=True)
    data.to_csv(out / "predictions.csv", index=False)
    data[["session_id", "window_start", *FEATURE_COLUMNS, "label", "source_id",
          "label_reference"]].to_csv(out / "external_validation.csv", index=False)
    pd.DataFrame(summary).to_csv(out / "scores.csv", index=False)
    (out / "audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    return audit, summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("--out", type=Path, default=Path("docs/wpa3_external"))
    args = parser.parse_args()
    print(json.dumps(evaluate(args.inputs, args.out), indent=2))
