"""Frozen-candidate evaluation on author-published captures, not training data.

Only documented attack packets are labelled positive. Later context with
unknown ground truth is excluded. Wireshark fixtures are negative references,
not independently certified attack-free traffic.
"""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import urllib.request

import joblib
import numpy as np
import pandas as pd
from scapy.utils import PcapReader

from ai_engine.feature_schema import FEATURE_COLUMNS
from core.pcap_extractor import extract_windows_from_pcap
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, DEFAULT_MODEL_ARTIFACT_PATH, PROJECT_ROOT, compute_binary_metrics

KRACK_COMMIT = "2dc8012adc18ee1c567b428e095837d0bc0793fd"
WS_COMMIT = "a9677c9ed31f46f7a77eb83ae6eedfc364663d2f"
SOURCES = [
    ("krack_tptk", f"https://raw.githubusercontent.com/vanhoefm/krackattacks-scripts/{KRACK_COMMIT}/krackattack/example-captures/example-tptk-attack.pcapng"),
    ("wpa2_mfp_reference", f"https://raw.githubusercontent.com/wireshark/wireshark/{WS_COMMIT}/test/captures/wpa2-psk-mfp.pcapng.gz"),
    ("wpa2_ft_reference", f"https://raw.githubusercontent.com/wireshark/wireshark/{WS_COMMIT}/test/captures/wpa2-ft-psk.pcapng.gz"),
]


def annotate_tptk(frame, packet_times):
    """Map author packet numbers to extractor windows without datetime-unit assumptions."""
    if len(packet_times) < 101:
        raise ValueError("Pinned trace lacks annotated packet 101")
    first = packet_times[0]
    positive_indices = {int(packet_times[98] - first), int(packet_times[100] - first)}
    forged = int(packet_times[98] - first)
    index = (pd.to_datetime(frame.window_start, utc=True) -
             pd.Timestamp(int(first), unit="s", tz="UTC")).dt.total_seconds().astype(int)
    labelled = frame.loc[(index < forged) | index.isin(positive_indices)].copy()
    labelled["label"] = np.where(index.loc[labelled.index].isin(positive_indices), "Anomalous", "Normal")
    if not labelled.label.eq("Anomalous").any():
        raise ValueError("Không tìm thấy cửa sổ chứa các gói tấn công được tác giả chú giải.")
    return labelled


def evaluate_external(folder):
    folder = Path(folder)
    candidate_file = folder / "candidate.joblib"
    before = sha256(candidate_file.read_bytes()).hexdigest()
    models = {"baseline": joblib.load(DEFAULT_MODEL_ARTIFACT_PATH),
              "candidate": joblib.load(candidate_file)}
    cache = Path.home() / ".cache" / "wifi-independent-krack"
    cache.mkdir(parents=True, exist_ok=True)
    known_hashes = {sha256(p.read_bytes()).hexdigest() for p in (PROJECT_ROOT / "data/raw_pcaps").glob("*") if p.is_file()}
    base = pd.read_csv(DEFAULT_DATASET_PATH)
    known_features = pd.MultiIndex.from_frame(base[FEATURE_COLUMNS])
    results = []
    all_frames = []
    for name, url in SOURCES:
        path = cache / (name + (".pcapng.gz" if url.endswith(".gz") else ".pcapng"))
        if not path.exists():
            with urllib.request.urlopen(url, timeout=45) as response:
                raw = response.read(20_000_001)
            if len(raw) > 20_000_000:
                raise ValueError("External capture exceeds 20 MB limit")
            path.write_bytes(raw)
        raw = path.read_bytes()
        if path.suffix == ".gz":
            raw = gzip.decompress(raw)
        digest = sha256(raw).hexdigest()
        if digest in known_hashes:
            raise ValueError("External file is already in training-source cache")
        frame = extract_windows_from_pcap(raw, session_id=name)
        if frame.empty or frame.attrs["capture_mode"] != "802.11_monitor":
            raise ValueError("External trace lacks 802.11 frames")
        frame["label"] = "Normal"
        frame["ground_truth"] = "reference-negative; protocol test fixture, not certified benign"
        if name == "krack_tptk":
            # Author README-client.md explicitly identifies packet 99 (forged
            # message 1) and 101 (message 3 triggering reinstallation).
            times = []
            from io import BytesIO
            with PcapReader(BytesIO(raw)) as reader:
                for packet in reader:
                    times.append(float(packet.time))
            if len(times) < 101:
                raise ValueError("Pinned attack trace does not contain documented packet 101")
            frame = annotate_tptk(frame, times)
            frame["ground_truth"] = "author-documented packets 99/101; earlier handshake context; later ambiguous seconds excluded"
        overlap = pd.MultiIndex.from_frame(frame[FEATURE_COLUMNS]).isin(known_features)
        source_result = dict(source_id=name, url=url, sha256=digest, windows=len(frame),
                             positive_windows=int(frame.label.eq("Anomalous").sum()),
                             feature_overlap_windows=int(overlap.sum()), models={})
        for model_name, model in models.items():
            probs = model["pipeline"].predict_proba(frame[FEATURE_COLUMNS])[:, 1]
            predicted = probs >= model["decision_threshold"]
            score = compute_binary_metrics(frame.label.eq("Anomalous").astype(int).to_numpy(), predicted.astype(int))
            if frame.label.nunique() < 2:
                score["precision_anomalous"] = None
                score["recall_anomalous"] = None
                score["macro_f1"] = None
            if not frame.label.eq("Normal").any():
                score["false_alarm_rate"] = None
            source_result["models"][model_name] = score
            frame[model_name + "_prediction"] = np.where(predicted, "Anomalous", "Normal")
        results.append(source_result)
        all_frames.append(frame)
    if sha256(candidate_file.read_bytes()).hexdigest() != before:
        raise AssertionError("Candidate changed during external evaluation")
    report = dict(candidate_sha256=before, selection_or_fit_on_external=False,
                  provenance="Pinned author KRACK example plus Wireshark protocol fixtures",
                  caveats=["Only one independent positive trace; not a generalization guarantee.",
                           "Negative references have contextual, not certified, benign labels.",
                           "Attack-positive windows follow author packet annotations, not model predictions.",
                           "No external capture is added to training."], sources=results)
    (folder / "external_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf8")
    pd.concat(all_frames).to_csv(folder / "external_windows.csv", index=False)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return report


def publish_review(folder):
    """Export measured results only. Never deploy an externally failing candidate."""
    folder = Path(folder)
    training = json.loads((folder / "report.json").read_text(encoding="utf8"))
    external = json.loads((folder / "external_report.json").read_text(encoding="utf8"))
    if sha256((folder / "candidate.joblib").read_bytes()).hexdigest() != external["candidate_sha256"]:
        raise ValueError("Candidate artifact differs from independently evaluated version")
    if sha256(DEFAULT_MODEL_ARTIFACT_PATH.read_bytes()).hexdigest() != training["baseline_sha256"]:
        raise ValueError("Deployed baseline has changed; rerun comparison")
    review = dict(candidate_version=training["model_version"], deployed=False,
        decision="Not promoted: missed the author-documented independent KRACK event.",
        baseline=training["baseline_regression"], candidate=training["candidate_regression"],
        selected_configuration=training["winner"], selection=training["selection"],
        training_dataset_sha256=training["dataset_sha256"],
        baseline_sha256=training["baseline_sha256"], candidate_sha256=external["candidate_sha256"],
        external=external, caveats=training["caveats"])
    destination = PROJECT_ROOT / "ai_engine" / "krack_improvement.json"
    destination.write_text(json.dumps(review, ensure_ascii=False, indent=2), encoding="utf8")
    return destination


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate_folder", type=Path)
    parser.add_argument("--publish-review", action="store_true")
    args = parser.parse_args()
    evaluate_external(args.candidate_folder)
    if args.publish_review:
        print(publish_review(args.candidate_folder))
