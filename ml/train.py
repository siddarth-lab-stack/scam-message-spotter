"""Train calibrated TF-IDF (word 1-2 + char 3-5) + LogisticRegression scam classifier."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import FeatureUnion, Pipeline

from app.detectors.normalize import normalize_text

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(__file__).resolve().parent / "data"
MODEL_DIR = Path(__file__).resolve().parent / "model"
UCI_PATH = DATA_DIR / "SMSSpamCollection"
SYN_PATH = DATA_DIR / "indian_synthetic.jsonl"


def load_uci_dataset(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        if "\t" not in line:
            continue
        raw_label, text = line.split("\t", 1)
        label = "scam" if raw_label.strip().lower() == "spam" else "legitimate"
        rows.append(
            {
                "id": f"uci-{idx+1}",
                "text": text.strip(),
                "label": label,
                "source": "uci_sms_spam",
                "synthetic": False,
                "template_group": f"uci-{idx+1}",
            }
        )
    return rows


def load_synthetic_dataset(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def deduplicate_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for r in rows:
        norm = normalize_text(r["text"]).normalized
        if norm not in seen:
            seen.add(norm)
            deduped.append(r)
    return deduped


def main() -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    uci_rows = deduplicate_rows(load_uci_dataset(UCI_PATH))
    syn_rows = deduplicate_rows(load_synthetic_dataset(SYN_PATH))

    if not uci_rows and not syn_rows:
        raise RuntimeError("No training data found in ml/data/.")

    # Split real UCI data cleanly (80% train, 20% held-out test; synthetic used for training only)
    groups = [r["template_group"] for r in uci_rows]
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(uci_rows, groups=groups))

    uci_train = [uci_rows[i] for i in train_idx]
    uci_test = [uci_rows[i] for i in test_idx]

    # Save held-out real test split so evaluate.py evaluates on unseen real messages
    test_path = DATA_DIR / "heldout_real_test.jsonl"
    with test_path.open("w", encoding="utf-8") as fh:
        for r in uci_test:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    train_rows = uci_train + syn_rows
    X_train = [normalize_text(r["text"]).normalized for r in train_rows]
    y_train = [1 if r["label"] == "scam" else 0 for r in train_rows]
    sample_weights = [5.0 if r.get("synthetic") else 1.0 for r in train_rows]

    features = FeatureUnion(
        [
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, sublinear_tf=True)),
        ]
    )
    base_lr = LogisticRegression(max_iter=1000, C=1.5)
    clf = CalibratedClassifierCV(base_lr, cv=5, method="sigmoid")
    pipe = Pipeline([("features", features), ("clf", clf)])
    pipe.fit(X_train, y_train, clf__sample_weight=sample_weights)

    model_path = MODEL_DIR / "scam_classifier.joblib"
    joblib.dump(pipe, model_path)

    model_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
    data_hash_input = "\n".join(sorted(f"{r['label']}:{r['text']}" for r in train_rows)).encode("utf-8")
    data_hash = hashlib.sha256(data_hash_input).hexdigest()

    meta = {
        "model_version": "tfidf-lr-1.0",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "data_hash": data_hash,
        "model_sha256": model_sha256,
        "train_counts": {
            "total": len(train_rows),
            "uci_real": len(uci_train),
            "indian_synthetic": len(syn_rows),
            "scam": sum(y_train),
            "legitimate": len(y_train) - sum(y_train),
        },
        "heldout_real_test_count": len(uci_test),
    }
    meta_path = MODEL_DIR / "model_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Saved model to {model_path}")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
