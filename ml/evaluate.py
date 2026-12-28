"""Evaluate classifier and full pipeline on held-out real messages."""
from __future__ import annotations

import json
from pathlib import Path

from sklearn.metrics import classification_report, confusion_matrix

from app.detectors.classifier import ScamClassifier
from app.detectors.normalize import normalize_text
from app.pipeline import AnalysisPipeline
from app.schemas import AnalyzeRequest

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(__file__).resolve().parent / "data"
MODEL_DIR = Path(__file__).resolve().parent / "model"
TEST_PATH = DATA_DIR / "heldout_real_test.jsonl"


def main() -> None:
    if not TEST_PATH.exists():
        raise RuntimeError(f"Held-out test set not found: {TEST_PATH}. Run ml/train.py first.")

    rows = [json.loads(line) for line in TEST_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    classifier = ScamClassifier(MODEL_DIR / "scam_classifier.joblib", MODEL_DIR / "model_meta.json")
    if not classifier.loaded:
        raise RuntimeError("Classifier failed to load or failed SHA-256 verification.")

    X_test = [normalize_text(r["text"]).normalized for r in rows]
    y_true = [1 if r["label"] == "scam" else 0 for r in rows]
    probs = [classifier.predict_scam_probability(x) for x in X_test]
    y_pred = [1 if (p is not None and p >= 0.5) else 0 for p in probs]

    report = classification_report(y_true, y_pred, target_names=["legitimate", "scam"], output_dict=True)
    cm = confusion_matrix(y_true, y_pred).tolist()

    # Full pipeline evaluation on held-out real data
    pipeline = AnalysisPipeline(
        rules_path=BASE_DIR / "config" / "rules.yaml",
        domains_path=BASE_DIR / "config" / "domains.yaml",
        model_dir=MODEL_DIR,
    )
    scam_total = 0
    scam_flagged = 0
    legit_total = 0
    legit_labeled_scam = 0
    errors = []

    for r in rows:
        res = pipeline.analyze(AnalyzeRequest(text=r["text"]))
        if r["label"] == "scam":
            scam_total += 1
            if res.status in ("Scam", "Suspicious"):
                scam_flagged += 1
            else:
                errors.append({"expected": "scam", "got": res.status, "score": res.risk_score, "text": r["text"][:120]})
        else:
            legit_total += 1
            if res.status == "Scam":
                legit_labeled_scam += 1
                errors.append({"expected": "legitimate", "got": res.status, "score": res.risk_score, "text": r["text"][:120]})

    summary = {
        "heldout_count": len(rows),
        "classifier_metrics": report,
        "confusion_matrix": cm,
        "pipeline_metrics": {
            "scam_total": scam_total,
            "scam_flagged_scam_or_suspicious": scam_flagged,
            "scam_catch_rate": round(scam_flagged / scam_total, 4) if scam_total else 0.0,
            "legit_total": legit_total,
            "legit_labeled_scam": legit_labeled_scam,
            "legit_false_scam_rate": round(legit_labeled_scam / legit_total, 4) if legit_total else 0.0,
        },
        "sample_errors": errors[:25],
    }

    out_json = Path(__file__).resolve().parent / "evaluation_report.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary["pipeline_metrics"], indent=2))
    print(f"Classifier Scam F1: {report['scam']['f1-score']:.4f}, Legitimate F1: {report['legitimate']['f1-score']:.4f}")
    print(f"Confusion Matrix: {cm}")
    print(f"Full report written to {out_json}")


if __name__ == "__main__":
    main()
