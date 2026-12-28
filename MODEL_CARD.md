# Model Card: Scam Message Spotter (`tfidf-lr-1.0`)

## Model Overview
- **Architecture**: `FeatureUnion` of TF-IDF word n-grams (`1–2`) and character-wb n-grams (`3–5`), followed by `CalibratedClassifierCV(LogisticRegression, cv=5, method="sigmoid")`.
- **Task**: Binary classification (`scam` vs `legitimate`). `Suspicious` and `Inconclusive` verdicts are produced by the scoring and fusion layer, not by training labels.
- **Intended Use**: Advisory risk-scoring component inside the Scam Message Spotter pipeline for SMS, WhatsApp, email, and social media text in English, Hinglish, and Hindi.

## Training & Evaluation Data
- **Real Starting Dataset**: Public **UCI SMS Spam Collection** (5,159 deduplicated messages: 4,127 in training split, 1,032 in held-out real test split).
- **Synthetic Indian Seed Dataset**: 36 clearly tagged synthetic Indian scam and legitimate messages (`ml/data/indian_synthetic.jsonl`, `synthetic: true`), used for training only and never in the held-out test set.
- **Known Data Gap**: The 500+ real, anonymized, consented Indian messages specified in SRS Section 7.4 have **not yet been collected**. Generalization to real-world Indian SMS/WhatsApp traffic outside the synthetic seed patterns is **untested**.

## Measured Results (Held-Out Real UCI Split, n = 1,032)
*(Measured from `ml/evaluation_report.json` after `ml/evaluate.py`.)*
- **Classifier alone**:
  - Scam F1: `0.9670`, Legitimate F1: `0.9950`
  - Confusion matrix: `[[891, 2], [7, 132]]`
- **Full pipeline**:
  - Genuine messages labeled `Scam`: `0.0%` (`0 / 893`, meets the `<= 2%` target).
  - Held-out UCI spam catch rate (`Scam` or `Suspicious`): `90.65%` (`126 / 139`, below the `95%` target because UK ringtone/dating spam in UCI does not trigger India-specific scam rules, so `0.35 * ml` alone can land in `25–29` when no rule fires).

## Limitations & Safety Boundaries
- Does not analyze screenshots, audio/calls, or attachments.
- Never opens, fetches, or DNS-resolves links.
- Unsupported scripts/languages never receive a `Safe` verdict.
- Loaded only after verifying the `.joblib` file's SHA-256 against `ml/model/model_meta.json`.
