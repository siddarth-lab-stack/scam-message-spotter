from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Optional

import joblib

logger = logging.getLogger("scam_spotter")


class ScamClassifier:
    """Loads a project-built calibrated TF-IDF + LogisticRegression model after SHA-256 verification."""

    def __init__(self, model_path: Path, meta_path: Path) -> None:
        self.model_path = model_path
        self.meta_path = meta_path
        self.version = "none"
        self.data_hash = ""
        self._model: Any = None
        self._load()

    @property
    def loaded(self) -> bool:
        return self._model is not None

    def _load(self) -> None:
        if not self.model_path.exists() or not self.meta_path.exists():
            logger.info("ML model or metadata not found; running in basic checks mode.")
            return

        try:
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            expected_sha = str(meta.get("model_sha256", ""))
            actual_sha = hashlib.sha256(self.model_path.read_bytes()).hexdigest()
            if not expected_sha or actual_sha != expected_sha:
                logger.warning("ML model SHA-256 mismatch; refusing to load untrusted model file.")
                return
            self._model = joblib.load(self.model_path)
            self.version = str(meta.get("model_version", "tfidf-lr-1.0"))
            self.data_hash = str(meta.get("data_hash", ""))
        except Exception as exc:
            logger.warning("Failed to load ML model (%s); falling back to rules and URLs.", type(exc).__name__)
            self._model = None
            self.version = "none"

    def predict_scam_probability(self, normalized_text: str) -> Optional[float]:
        if self._model is None:
            return None
        probs = self._model.predict_proba([normalized_text])[0]
        return float(probs[1])
