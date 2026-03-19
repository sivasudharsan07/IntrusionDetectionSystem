"""
model_engine.py
===============
HybridIDSEngine: Combines XGBoost (supervised) and Isolation Forest
(unsupervised) for multi-class attack classification and zero-day
anomaly detection.

Attack categories detected per dataset:
  NSL-KDD  : Normal, DoS, Probe, R2L, U2R
  CIC-IDS2017: Normal, DDoS, DoS, PortScan, Botnet, BruteForce,
               Infiltration, WebAttack, Exploit, Heartbleed
  UNSW-NB15 : Normal, Analysis, Backdoor, DoS, Exploit, Fuzzer,
               Generic, Reconnaissance, Shellcode, Worm

Author: IDS Project
Python: 3.10+
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
import xgboost as xgb
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split

logger = logging.getLogger(__name__)

# Confidence threshold below which we defer to Isolation Forest verdict
CONFIDENCE_THRESHOLD = 0.60
# Isolation Forest contamination estimate (≈ proportion of anomalies)
ISOLATION_CONTAMINATION = 0.05


class HybridIDSEngine:
    """
    Hybrid Intrusion Detection Engine.

    XGBoost handles known attack classification.
    Isolation Forest flags unknown / zero-day anomalies.

    Hybrid Decision Logic
    ---------------------
    if iso_forest.score == -1 (anomaly) AND xgb_confidence < THRESHOLD:
        final_label = "Unknown/Anomaly"
    else:
        final_label = xgb predicted class
    """

    MODEL_FILE = "ids_xgboost.joblib"
    ISO_FILE = "ids_isoforest.joblib"
    META_FILE = "ids_meta.joblib"

    def __init__(self) -> None:
        self._xgb: Optional[xgb.XGBClassifier] = None
        self._iso: Optional[IsolationForest] = None
        self._label_encoder = None        # Global LabelEncoder from preprocessor
        self._local_classes: np.ndarray = np.array([])  # classes present at train time
        self._n_classes: int = 0
        self._is_trained: bool = False

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def train(
        self,
        X: np.ndarray,
        y: np.ndarray,
        label_encoder,
        test_size: float = 0.2,
        random_state: int = 42,
    ) -> dict:
        """
        Train XGBoost and Isolation Forest on the prepared feature matrix.

        Parameters
        ----------
        X            : scaled feature matrix (output of NetworkDataEngineer)
        y            : integer-encoded labels
        label_encoder: the fitted LabelEncoder from NetworkDataEngineer
        test_size    : fraction of data reserved for evaluation
        random_state : reproducibility seed

        Returns
        -------
        metrics : dict with accuracy, f1, classification_report string
        """
        self._label_encoder = label_encoder
        # Keep track of which global label indices are present in THIS dataset
        self._local_classes = np.sort(np.unique(y))   # e.g. [5, 10, 12, 13, 16]
        self._n_classes = len(self._local_classes)

        # Remap y to consecutive 0..N-1 for XGBoost
        remap = {orig: idx for idx, orig in enumerate(self._local_classes)}
        y_local = np.vectorize(remap.__getitem__)(y)

        # Train / test split (on remapped labels)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y_local, test_size=test_size, random_state=random_state,
            stratify=y_local
        )
        logger.info(
            "Train split: %d samples  Test split: %d samples  Classes: %d",
            len(X_train), len(X_test), self._n_classes,
        )

        # ---- XGBoost Classifier ----------------------------------------
        logger.info("Training XGBoost classifier …")
        self._xgb = xgb.XGBClassifier(
            n_estimators=100,      # was 300 — 3× RAM savings with minor accuracy trade
            max_depth=4,           # was 6 — shallower trees = less memory
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            eval_metric="mlogloss",
            random_state=random_state,
            n_jobs=1,              # was -1 — avoid parallel RAM spikes
            verbosity=0,
        )
        self._xgb.fit(X_train, y_train)
        y_pred = self._xgb.predict(X_test)

        acc = accuracy_score(y_test, y_pred)
        # Build human-readable names for only the classes present in training
        present_names = [label_encoder.classes_[i] for i in self._local_classes]
        report = classification_report(
            y_test, y_pred,
            labels=list(range(self._n_classes)),
            target_names=present_names,
            zero_division=0,
        )
        cm = confusion_matrix(y_test, y_pred)

        logger.info("XGBoost Accuracy: %.4f", acc)
        logger.info("Classification Report:\n%s", report)
        logger.debug("Confusion Matrix:\n%s", cm)

        # ---- Isolation Forest ------------------------------------------
        # Train only on "Normal" samples so the forest learns the baseline
        normal_global = label_encoder.transform(["Normal"])[0]
        normal_local = remap.get(normal_global, -1)
        X_normal = X_train[y_train == normal_local]
        if len(X_normal) < 10:
            logger.warning(
                "Very few Normal samples (%d). Isolation Forest will train "
                "on all data instead.", len(X_normal)
            )
            X_normal = X_train

        logger.info(
            "Training Isolation Forest on %d Normal samples …", len(X_normal)
        )
        self._iso = IsolationForest(
            n_estimators=50,       # was 200 — 4× RAM savings
            contamination=ISOLATION_CONTAMINATION,
            random_state=random_state,
            n_jobs=1,              # was -1 — no parallel RAM spike
        )
        self._iso.fit(X_normal)

        self._is_trained = True
        metrics = {
            "accuracy": acc,
            "classification_report": report,
            "confusion_matrix": cm,
        }
        return metrics

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def predict(
        self, X: np.ndarray
    ) -> tuple[list[str], list[float], list[str]]:
        """
        Run hybrid inference on a feature matrix.

        Returns
        -------
        labels      : list of human-readable class names
        confidences : list of max-class probability scores (0-1)
        alert_types : "Normal", "Attack", or "Unknown/Anomaly"
        """
        self._check_trained()

        # XGBoost probabilities (local 0..N-1 indices)
        proba = self._xgb.predict_proba(X)               # (n, n_local_classes)
        xgb_local = np.argmax(proba, axis=1)              # local class index
        confidences = np.max(proba, axis=1).tolist()      # max probability

        # Map local indices back → global indices → human labels
        xgb_global = self._local_classes[xgb_local]       # global LabelEncoder index

        # Isolation Forest anomaly scores (-1 = anomaly, +1 = normal)
        iso_preds = self._iso.predict(X)

        # Determine global index for "Normal"
        normal_global = self._label_encoder.transform(["Normal"])[0]
        labels, alert_types = [], []
        for global_cls, conf, iso in zip(xgb_global, confidences, iso_preds):
            if iso == -1 and conf < CONFIDENCE_THRESHOLD:
                labels.append("Unknown/Anomaly")
                alert_types.append("Unknown/Anomaly")
            else:
                label = self._label_encoder.inverse_transform([global_cls])[0]
                labels.append(label)
                alert_types.append(
                    "Normal" if global_cls == normal_global else "Attack"
                )

        return labels, confidences, alert_types

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, model_dir: str | Path) -> None:
        """Save XGBoost, Isolation Forest, and metadata to model_dir."""
        model_dir = Path(model_dir)
        os.makedirs(model_dir, exist_ok=True)
        joblib.dump(self._xgb, model_dir / self.MODEL_FILE)
        joblib.dump(self._iso, model_dir / self.ISO_FILE)
        joblib.dump(
            {
                "label_encoder": self._label_encoder,
                "local_classes": self._local_classes,
                "n_classes": self._n_classes,
                "is_trained": self._is_trained,
            },
            model_dir / self.META_FILE,
        )
        logger.info("Models saved → %s", model_dir)

    @classmethod
    def load(cls, model_dir: str | Path) -> "HybridIDSEngine":
        """Load a previously saved HybridIDSEngine from model_dir."""
        model_dir = Path(model_dir)
        engine = cls.__new__(cls)
        engine._xgb = joblib.load(model_dir / cls.MODEL_FILE)
        engine._iso = joblib.load(model_dir / cls.ISO_FILE)
        meta = joblib.load(model_dir / cls.META_FILE)
        engine._label_encoder = meta["label_encoder"]
        engine._local_classes = meta["local_classes"]
        engine._n_classes = meta["n_classes"]
        engine._is_trained = meta["is_trained"]
        logger.info("Models loaded ← %s", model_dir)
        return engine

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _check_trained(self) -> None:
        if not self._is_trained or self._xgb is None:
            raise RuntimeError(
                "Engine not trained. Call train() first or load saved models."
            )
