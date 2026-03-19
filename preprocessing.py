"""
preprocessing.py
================
NetworkDataEngineer: Unified preprocessor for NSL-KDD, CIC-IDS2017, and UNSW-NB15
datasets. Maps disparate schemas into a common Global Feature Vector, handles
missing values, encodes categoricals, and scales numeric features.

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
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Global Feature Vector column names (canonical representation)
# ---------------------------------------------------------------------------
GLOBAL_FEATURES = [
    "duration",       # Connection / flow duration
    "src_bytes",      # Bytes from source
    "dst_bytes",      # Bytes to destination
    "total_fwd_pkts", # Forward (source→dest) packet count
    "total_bwd_pkts", # Backward (dest→source) packet count
    "proto_tcp",      # One-hot: protocol is TCP
    "proto_udp",      # One-hot: protocol is UDP
    "proto_icmp",     # One-hot: protocol is ICMP
    "proto_other",    # One-hot: any other protocol
]

# Minimum set of columns required to recognise a synthetic/universal CSV
_SYNTHETIC_MARKERS = {"duration", "src_bytes", "dst_bytes", "proto_tcp", "proto_udp"}

# ---------------------------------------------------------------------------
# Attack-category → unified label mappings
# ---------------------------------------------------------------------------
# NSL-KDD: 22 named attacks across 4 families + "normal"
NSL_KDD_LABEL_MAP = {
    "normal": "Normal",
    # DoS
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS",
    # Probe
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe", "satan": "Probe",
    # R2L
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L", "multihop": "R2L",
    "phf": "R2L", "spy": "R2L", "warezclient": "R2L", "warezmaster": "R2L",
    # U2R
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R", "rootkit": "U2R",
}

# CIC-IDS2017: file-level labels (raw Label column, strip spaces)
CIC_LABEL_MAP = {
    "benign": "Normal",
    "ddos": "DDoS",
    "dos goldeneye": "DoS",
    "dos hulk": "DoS",
    "dos slowhttptest": "DoS",
    "dos slowloris": "DoS",
    "heartbleed": "Exploit",
    "portscan": "PortScan",
    "bot": "Botnet",
    "ftp-patator": "BruteForce",
    "ssh-patator": "BruteForce",
    "infiltration": "Infiltration",
    "web attack \ufffd brute force": "WebAttack",
    "web attack \ufffd sql injection": "WebAttack",
    "web attack \ufffd xss": "WebAttack",
    # Unicode mojibake variant (latin1-decoded)
    "web attack ï¿½ brute force": "WebAttack",
    "web attack ï¿½ sql injection": "WebAttack",
    "web attack ï¿½ xss": "WebAttack",
}

# UNSW-NB15: attack_cat column
UNSW_LABEL_MAP = {
    "normal": "Normal",
    "analysis": "Analysis",
    "backdoor": "Backdoor",
    "dos": "DoS",
    "exploits": "Exploit",
    "fuzzers": "Fuzzer",
    "generic": "Generic",
    "reconnaissance": "Reconnaissance",
    "shellcode": "Shellcode",
    "worms": "Worm",
}

# All possible unified labels (used to build consistent LabelEncoder)
ALL_UNIFIED_LABELS = sorted({
    "Normal", "DoS", "Probe", "R2L", "U2R", "DDoS", "PortScan",
    "Botnet", "BruteForce", "Infiltration", "WebAttack", "Exploit",
    "Analysis", "Backdoor", "Fuzzer", "Generic", "Reconnaissance",
    "Shellcode", "Worm", "Unknown",
})


# ---------------------------------------------------------------------------
# Schema-specific column mappers
# ---------------------------------------------------------------------------

def _map_synthetic(df: pd.DataFrame) -> pd.DataFrame:
    """
    Handle pre-generated synthetic / universal CSVs whose columns already
    match GLOBAL_FEATURES (both the 9-col basic version and the 28-col
    expanded version).  Unknown extra columns are silently ignored.
    """
    out = pd.DataFrame(index=df.index)
    cols = {str(c).strip().lower(): c for c in df.columns}
    for col in GLOBAL_FEATURES:
        if col.lower() in cols:
            out[col] = pd.to_numeric(df[cols[col.lower()]], errors="coerce")
        else:
            out[col] = 0.0          # fill absent columns with 0
    # Label column
    if "label" in cols:
        raw = df[cols["label"]].astype(str).str.strip()
        # Map to unified labels — pass through if already unified
        out["raw_label"] = raw.apply(
            lambda l: l if l in ALL_UNIFIED_LABELS else "Unknown"
        )
    return out


def _map_nsl_kdd(df: pd.DataFrame) -> pd.DataFrame:
    """Map NSL-KDD (43-col TXT/ARFF) columns to Global Feature Vector."""
    NSL_KDD_COLUMNS = [
        "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
        "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
        "num_compromised", "root_shell", "su_attempted", "num_root",
        "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
        "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
        "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
        "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
        "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
        "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
        "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
        "dst_host_srv_rerror_rate", "label", "difficulty",
    ]
    # Headerless mapping if all columns are ints
    if all(isinstance(c, int) or str(c).isdigit() for c in df.columns):
        n_cols = min(df.shape[1], len(NSL_KDD_COLUMNS))
        df.columns = NSL_KDD_COLUMNS[:n_cols] + list(df.columns[n_cols:])
    else:
        df.columns = [str(c).strip().lower() for c in df.columns]

    out = pd.DataFrame(index=df.index)
    out["duration"] = pd.to_numeric(df.get("duration", 0), errors="coerce")
    out["src_bytes"] = pd.to_numeric(df.get("src_bytes", 0), errors="coerce")
    out["dst_bytes"] = pd.to_numeric(df.get("dst_bytes", 0), errors="coerce")
    out["total_fwd_pkts"] = 0.0   # NSL-KDD has no directional pkt count; use 0
    out["total_bwd_pkts"] = 0.0
    
    proto = df.get("protocol_type", pd.Series(["other"] * len(df), index=df.index))
    proto = proto.astype(str).str.lower().str.strip()
    
    out["proto_tcp"] = (proto == "tcp").astype(int)
    out["proto_udp"] = (proto == "udp").astype(int)
    out["proto_icmp"] = (proto == "icmp").astype(int)
    out["proto_other"] = (~proto.isin(["tcp", "udp", "icmp"])).astype(int)
    # Label mapping
    if "label" in df.columns:
        raw_label = df["label"].astype(str).str.lower().str.strip()
        out["raw_label"] = raw_label.map(NSL_KDD_LABEL_MAP).fillna("Unknown")
    return out


def _map_cic_ids2017(df: pd.DataFrame) -> pd.DataFrame:
    """Map CIC-IDS2017 (79-col CSV) to Global Feature Vector."""
    df.columns = [str(c).strip().lower() for c in df.columns]

    out = pd.DataFrame(index=df.index)
    out["duration"] = pd.to_numeric(df.get("flow duration", 0), errors="coerce")
    out["src_bytes"] = pd.to_numeric(
        df.get("total length of fwd packets", df.get("fwd packet length mean", 0)),
        errors="coerce",
    )
    out["dst_bytes"] = pd.to_numeric(
        df.get("total length of bwd packets", df.get("bwd packet length mean", 0)),
        errors="coerce",
    )
    out["total_fwd_pkts"] = pd.to_numeric(df.get("total fwd packets", 0), errors="coerce")
    out["total_bwd_pkts"] = pd.to_numeric(df.get("total backward packets", 0), errors="coerce")
    
    out["proto_tcp"] = 0
    out["proto_udp"] = 0
    out["proto_icmp"] = 0
    out["proto_other"] = 1
    
    if "label" in df.columns:
        raw = df["label"].astype(str).str.lower().str.strip()
        out["raw_label"] = raw.map(CIC_LABEL_MAP).fillna("Unknown")
    return out


def _map_unsw_nb15(df: pd.DataFrame) -> pd.DataFrame:
    """Map UNSW-NB15 (45-col CSV) to Global Feature Vector."""
    df.columns = [str(c).strip().lstrip("\ufeff").lstrip("ï»¿").lower() for c in df.columns]

    out = pd.DataFrame(index=df.index)
    out["duration"] = pd.to_numeric(df.get("dur", 0), errors="coerce")
    out["src_bytes"] = pd.to_numeric(df.get("sbytes", 0), errors="coerce")
    out["dst_bytes"] = pd.to_numeric(df.get("dbytes", 0), errors="coerce")
    out["total_fwd_pkts"] = pd.to_numeric(df.get("spkts", 0), errors="coerce")
    out["total_bwd_pkts"] = pd.to_numeric(df.get("dpkts", 0), errors="coerce")
    
    proto = df.get("proto", pd.Series(["other"] * len(df), index=df.index))
    proto = proto.astype(str).str.lower().str.strip()
    
    out["proto_tcp"] = (proto == "tcp").astype(int)
    out["proto_udp"] = (proto == "udp").astype(int)
    out["proto_icmp"] = (proto == "icmp").astype(int)
    out["proto_other"] = (~proto.isin(["tcp", "udp", "icmp"])).astype(int)
    
    if "attack_cat" in df.columns:
        raw = df["attack_cat"].astype(str).str.lower().str.strip()
        out["raw_label"] = raw.map(UNSW_LABEL_MAP).fillna("Unknown")
    elif "label" in df.columns:
        out["raw_label"] = df["label"].astype(str).str.strip().apply(
            lambda x: "Normal" if x == "0" else "Attack"
        )
    return out


# ---------------------------------------------------------------------------
# Main Preprocessor Class
# ---------------------------------------------------------------------------

class NetworkDataEngineer:
    """
    Unified preprocessor for NSL-KDD, CIC-IDS2017, and UNSW-NB15 datasets.

    Workflow:
        eng = NetworkDataEngineer()
        X_train, y_train = eng.fit_transform(df, dataset="nsl-kdd")
        X_test, y_test   = eng.transform(df_test, dataset="nsl-kdd")
        eng.save("models/preprocessor.joblib")

        eng2 = NetworkDataEngineer.load("models/preprocessor.joblib")
    """

    SUPPORTED_DATASETS = {"nsl-kdd", "cic-ids2017", "unsw-nb15", "synthetic"}

    def __init__(self) -> None:
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self._is_fitted = False
        # Pre-fit label encoder on ALL known labels so inference is stable
        self.label_encoder.fit(ALL_UNIFIED_LABELS)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def fit_transform(
        self, df: pd.DataFrame, dataset: str
    ) -> tuple[np.ndarray, np.ndarray]:
        """
        Map, clean, encode, and scale df, fitting internal transformers.

        Returns
        -------
        X : np.ndarray  shape (n_samples, len(GLOBAL_FEATURES))
        y : np.ndarray  shape (n_samples,)  integer-encoded labels
        """
        dataset = self._validate_dataset(dataset)
        mapped = self._map(df, dataset)
        X, y = self._split_Xy(mapped, has_label=True)
        X = self._impute(X)
        self.scaler.fit(X)
        X_scaled = self.scaler.transform(X)
        self._is_fitted = True
        logger.info(
            "fit_transform: dataset=%s  rows=%d  features=%d  classes=%s",
            dataset, X_scaled.shape[0], X_scaled.shape[1], list(np.unique(y)),
        )
        return X_scaled, y

    def transform(
        self, df: pd.DataFrame, dataset: str, has_label: bool = False
    ) -> tuple[np.ndarray, Optional[np.ndarray]]:
        """
        Transform new data using fitted scaler.

        Parameters
        ----------
        df        : raw DataFrame (any of the three schemas)
        dataset   : one of {"nsl-kdd", "cic-ids2017", "unsw-nb15"}
        has_label : if True, the label column is expected and returned

        Returns
        -------
        X         : scaled feature matrix
        y         : integer labels or None if has_label=False
        """
        if not self._is_fitted:
            raise RuntimeError(
                "Preprocessor is not fitted. Call fit_transform() first "
                "or load a saved preprocessor."
            )
        dataset = self._validate_dataset(dataset)
        mapped = self._map(df, dataset)
        X, y = self._split_Xy(mapped, has_label=has_label)
        X = self._impute(X)
        X_scaled = self.scaler.transform(X)
        return X_scaled, y

    def decode_labels(self, y_int: np.ndarray) -> list[str]:
        """Convert integer-encoded labels back to human-readable strings."""
        return list(self.label_encoder.inverse_transform(y_int))

    def encode_label(self, label: str) -> int:
        """Encode a single human-readable label to its integer class index."""
        return int(self.label_encoder.transform([label])[0])

    def save(self, path: str | Path) -> None:
        """Persist the fitted preprocessor to disk using joblib."""
        os.makedirs(Path(path).parent, exist_ok=True)
        joblib.dump(
            {
                "scaler": self.scaler,
                "label_encoder": self.label_encoder,
                "is_fitted": self._is_fitted,
            },
            path,
        )
        logger.info("Preprocessor saved → %s", path)

    @classmethod
    def load(cls, path: str | Path) -> "NetworkDataEngineer":
        """Load a previously saved preprocessor from disk."""
        state = joblib.load(path)
        eng = cls.__new__(cls)
        eng.scaler = state["scaler"]
        eng.label_encoder = state["label_encoder"]
        eng._is_fitted = state["is_fitted"]
        logger.info("Preprocessor loaded ← %s", path)
        return eng

    # ------------------------------------------------------------------
    # Dataset loading helpers
    # ------------------------------------------------------------------

    @staticmethod
    def load_nsl_kdd(path: str | Path) -> pd.DataFrame:
        """Load KDDTrain+.txt or KDDTest+.txt (no header, comma-separated)."""
        df = pd.read_csv(path, header=None)
        logger.info("NSL-KDD: loaded %d rows from %s", len(df), path)
        return df

    @staticmethod
    def load_cic_ids2017(paths: list[str | Path]) -> pd.DataFrame:
        """Concatenate one or more CIC-IDS2017 CSV files."""
        parts = []
        for p in paths:
            try:
                chunk = pd.read_csv(p, encoding="latin1", low_memory=False)
                parts.append(chunk)
                logger.info("CIC-IDS2017: loaded %d rows from %s", len(chunk), p)
            except Exception as exc:
                logger.error("CIC-IDS2017: failed to load %s -> %s", p, exc)
        if not parts:
            raise ValueError("No CIC-IDS2017 files could be loaded.")
        return pd.concat(parts, ignore_index=True)

    @staticmethod
    def load_unsw_nb15(path: str | Path) -> pd.DataFrame:
        """Load UNSW-NB15 CSV (unsw_train.csv or unsw_test.csv)."""
        df = pd.read_csv(path, encoding="latin1", low_memory=False)
        logger.info("UNSW-NB15: loaded %d rows from %s", len(df), path)
        return df

    # ------------------------------------------------------------------
    # Auto schema detection (universal / combined detect mode)
    # ------------------------------------------------------------------

    @staticmethod
    def auto_detect_schema(df: pd.DataFrame) -> str:
        """
        Fingerprint a DataFrame's columns to identify which dataset schema it
        belongs to without requiring the user to specify it.

        Returns 'nsl-kdd', 'cic-ids2017', 'unsw-nb15', or 'synthetic'.
        """
        # All-integer column names => no header => NSL-KDD
        if all(isinstance(c, int) for c in df.columns):
            return "nsl-kdd"

        cols = {str(c).strip().lower() for c in df.columns}

        # Synthetic / universal CSV: columns match GLOBAL_FEATURES directly
        if _SYNTHETIC_MARKERS.issubset(cols):
            return "synthetic"

        # UNSW: has 'dur', 'proto', 'sbytes', 'dbytes', 'spkts'
        unsw_markers = {"dur", "proto", "sbytes", "dbytes", "spkts", "dpkts"}
        if len(unsw_markers & cols) >= 4:
            return "unsw-nb15"

        # CIC: has 'flow duration', 'label', 'total fwd packets'
        cic_markers = {"flow duration", "label", "total fwd packets", "total backward packets"}
        if len(cic_markers & cols) >= 2:
            return "cic-ids2017"

        # Fallback by column count
        if df.shape[1] <= 45:
            return "unsw-nb15"
        if df.shape[1] >= 78:
            return "cic-ids2017"
        return "nsl-kdd"

    @classmethod
    def auto_load(cls, path: str | Path) -> tuple["pd.DataFrame", str]:
        """
        Load any supported dataset file and auto-detect its schema.
        Returns (raw_df, schema_name).
        """
        path = Path(path)
        # Peek at first row to check if headerless (NSL-KDD)
        peek = pd.read_csv(path, header=None, nrows=1, encoding="latin1")
        if all(isinstance(c, int) for c in peek.columns):
            df = pd.read_csv(path, header=None)
            logger.info("auto_load: schema=nsl-kdd  rows=%d", len(df))
            return df, "nsl-kdd"
        # Has header
        df = pd.read_csv(path, encoding="latin1", low_memory=False)
        schema = cls.auto_detect_schema(df)
        logger.info("auto_load: schema=%s  rows=%d  path=%s", schema, len(df), path)
        return df, schema


    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_dataset(name: str) -> str:
        name = name.lower().strip()
        valid = {"nsl-kdd", "cic-ids2017", "unsw-nb15", "synthetic"}
        if name not in valid:
            raise ValueError(f"Unknown dataset '{name}'. Choose from {valid}.")
        return name

    def _map(self, df: pd.DataFrame, dataset: str) -> pd.DataFrame:
        """Dispatch to the correct schema mapper."""
        mapper = {
            "nsl-kdd": _map_nsl_kdd,
            "cic-ids2017": _map_cic_ids2017,
            "unsw-nb15": _map_unsw_nb15,
            "synthetic": _map_synthetic,
        }[dataset]
        return mapper(df.copy())

    def _split_Xy(
        self, mapped: pd.DataFrame, has_label: bool
    ) -> tuple[np.ndarray, Optional[np.ndarray]]:
        """Separate features (X) from labels (y)."""
        X = mapped[GLOBAL_FEATURES].values
        y = None
        if has_label and "raw_label" in mapped.columns:
            labels = mapped["raw_label"].fillna("Unknown").astype(str)
            # Map any unseen labels to "Unknown"
            known = set(self.label_encoder.classes_)
            labels = labels.apply(lambda l: l if l in known else "Unknown")
            y = self.label_encoder.transform(labels)
        return X, y

    @staticmethod
    def _impute(X: np.ndarray) -> np.ndarray:
        """Replace NaN / Inf with column medians. Uses float32 to halve RAM."""
        X = X.astype(np.float32)           # float32 = half the RAM of float64
        X = np.where(np.isinf(X), np.nan, X)
        col_medians = np.nanmedian(X, axis=0).astype(np.float32)
        col_medians = np.where(np.isnan(col_medians), 0.0, col_medians)
        idx = np.where(np.isnan(X))
        X[idx] = np.take(col_medians, idx[1])
        return X
