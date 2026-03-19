"""
app.py — IDS Web Dashboard Backend (no simulation)
====================================================
Flask + Flask-SocketIO server — provides:
  GET  /                       → dashboard HTML
  GET  /api/models/status      → which datasets have trained models
  POST /api/train              → train on a dataset file (with progress events)
  POST /api/detect             → batch detect (specific or auto-schema)

Run: python app.py  →  http://localhost:5000
"""

from __future__ import annotations

import gc
import logging
import os
import threading
from collections import Counter
from pathlib import Path

import eventlet
eventlet.monkey_patch()

from flask import Flask, jsonify, render_template, request
from flask_socketio import SocketIO
from sklearn.metrics import accuracy_score, classification_report

from model_engine import HybridIDSEngine
from preprocessing import NetworkDataEngineer

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = "ids-dashboard-secret"
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024   # 300 MB upload cap

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ids.dashboard")


# ---------------------------------------------------------------------------
# Helper: model presence check
# ---------------------------------------------------------------------------
def _model_dir(dataset: str) -> Path:
    return MODEL_DIR / dataset.replace("-", "_")

def _model_ready(dataset: str) -> bool:
    d = _model_dir(dataset)
    return (d / HybridIDSEngine.MODEL_FILE).exists()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/attributes")
def attributes():
    return render_template("attributes.html")


@app.route("/api/models/status")
def models_status():
    return jsonify({ds: _model_ready(ds)
                    for ds in ["nsl-kdd", "cic-ids2017", "unsw-nb15"]})


# ---------------------------------------------------------------------------
# Train
# ---------------------------------------------------------------------------

@app.route("/api/train", methods=["POST"])
def api_train():
    """
    Multipart form:
      file    — CSV / TXT to train on
      dataset — 'nsl-kdd' | 'cic-ids2017' | 'unsw-nb15'
      sample  — optional limit rows
    Trains in a background task; emits SocketIO progress events.
    """
    dataset = request.form.get("dataset", "").strip().lower()
    sample = request.form.get("sample", None)

    if dataset not in ("nsl-kdd", "cic-ids2017", "unsw-nb15"):
        return jsonify({"error": "Invalid dataset"}), 400
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    f = request.files["file"]
    save_path = UPLOAD_DIR / f.filename
    f.save(str(save_path))
    file_path = str(save_path)

    def _run():
        try:
            socketio.emit("train_progress", {"stage": "loading", "msg": "Loading dataset…"})
            eng = NetworkDataEngineer()
            if dataset == "nsl-kdd":
                df = eng.load_nsl_kdd(file_path)
            elif dataset == "cic-ids2017":
                df = eng.load_cic_ids2017([file_path])
            else:
                df = eng.load_unsw_nb15(file_path)

            if sample and int(sample) > 0:
                df = df.sample(min(int(sample), len(df)), random_state=42)

            socketio.emit("train_progress", {
                "stage": "preprocessing",
                "msg": f"Preprocessing {len(df):,} rows…",
            })
            X, y = eng.fit_transform(df, dataset=dataset)
            del df; gc.collect()   # free raw df before training

            socketio.emit("train_progress", {"stage": "training",
                                             "msg": "Training XGBoost + Isolation Forest…"})
            model = HybridIDSEngine()
            metrics = model.train(X, y, label_encoder=eng.label_encoder)
            del X, y; gc.collect()

            socketio.emit("train_progress", {"stage": "saving", "msg": "Saving models…"})
            out_dir = _model_dir(dataset)
            eng.save(out_dir / "preprocessor.joblib")
            model.save(out_dir)
            del model, eng; gc.collect()

            acc = metrics["accuracy"]
            report_lines = []
            for line in metrics["classification_report"].strip().splitlines():
                parts = line.split()
                if len(parts) == 5:
                    report_lines.append({
                        "class": parts[0], "precision": parts[1],
                        "recall": parts[2], "f1": parts[3], "support": parts[4],
                    })

            socketio.emit("train_done", {
                "dataset": dataset,
                "accuracy": round(acc * 100, 2),
                "report": report_lines,
            })

        except Exception as exc:
            logger.error("Train error: %s", exc, exc_info=True)
            socketio.emit("train_error", {"msg": str(exc)})
        finally:
            try:
                save_path.unlink(missing_ok=True)
            except Exception:
                pass

    socketio.start_background_task(_run)
    return jsonify({"status": "started"})


# ---------------------------------------------------------------------------
# Save Report
# ---------------------------------------------------------------------------
FOUND_DIR = BASE_DIR / "found"
FOUND_DIR.mkdir(exist_ok=True)

@app.route("/api/save-report", methods=["POST"])
def api_save_report():
    import shutil, time
    tmp_path = request.form.get("tmp_csv_path")
    if tmp_path and os.path.exists(tmp_path):
        stamp = int(time.time())
        file_name = f"IDS_Detection_Report_{stamp}.csv"
        save_target = FOUND_DIR / file_name
        try:
            shutil.copy(tmp_path, str(save_target))
            return jsonify({"status": "success", "file": file_name})
        except Exception as e:
            logger.error("Save report error: %s", e)
            return jsonify({"error": str(e)}), 500

    if "csv" not in request.files:
        return jsonify({"error": "No CSV provided"}), 400
    csv_file = request.files["csv"]
    
    stamp = int(time.time())
    file_name = f"IDS_Detection_Report_{stamp}.csv"
    save_target = FOUND_DIR / file_name
    
    try:
        csv_file.save(str(save_target))
        return jsonify({"status": "success", "file": file_name})
    except Exception as e:
        logger.error("Save report error: %s", e)
        return jsonify({"error": str(e)}), 500

# ---------------------------------------------------------------------------
# Detect — universal (auto-schema) or explicit
# ---------------------------------------------------------------------------

CHUNK_SIZE = 2000   # process file in 2k-row chunks to keep RAM flat

@app.route("/api/detect", methods=["POST"])
def api_detect():
    """
    Multipart form:
      file    — CSV / TXT to classify
      dataset — 'nsl-kdd' | 'cic-ids2017' | 'unsw-nb15' | 'auto'
    Launches detection in a background task; emits Socket.IO events.
    """
    dataset_hint = request.form.get("dataset", "auto").strip().lower()
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    f = request.files["file"]
    save_path = UPLOAD_DIR / f.filename
    f.save(str(save_path))

    def _run():
        try:
            # ── Load + schema detection ─────────────────────────────────
            socketio.emit("detect_progress", {"stage": "loading", "msg": "Loading dataset…"})

            if dataset_hint == "auto":
                df, dataset = NetworkDataEngineer.auto_load(str(save_path))
            else:
                dataset = dataset_hint
                if dataset == "nsl-kdd":
                    df = NetworkDataEngineer.load_nsl_kdd(str(save_path))
                elif dataset == "cic-ids2017":
                    df = NetworkDataEngineer.load_cic_ids2017([str(save_path)])
                elif dataset == "synthetic":
                    import pandas as _pd
                    df = _pd.read_csv(str(save_path), encoding="latin1", low_memory=False)
                else:
                    df = NetworkDataEngineer.load_unsw_nb15(str(save_path))
            
            eventlet.sleep(0)  # yield after heavy I/O

            total_rows = len(df)
            socketio.emit("detect_progress", {
                "stage": "loading",
                "msg": f"Loaded {total_rows:,} rows — schema: {dataset.upper()}",
            })

            # ── Pick best available model ────────────────────────────────
            chosen = dataset
            if not _model_ready(chosen):
                # Include synthetic in fallback search
                fallback = next(
                    (d for d in ["nsl-kdd", "unsw-nb15", "cic-ids2017", "synthetic"]
                     if _model_ready(d)),
                    None
                )
                if fallback is None:
                    socketio.emit("detect_error", {
                        "msg": "No trained model found. Please train a model first."
                    })
                    return
                chosen = fallback
                logger.info("No model for %s; falling back to %s model", dataset, chosen)

            socketio.emit("detect_progress", {
                "stage": "loading",
                "msg": f"Using {chosen.upper()} model…",
            })
            
            eventlet.sleep(0)

            out_dir = _model_dir(chosen)
            eng = NetworkDataEngineer.load(out_dir / "preprocessor.joblib")
            model = HybridIDSEngine.load(out_dir)

            # ── Determine if labels are present ──────────────────────────
            has_label = False
            if dataset == "nsl-kdd":
                has_label = df.shape[1] >= 42
            else:
                cols_lower = {str(c).strip().lower() for c in df.columns}
                has_label = "label" in cols_lower or "attack_cat" in cols_lower
            if dataset == "synthetic":
                has_label = "label" in {str(c).strip().lower() for c in df.columns}

            # ── Chunked inference to keep RAM flat ───────────────────────
            all_labels, all_confs, all_alerts, all_true = [], [], [], []
            counters: Counter = Counter()
            attack_counts: Counter = Counter()

            total_chunks = max(1, (total_rows + CHUNK_SIZE - 1) // CHUNK_SIZE)
            for chunk_idx, start in enumerate(range(0, total_rows, CHUNK_SIZE)):
                chunk = df.iloc[start: start + CHUNK_SIZE]
                X_c, y_c = eng.transform(chunk, dataset=dataset, has_label=has_label)
                lbls, confs, alerts = model.predict(X_c)
                all_labels.extend(lbls)
                all_confs.extend(confs)
                all_alerts.extend(alerts)
                if has_label and y_c is not None:
                    all_true.extend(eng.decode_labels(y_c))
                for lbl, alert in zip(lbls, alerts):
                    counters[alert] += 1
                    if alert != "Normal":
                        attack_counts[lbl] += 1
                del X_c, y_c; gc.collect()

                # Emit progress every chunk
                done_rows = min(start + CHUNK_SIZE, total_rows)
                socketio.emit("detect_progress", {
                    "stage": "classifying",
                    "msg": f"Classifying… {done_rows:,} / {total_rows:,} rows",
                    "pct": round(done_rows / total_rows * 100),
                })
                # Critical: yield to eventlet so Socket.IO heartbeats can be processed!
                eventlet.sleep(0)

            del df, eng, model; gc.collect()

            # ── Evaluation metrics ───────────────────────────────────────
            total = len(all_labels)
            eval_metrics: dict = {"has_labels": False}
            if all_true:
                try:
                    acc = accuracy_score(all_true, all_labels)
                    report_dict = classification_report(
                        all_true, all_labels,
                        output_dict=True, zero_division=0,
                    )
                    per_class = []
                    for cls_name, vals in report_dict.items():
                        if isinstance(vals, dict) and cls_name not in (
                            "accuracy", "macro avg", "weighted avg",
                        ):
                            per_class.append({
                                "class":     cls_name,
                                "precision": round(vals["precision"], 4),
                                "recall":    round(vals["recall"], 4),
                                "f1":        round(vals["f1-score"], 4),
                                "support":   int(vals["support"]),
                            })
                    eval_metrics = {
                        "accuracy":    round(acc * 100, 2),
                        "macro_f1":    round(report_dict["macro avg"]["f1-score"] * 100, 2),
                        "weighted_f1": round(report_dict["weighted avg"]["f1-score"] * 100, 2),
                        "per_class":   per_class,
                        "has_labels":  True,
                    }
                    logger.info("Eval — accuracy=%.4f  macro_f1=%.4f", acc,
                                report_dict["macro avg"]["f1-score"])
                except Exception as me:
                    logger.warning("Metric computation failed: %s", me)

            # ── Save temporary full CSV ─────────────────────────────
            import tempfile, csv
            fd, tmp_csv_path = tempfile.mkstemp(suffix=".csv")
            with os.fdopen(fd, "w", newline="", encoding="utf-8") as rf:
                writer = csv.writer(rf)
                writer.writerow(["Row", "Detected As", "Confidence", "True Label", "Alert"])
                for i in range(total):
                    writer.writerow([
                        i + 1,
                        all_labels[i],
                        round(all_confs[i] * 100, 1),
                        all_true[i] if all_true else "",
                        all_alerts[i]
                    ])

            # ── Sample records (cap at 5000) ─────────────────────────────
            records = []
            for i in range(min(total, 5000)):
                records.append({
                    "row":            i + 1,
                    "classification": all_labels[i],
                    "confidence":     round(all_confs[i] * 100, 1),
                    "alert":          all_alerts[i],
                    "true_label":     all_true[i] if all_true else None,
                })

            socketio.emit("detect_done", {
                "total":           total,
                "detected_schema": dataset,
                "model_used":      chosen,
                "counters":        dict(counters),
                "attack_counts":   dict(attack_counts),
                "records":         records,
                "eval_metrics":    eval_metrics,
                "tmp_csv_path":    tmp_csv_path,
            })

        except Exception as exc:
            logger.error("Detect error: %s", exc, exc_info=True)
            socketio.emit("detect_error", {"msg": str(exc)})
        finally:
            try:
                save_path.unlink(missing_ok=True)
            except Exception:
                pass

    socketio.start_background_task(_run)
    return jsonify({"status": "started"})


# ---------------------------------------------------------------------------
# Entry point & Auto-Train
# ---------------------------------------------------------------------------

def auto_train_default_model():
    """Background task to ensure the default synthetic model is trained."""
    ds = "synthetic"
    if not _model_ready(ds):
        default_file = Path("synthetic_ids_data_expanded.csv")
        if default_file.exists():
            logger.info("Auto-training default %s model in background...", ds)
            try:
                import pandas as pd
                df = pd.read_csv(str(default_file), encoding="latin1", low_memory=False)
                eng = NetworkDataEngineer()
                X, y = eng.fit_transform(df, dataset=ds)
                
                model = HybridIDSEngine()
                metrics = model.train(X, y, label_encoder=eng.label_encoder)
                
                out_dir = _model_dir(ds)
                eng.save(out_dir / "preprocessor.joblib")
                model.save(out_dir)
                logger.info("Auto-training complete. Accuracy: %.2f%%", metrics["accuracy"] * 100)
            except Exception as e:
                logger.error("Auto-training failed: %s", e)
        else:
            logger.warning("Auto-train skipped: %s not found.", default_file)

if __name__ == "__main__":
    # Start background auto-training if necessary without blocking server
    threading.Thread(target=auto_train_default_model, daemon=True).start()
    
    print("\n  ⚡  IDS Dashboard → http://localhost:5000\n")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)

