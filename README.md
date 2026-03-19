# IDS — Intelligent Intrusion Detection System

> A hybrid ML-based network intrusion detection system with a real-time cyberpunk-themed web dashboard.
> Supports **NSL-KDD**, **UNSW-NB15**, and **CIC-IDS2017** datasets.

---

## Table of Contents

1. [Overview](#overview)
2. [Project Structure](#project-structure)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [Running the Dashboard](#running-the-dashboard)
6. [How to Use](#how-to-use)
   - [Train a Model](#1-train-a-model)
   - [Run Batch Detection](#2-run-batch-detection)
   - [View Results](#3-view-results)
   - [Export CSV Report](#4-export-csv-report)
   - [Dataset Attributes Reference](#5-dataset-attributes-reference)
7. [Dataset Format Guide](#dataset-format-guide)
8. [CLI Usage (Optional)](#cli-usage-optional)
9. [Auto-Detect Mode and the 9 Global Features](#auto-detect-mode-and-the-9-global-features)
10. [Model Details](#model-details)
11. [Disclaimer](#disclaimer)

---

## Overview

This system trains machine learning models on labelled network traffic datasets and classifies new traffic records as **Normal**, **Attack**, or **Unknown/Anomaly**. It uses:

- **XGBoost** — multi-class supervised classifier for known attack categories
- **Isolation Forest** — unsupervised anomaly detector for zero-day/unknown threats
- **Flask + Socket.IO** — real-time async backend
- **Chart.js** — live attack distribution and alert charts on the dashboard

---

## Project Structure

```
source/
├── app.py                      # Flask web server + Socket.IO backend
├── ids.py                      # CLI entry point (train / detect)
├── model_engine.py             # HybridIDSEngine (XGBoost + Isolation Forest)
├── preprocessing.py            # NetworkDataEngineer (schema mapping + scaling)
├── requirements.txt            # Python dependencies
├── models/                     # Saved model files (auto-created after training)
│   ├── nsl_kdd/
│   ├── unsw_nb15/
│   └── cic_ids2017/
├── uploads/                    # Temporary upload storage (auto-cleared)
├── found/                      # Saved CSV detection reports
├── templates/
│   ├── index.html              # Main dashboard
│   └── attributes.html        # Dataset attributes & model reference page
└── static/
    ├── css/style.css           # Dashboard cyberpunk theme
    ├── css/attributes.css      # Attributes page styles
    ├── js/app.js               # Dashboard JS (Socket.IO client, charts)
    ├── js/attributes.js        # Attributes page interactivity
    └── assets/logo.svg         # Cyberpunk IDS logo
```

---

## Requirements

- **Python 3.10+**
- **pip**
- A modern web browser (Chrome, Firefox, Edge)

---

## Installation

```bash
# 1. Clone / navigate to the project
cd /path/to/source

# 2. Create a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate        # Linux / macOS
# venv\Scripts\activate         # Windows

# 3. Install dependencies
pip install flask flask-socketio eventlet
pip install -r requirements.txt
```

---

## Running the Dashboard

```bash
python3 app.py
```

Open your browser at **http://localhost:5000**

> The server runs on port `5000` by default. Keep the terminal open while using the dashboard.

---

## How to Use

### 1. Train a Model

The model must be trained **before** detection can be run.

1. Open the dashboard at `http://localhost:5000`
2. In the **left panel**, under **Train Model**:
   - Select your **Dataset** type (NSL-KDD / UNSW-NB15 / CIC-IDS2017)
   - Click **Upload CSV / TXT** and select your training file
   - Set **Sample rows** (e.g. `5000` for a quick test; `0` = use all rows)
3. Click **▶ Train**
4. Watch the animated progress bar — training runs asynchronously
5. When complete, the **Training Result** card shows overall accuracy and per-class metrics

**Supported training file formats:**

| Dataset | Expected File | Notes |
|---|---|---|
| NSL-KDD | `KDDTrain+.txt` | No header, comma-separated, 43 columns |
| UNSW-NB15 | `unsw_train.csv` | Has header, 45 columns |
| CIC-IDS2017 | Any weekday CSV | Has header, 79 columns; can upload multiple |

> After training, model files (`.joblib`) are saved in `models/<dataset>/`. The **Model Status** chips in the top-left will turn green ( **✓ Ready** ).

---

### 2. Run Batch Detection

1. Under **Batch Detect** in the left panel:
   - **Dataset schema** — select the specific dataset type, or choose **🤖 Auto-Detect** to let the system identify it automatically
   - Upload your CSV/TXT test file
2. Click **🔍 Detect**
3. Detection runs asynchronously — the progress bar shows live row counts

---

### 3. View Results

Once detection completes, the **centre panel** updates with:

| Section | Description |
|---|---|
| **Stat Cards** (top row) | Total Processed, Normal count, Attack count, Anomaly count |
| **Evaluation Metrics** | Accuracy %, Weighted F1, Macro F1, per-class precision/recall (shown only if your file contains ground-truth labels) |
| **Attack Distribution** | Doughnut chart of detected attack categories |
| **Alert Breakdown** | Bar chart — Normal vs Attack vs Anomaly |
| **Detailed Row Classifications** | Table showing every row's label, confidence %, true label (if present), and alert type |

**Alert types:**

| Alert | Meaning |
|---|---|
| ✅ NORMAL | XGBoost predicted Normal with sufficient confidence |
| 🚨 ATTACK | XGBoost predicted a known attack category |
| ⚠️ ANOMALY | Isolation Forest flagged as anomaly AND XGBoost confidence < 60% |

---

### 4. Export CSV Report

After detection, click **💾 Save CSV** in the Evaluation Metrics card header.  
The full classification report is saved to the `found/` folder as:
```
found/IDS_Detection_Report_<timestamp>.csv
```

---

### 5. Dataset Attributes Reference

Click **📋 Dataset Attributes** in the topbar to open the reference page. It shows:

- Full attribute lists for all 3 datasets
- **Yellow-highlighted (★)** attributes = the 9 features actually used by the model
- Clickable attack type cards with descriptions
- System flow diagram
- Model tech stack and module descriptions

---

## Dataset Format Guide

### NSL-KDD (`KDDTrain+.txt` / `KDDTest+.txt`)
- No header row
- Comma-separated, 43 columns
- Label column is column index 41 (e.g. `normal`, `neptune`, `smurf`)

### UNSW-NB15 (`unsw_train.csv` / `unsw_test.csv`)
- Has header
- Key columns: `dur`, `proto`, `sbytes`, `dbytes`, `spkts`, `dpkts`, `attack_cat`, `label`

### CIC-IDS2017 (Monday.csv, Tuesday.csv, ...)
- Has header
- Key columns: `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Label`
- Multiple day files can be uploaded together (CLI mode) or one at a time (dashboard)

---

## CLI Usage (Optional)

The system also has a command-line interface via `ids.py`.

### Train via CLI

```bash
# NSL-KDD
python3 ids.py train --dataset nsl-kdd --file data/KDDTrain+.txt --sample 5000

# UNSW-NB15
python3 ids.py train --dataset unsw-nb15 --file data/unsw_train.csv

# CIC-IDS2017 (multiple files)
python3 ids.py train --dataset cic-ids2017 -f data/Monday.csv -f data/Tuesday.csv
```

### Detect via CLI

```bash
# NSL-KDD
python3 ids.py detect --dataset nsl-kdd --file data/KDDTest+.txt --top 100

# UNSW-NB15
python3 ids.py detect --dataset unsw-nb15 --file data/unsw_test.csv

# CIC-IDS2017
python3 ids.py detect --dataset cic-ids2017 --file data/sample.csv
```

> CLI output uses a rich terminal table with colour-coded labels and a classification summary.

---

## Auto-Detect Mode and the 9 Global Features

When **🤖 Auto-Detect** is selected, the system fingerprints your CSV's column names to choose the right preprocessing pipeline. If it cannot match any known schema, it falls back to expecting a CSV with these **9 exact column names**:

| Column | Description |
|---|---|
| `duration` | Connection / flow duration |
| `src_bytes` | Bytes from source to destination |
| `dst_bytes` | Bytes from destination to source |
| `total_fwd_pkts` | Forward packet count |
| `total_bwd_pkts` | Backward packet count |
| `proto_tcp` | 1 if TCP, else 0 |
| `proto_udp` | 1 if UDP, else 0 |
| `proto_icmp` | 1 if ICMP, else 0 |
| `proto_other` | 1 if any other protocol, else 0 |

> Missing any of these columns will cause zero-fill and significantly reduces accuracy. For best results, always use the matching dataset-specific model.

---

## Model Details

| Component | Details |
|---|---|
| Supervised model | XGBoost — 100 estimators, max depth 4, `mlogloss` eval metric |
| Anomaly detector | Isolation Forest — 50 estimators, 5% contamination |
| Hybrid decision | If Isolation Forest = anomaly **AND** XGBoost confidence < 60% → `Unknown/Anomaly`; otherwise use XGBoost label |
| Feature scaling | StandardScaler fitted on training data, applied at inference |
| Model storage | Saved as `.joblib` files in `models/<dataset>/` |

**Per-dataset attack categories detected:**

| Dataset | Categories |
|---|---|
| NSL-KDD | Normal, DoS, Probe, R2L, U2R |
| UNSW-NB15 | Normal, Analysis, Backdoor, DoS, Exploit, Fuzzer, Generic, Reconnaissance, Shellcode, Worm |
| CIC-IDS2017 | Normal, DDoS, DoS, PortScan, Botnet, BruteForce, Infiltration, WebAttack, Exploit |

---

## Disclaimer

This system is built for **educational and research purposes**.  
While it achieves high accuracy on benchmark datasets, **it may not be 100% accurate** and can produce false positives or false negatives. It should be used as a supplementary analytical tool — not as a primary production security system. Results may vary on real-world traffic.

---

*IDS Project — Python 3.10+ · Flask · XGBoost · Isolation Forest · Socket.IO · Chart.js*
