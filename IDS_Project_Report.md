# TITLE PAGE

**PROJECT TITLE:** Intelligent Intrusion Detection System (IDS)

---

# ABSTRACT
The rapid expansion of computer networks and internet services has made cybersecurity a critical concern. Traditional security mechanisms, such as firewalls, are often insufficient against sophisticated cyber attacks. This project presents an Intelligent Intrusion Detection System (IDS) that leverages Machine Learning (ML) techniques to monitor, identify, and classify anomalous or malicious activities in a network environment. The system actively parses renowned cyber-security datasets—such as NSL-KDD, UNSW-NB15, and CIC-IDS2017—to train models and predict incoming traffic. 

Unlike conventional systems limited to a single dataset architecture, this application features an auto-schema detection module that universally classifies raw batch inputs, making it highly flexible and lightweight. The interactive web dashboard provides real-time progress simulating live feeds, visualizes attack distributions, calculates classification confidence, and details robust evaluation metrics (Accuracy, F1-Score, Precision, and Recall).


# TABLE OF CONTENTS
*Will be generated automatically in the word processor.*

# 1. INTRODUCTION
## 1.1 OBJECTIVE OF THE PROJECT
The primary objective of this project is to develop and deploy an Intelligent Intrusion Detection System (IDS) capable of recognizing, categorizing, and reporting malicious network traffic using machine learning algorithms. The project aims to provide a fast, universal batch-detection service that handles multiple data forms seamlessly.

## 1.2 OVERVIEW OF THE PROJECT
The resulting system consists of a Python-based Flask backend engine and an asynchronous web dashboard. The backend utilizes `scikit-learn` and `pandas` for preprocessing raw traffic, extracting features, standardizing data, and deploying models like Random Forest. The web application, styled with a modern Cyberpunk theme, asynchronously receives predictions via WebSockets (`Socket.IO`), providing the user with detailed, live-updating feedback, comprehensive classification metrics, and CSV export functionality for reporting.

## 1.3 ORGANIZATION OF THE REPORT
This report is divided into five main chapters. Chapter 1 introduces the system. Chapter 2 analyzes system feasibility, requirements, and the technical stack used. Chapter 3 discusses system design architectures and UML representations. Chapter 4 documents the implementation and testing results. Chapter 5 concludes the project, outlining its current limitations and future scope.

---

# 2. SYSTEM ANALYSIS
## 2.1 FEASIBILITY STUDY
### 2.1.1 Background and Purpose
Network environments face increasingly dynamic threats. This IDS project proposes shifting from strict rule-based detections to anomaly-based learning mechanisms to identify unknown patterns.

### 2.1.2 Market Feasibility
As network speeds increase and cyber-attacks become more common, there is high demand for fast, lightweight network defense analysis tools that can easily ingest logs and classify them without deep architectural knowledge of the log format. 

### 2.1.3 Technical Feasibility
The project utilizes proven, robust open-source libraries: Python for rapid algorithm development, `scikit-learn` for reliable model formulation, and Flask for serving APIs to a web frontend. Thus, it is highly technically feasible.

### 2.1.4 Operational Feasibility
The frontend provides a low-barrier, drag-and-drop interface for users to upload `.csv` or `.txt` logs. The dashboard's auto-detect model greatly improves operability by automatically inferring the necessary preprocessing pipeline.

### 2.1.5 Financial Feasibility
As an academic/open-source endeavor built using freely available software frameworks (Python, JavaScript, HTML/CSS, Chart.js), the financial cost is virtually zero beyond standard development machine maintenance.

### 2.1.6 Legal and Regulatory Feasibility
The IDS handles standard network traffic logs. Provided the data uploaded complies with privacy regulations (no PII in the packet headers without masking), the software respects standard technical compliances.

### 2.1.7 Risk Assessment
The highest risk involves memory overhead when processing massive CSV files (millions of rows). The system mitigates this by utilizing iterative batch reading or `chunksize` processing where applicable, and lightweight Random Forest estimators.

### 2.1.8 Conclusion
The proposed IDS is technically, operationally, and financially feasible, carrying low risk while achieving a high-value functionality.

## 2.2 SOFTWARE REQUIREMENTS SPECIFICATIONS
### 2.2.1 Introduction
**2.2.1.1 Purpose**
This document outlines the expected features, behaviors, and constraints of the IDS platform. 
**2.2.1.2 Document Conventions**
The documentation follows standard IEEE SRS guidelines.
**2.2.1.3 Intended Audience**
Network Administrators, Cybersecurity Students, and System Evaluators.
**2.2.1.4 Project Scope**
The scope is constrained to anomaly and signature detection on offline/batch CSV network logs (NSL-KDD, UNSW-NB15, CIC-IDS2017 schemas). Real-time packet capture (PCAP) integration is beyond the current scope but supported by the architecture.

### 2.2.2 Overall Description
**2.2.2.1 Product Perspective**
A standalone web-application deployed locally or on an intranet server. 
**2.2.2.2 Product Features**
- Dynamic Model Training
- Auto-Schema Detection (Universal Mode)
- Real-time Threat Meter Simulation
- Live Evaluation Metrics Generation
- Export to CSV
**2.2.2.3 User Classes and Characteristics**
Security analysts reviewing collected logs.
**2.2.2.4 Operating Environment**
OS-agnostic (Windows, Linux, macOS) running Python 3.9+ and modern web browsers.
**2.2.2.5 Design and Implementation Constraints**
Model files (`.joblib`) can be large; sufficient disk storage and RAM (8GB+) are required.
**2.2.2.6 Assumptions and Dependencies**
Assumes input datasets are structurally similar to the recognized schemas. 

### 2.2.3 System Features
**2.2.3.1 Model Status Tracking**
The dashboard continuously checks if `preprocessor.joblib` and `model.joblib` files exist for the respective dataset schemas and displays a readiness state.
**2.2.3.2 Dynamic ML Training**
Users can upload base datasets, limit the sample rows for speed, and command the backend to run `LabelEncoders`, `StandardScalers`, and `RandomForestClassifiers`, which are subsequently saved to disk.
**2.2.3.3 Universal Batch Detection**
A lightweight detection mode that parses the CSV header layout, infers whether the dataset maps to KDD, UNSW, or CIC, selects the appropriate ML model, and proceeds to classify the records asynchronously.
**2.2.3.4 Evaluation Dashboard**
Post-detection, if ground truth labels exist in the uploaded file, the system computes macro and weighted averages of Precision, Recall, and F1-Scores for every unique class boundary.

### 2.2.4 External Interface Requirements
The system uses `Flask-SocketIO` to emit real-time event logs to the JavaScript frontend. The UI heavily utilizes Vanilla CSS and Chart.js.

### 2.2.5 Other Non-Functional Requirements
**Performance:** Processing 5000 records should complete within seconds.
**Usability:** Cyberpunk-themed transparent interface for clear data visualization.

## 2.3 TOOLS AND TECHNOLOGIES
- **Backend Frame:** Python 3, Flask, Flask-SocketIO
- **Machine Learning:** `scikit-learn`, `pandas`, `numpy`, `joblib`
- **Frontend Frame:** HTML5, CSS3, JavaScript (Vanilla), Chart.js
- **Concurrency:** Eventlet (Asynchronous Tasks)

---

# 3. SYSTEM DESIGN
## 3.1 SYSTEM ARCHITECTURE
The system follows a Model-View-Controller (MVC) and Client-Server architecture.
1. **Client (View):** Web browser presenting the HTML dashboard.
2. **Server (Controller):** `app.py` routing API endpoints and Socket IO events.
3. **Engine (Model):** `model_engine.py` and `preprocessing.py` handling data normalization, prediction arrays, and generating metrics.

## 3.2 UML DIAGRAMS
*(For your final document, you can draw these out based on the descriptions)*

**3.2.1 Use-Case Diagrams**
- **Actor:** Security Analyst
- **Use Cases:** Train Model, Upload Dataset, Trigger Detection, View Metrics, Export Results.

**3.2.2 Class Diagrams**
- `IDSApp`: Handles flask routes (`/`, `/api/train`, `/api/detect`)
- `Preprocessor`: Handles `fit()`, `transform()`, `auto_load()`. Contains attributes: `scaler`, `categorical_features`.
- `ModelEngine`: Handles `train()`, `predict_batch()`, `evaluate()`. Contains attribute: `clf_model`.

**3.2.3 Sequence Diagrams**
1. User -> Web UI: Uploads `csv` and clicks Detect.
2. Web UI -> Flask (POST): Sends file to `/api/detect`.
3. Flask -> Preprocessor: Infers schema and scales dataframe.
4. Flask -> ModelEngine: Computes predictions.
5. Flask -> Web UI (Socket): Emits `{row, detection, confidence}` dynamically.

## 3.3 OTHER DIAGRAMS
**3.3.1 Database Schema Diagrams**
The system currently utilizes a flat-file database approach (reading directly from CSV logs and caching models as JobLib binary files), preventing the overhead of relational database queries for ML pipelines.

---

# 4. SYSTEM IMPLEMENTATION AND TESTING
## 4.1 SYSTEM MODULES
### 4.1.1 Preprocessing Module (`preprocessing.py`)
Responsible for reading raw CSVs, filling generic nulls, dropping identical features, and applying scaling algorithms. It dynamically saves its state so future datasets use the exact same normalization parameters.

### 4.1.2 Machine Learning Module (`model_engine.py`)
Encapsulates a `RandomForestClassifier`. After receiving scaled data from the Preprocessor, it runs the `predict()` and `predict_proba()` matrices. It also hosts the Evaluation function utilizing `sklearn.metrics.classification_report`.

### 4.1.3 API Gateway & Sockets (`app.py`)
Handles file uploads via `Werkzeug`, saves files to secure `/tmp/` storage, invokes the ML threads, and recursively sends `socketio.emit` packets back to the dashboard to update progress bars without refreshing the page.

### 4.1.4 Interactive Web Dashboard (`app.js`, `style.css`)
Validates forms on the client-side, generates real-time Chart.js Doughnut and Bar charts mapping normal vs. attack distributions. It leverages a modern aesthetic with transparent components over an energetic background video.

## 4.2 SCREENSHOTS
*Insert screenshots of:*
1. The dynamic background video and model status readiness chips.
2. The Train Model inputs processing the dataset.
3. The live feed table flashing rows as detected.
4. The Evaluation Metrics panel showing Accuracy, Precision, Recall, and F1.

## 4.3 TESTING
### 4.3.1 Unit Testing
- **Schema Mapping Test:** Uploaded a raw KDD file and verified the Universal Mode successfully mapped it to `nsl-kdd` over `cic-ids2017`.
- **Metric Verification:** Ensured datasets lacking a `label` column gracefully suppress the evaluation metrics panel and instead display the "Attack Distribution Breakdown".
- **Export Test:** Verified that the "Save CSV" function successfully bridges to the backend temporary files to download all 10,000+ rows rather than clipping at the 5,000 visual UI limit.

---

# 5. CONCLUSION
The Intelligent Intrusion Detection System was successfully designed and deployed, proving highly capable of ingesting diverse, raw network datasets such as NSL-KDD and efficiently classifying anomalies using machine learning. The usage of a dynamic dashboard and universal schema detection significantly reduces the workload on security analysts, allowing for intuitive and rapid threat assessments.

## 5.1 LIMITATIONS
- **Offline Batch Processing:** Currently, the system reads from existing CSV and TXT files. It does not actively plug into a live network switch mirror to monitor packets via PCAP natively.
- **Hardware Overhead:** Training on incredibly large datasets (>2 million rows) requires substantial RAM on the hosting system. 

## 5.2 FUTURE ENHANCEMENTS
1. **Live Interface Sniffing:** Implementing `Scapy` within a background thread to intercept live network packets, converting them dynamically into the schema features to classify traffic instantaneously.
2. **Deep Learning Integration:** Scaling models utilizing TensorFlow/Keras to support deep LSTM models tracking temporal sequence attacks (like slow-loris DDoS).
3. **Database Integration:** Moving historical classification reports into a MongoDB or PostgreSQL instances for long-term auditing and graphing over extended periods. 

---
# REFERENCES
1. Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009). A detailed analysis of the KDD CUP 99 data set.
2. Moustafa, N., & Slay, J. (2015). UNSW-NB15: a comprehensive data set for network intrusion detection systems.
3. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization. (CIC-IDS2017).
4. Pedregosa, F., et al. (2011). Scikit-learn: Machine Learning in Python.
