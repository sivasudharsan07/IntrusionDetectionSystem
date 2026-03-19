/* ==========================================================================
   app.js — IDS Dashboard Frontend (no simulation)
   Chart.js + Socket.IO client
   ========================================================================== */

"use strict";

// ---------------------------------------------------------------------------
// Socket.IO connection
// ---------------------------------------------------------------------------
const socket = io();

socket.on("connect", () => {
    const b = document.getElementById("conn-badge");
    b.textContent = "● CONNECTED";
    b.classList.add("connected");
    refreshModelStatus();
});

socket.on("disconnect", () => {
    const b = document.getElementById("conn-badge");
    b.textContent = "● DISCONNECTED";
    b.classList.remove("connected");
});

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------
function updateClock() {
    document.getElementById("clock").textContent =
        new Date().toTimeString().slice(0, 8);
}
setInterval(updateClock, 1000);
updateClock();

// ---------------------------------------------------------------------------
// Model Status
// ---------------------------------------------------------------------------
async function refreshModelStatus() {
    try {
        const res = await fetch("/api/models/status");
        const data = await res.json();
        for (const [ds, ready] of Object.entries(data)) {
            const chip = document.getElementById(`chip-${ds}`);
            if (!chip) continue;
            chip.className = `chip ${ready ? "chip-ready" : "chip-missing"}`;
            chip.textContent = `${ds.toUpperCase()}  ${ready ? "✓ Ready" : "✗ Not trained"}`;
        }
    } catch (e) { console.error("Model status error", e); }
}


// ---------------------------------------------------------------------------
// Charts & Stats
// ---------------------------------------------------------------------------
const CHART_DEFAULTS = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { labels: { color: "#8899bb", font: { size: 11 } } } },
};

// Attack distribution — doughnut
const attackCtx = document.getElementById("attack-chart").getContext("2d");
const attackChart = new Chart(attackCtx, {
    type: "doughnut",
    data: {
        labels: [],
        datasets: [{
            data: [],
            backgroundColor: [
                "#ff3860", "#00d4ff", "#ffca28", "#00e676", "#7c4dff",
                "#f048c8", "#ff7043", "#26c6da", "#9ccc65", "#ef5350",
            ],
            borderWidth: 1, borderColor: "#1a1f35",
        }],
    },
    options: {
        ...CHART_DEFAULTS,
        cutout: "65%",
        animation: { duration: 300 },
        plugins: { legend: { display: false } },
    },
});

// Alert breakdown — bar
const alertCtx = document.getElementById("alert-chart").getContext("2d");
const alertChart = new Chart(alertCtx, {
    type: "bar",
    data: {
        labels: ["Normal", "Attack", "Anomaly"],
        datasets: [{
            data: [0, 0, 0],
            backgroundColor: ["rgba(0,230,118,.6)", "rgba(255,56,96,.6)", "rgba(255,202,40,.6)"],
            borderColor: ["#00e676", "#ff3860", "#ffca28"],
            borderWidth: 1, borderRadius: 4,
        }],
    },
    options: {
        ...CHART_DEFAULTS,
        plugins: { legend: { display: false } },
        scales: {
            x: { ticks: { color: "#8899bb", font: { size: 10 } }, grid: { color: "#1e2540" } },
            y: { ticks: { color: "#4a5880", font: { size: 10 } }, grid: { color: "#1e2540" }, beginAtZero: true },
        },
    },
});

let totalCount = 0;
const counters = { Normal: 0, Attack: 0, "Unknown/Anomaly": 0 };
let attackCounts = {};

function updateDashboardStats(data) {
    totalCount = data.total || 0;
    counters.Normal = data.counters?.Normal || 0;
    counters.Attack = data.counters?.Attack || 0;
    counters["Unknown/Anomaly"] = data.counters?.["Unknown/Anomaly"] || 0;
    attackCounts = data.attack_counts || {};

    const t = Math.max(totalCount, 1);
    document.getElementById("s-total").textContent = totalCount.toLocaleString();
    document.getElementById("s-normal").textContent = counters.Normal.toLocaleString();
    document.getElementById("s-normal-pct").textContent = `${(counters.Normal / t * 100).toFixed(1)}%`;
    document.getElementById("s-attack").textContent = counters.Attack.toLocaleString();
    document.getElementById("s-attack-pct").textContent = `${(counters.Attack / t * 100).toFixed(1)}%`;
    document.getElementById("s-anomaly").textContent = counters["Unknown/Anomaly"].toLocaleString();
    document.getElementById("s-anomaly-pct").textContent = `${(counters["Unknown/Anomaly"] / t * 100).toFixed(1)}%`;

    // Update charts
    const sorted = Object.entries(attackCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);
    attackChart.data.labels = sorted.map(([k]) => k);
    attackChart.data.datasets[0].data = sorted.map(([, v]) => v);
    attackChart.update("none");

    alertChart.data.datasets[0].data = [counters.Normal, counters.Attack, counters["Unknown/Anomaly"]];
    alertChart.update("none");
}

// ---------------------------------------------------------------------------
// Alert Feed helpers & Chart Cleanup
// ---------------------------------------------------------------------------
function alertBadge(alert) {
    if (alert === "Normal") return `<span class="alert-badge alert-normal">✅ NORMAL</span>`;
    if (alert === "Unknown/Anomaly") return `<span class="alert-badge alert-anomaly">⚠️ ANOMALY</span>`;
    return `<span class="alert-badge alert-attack">🚨 ATTACK</span>`;
}
function confColor(conf) {
    return conf >= 80 ? "conf-high" : conf >= 60 ? "conf-mid" : "conf-low";
}


// ---------------------------------------------------------------------------
// Training
// ---------------------------------------------------------------------------
const TRAIN_STAGES = { loading: 25, preprocessing: 55, training: 85, saving: 100 };

function startTraining() {
    const dataset = document.getElementById("train-dataset").value;
    const fileInput = document.getElementById("train-file");
    const sample = parseInt(document.getElementById("train-sample").value) || 0;

    if (!fileInput.files.length) { showToast("Please select a file to train", "error"); return; }

    document.getElementById("train-progress").classList.remove("hidden");
    document.getElementById("btn-train").disabled = true;
    setTrainBar(5, "Starting…");
    document.getElementById("train-result-card").classList.add("hidden");

    const fd = new FormData();
    fd.append("dataset", dataset);
    fd.append("file", fileInput.files[0]);
    if (sample) fd.append("sample", sample.toString());

    fetch("/api/train", {
        method: "POST",
        body: fd,
    }).catch(e => showToast("Train request failed: " + e, "error"));
}

socket.on("train_progress", (d) => { setTrainBar(TRAIN_STAGES[d.stage] || 50, d.msg); });

socket.on("train_done", (d) => {
    setTrainBar(100, "✓ Complete!");
    document.getElementById("train-progress").classList.add("hidden");
    document.getElementById("btn-train").disabled = false;
    refreshModelStatus();
    showTrainResult(d);
    showToast(`Training complete — ${d.accuracy}% accuracy`, "success");
});

socket.on("train_error", (d) => {
    setTrainBar(0, "Error!");
    document.getElementById("train-progress").classList.add("hidden");
    document.getElementById("btn-train").disabled = false;
    showToast("Training error: " + d.msg, "error");
});

function setTrainBar(pct, msg) {
    document.getElementById("train-bar").style.width = pct + "%";
    document.getElementById("train-msg").textContent = msg;
}

function showTrainResult(d) {
    const card = document.getElementById("train-result-card");
    card.classList.remove("hidden");
    const acc = d.accuracy;
    const cls = acc >= 90 ? "acc-excellent" : acc >= 75 ? "acc-good" : "acc-poor";
    const banner = document.getElementById("accuracy-banner");
    banner.className = `accuracy-banner ${cls}`;
    banner.textContent = `📊  ${d.dataset.toUpperCase()}  ·  Accuracy: ${acc}%`;

    const tbody = document.getElementById("report-body");
    tbody.innerHTML = "";
    (d.report || []).forEach(r => {
        const f1 = parseFloat(r.f1);
        const fc = f1 >= 0.9 ? "conf-high" : f1 >= 0.7 ? "conf-mid" : "conf-low";
        tbody.innerHTML += `<tr>
      <td style="font-weight:600;font-family:var(--font-mono)">${r.class}</td>
      <td>${r.precision}</td><td>${r.recall}</td>
      <td class="${fc}" style="font-family:var(--font-mono)">${r.f1}</td>
      <td style="color:var(--text2)">${r.support}</td>
    </tr>`;
    });
}

// ---------------------------------------------------------------------------
// Detection — universal / auto-schema
// ---------------------------------------------------------------------------
function runDetect() {
    const dataset = document.getElementById("detect-dataset").value;
    const fileInput = document.getElementById("detect-file");
    if (!fileInput.files.length) { showToast("Select a file to detect", "error"); return; }

    const statusEl = document.getElementById("detect-status");
    statusEl.textContent = "⏳ Uploading file…";
    document.getElementById("btn-detect").disabled = true;
    document.getElementById("detect-result-card").classList.add("hidden");
    document.getElementById("detect-progress").classList.remove("hidden");
    setDetectBar(5, "Uploading…");

    const fd = new FormData();
    fd.append("dataset", dataset);
    fd.append("file", fileInput.files[0]);

    fetch("/api/detect", { method: "POST", body: fd })
        .then(res => res.json())
        .then(data => {
            if (data.error) {
                showToast(data.error, "error");
                statusEl.textContent = "";
                document.getElementById("detect-progress").classList.add("hidden");
                document.getElementById("btn-detect").disabled = false;
            }
            // If status=="started", Socket.IO events will handle the rest
        })
        .catch(e => {
            showToast("Upload error: " + e, "error");
            statusEl.textContent = "";
            document.getElementById("detect-progress").classList.add("hidden");
            document.getElementById("btn-detect").disabled = false;
        });
}

function setDetectBar(pct, msg) {
    document.getElementById("detect-bar").style.width = pct + "%";
    document.getElementById("detect-msg").textContent = msg;
}

const DETECT_STAGE_PCT = { loading: 15, classifying: null /* uses pct field */ };

socket.on("detect_progress", (d) => {
    const pct = d.pct != null ? d.pct : (DETECT_STAGE_PCT[d.stage] || 10);
    setDetectBar(pct, d.msg);
    document.getElementById("detect-status").textContent = "⏳ " + d.msg;
});

socket.on("detect_done", (data) => {
    setDetectBar(100, "✓ Complete!");
    document.getElementById("detect-progress").classList.add("hidden");
    document.getElementById("btn-detect").disabled = false;

    window.tmpCsvPath = data.tmp_csv_path; // Store the system temp path of the full report

    const schemaLabel = (data.detected_schema || "").toUpperCase();
    const modelLabel = (data.model_used || "").toUpperCase();
    const badge = document.getElementById("schema-badge");
    if (badge) {
        badge.textContent = schemaLabel
            ? `Schema: ${schemaLabel}  •  Model: ${modelLabel}`
            : "";
    }

    document.getElementById("detect-status").textContent =
        `✓ Done — ${data.total.toLocaleString()} records classified`;
    showDetectResult(data);
    showToast(`Detection complete — ${data.total.toLocaleString()} records`, "success");
});

socket.on("detect_error", (d) => {
    setDetectBar(0, "Error!");
    document.getElementById("detect-progress").classList.add("hidden");
    document.getElementById("btn-detect").disabled = false;
    document.getElementById("detect-status").textContent = "";
    showToast("Detection error: " + d.msg, "error");
});

function showDetectResult(data) {
    document.getElementById("detect-result-card").classList.remove("hidden");

    const ct = data.counters;
    const total = data.total;
    updateDashboardStats(data);

    const em = data.eval_metrics || {};

    if (em.has_labels) {
        // ── Metrics panel ─────────────────────────────────────────────────
        document.getElementById("eval-panel").classList.remove("hidden");
        document.getElementById("no-label-panel").classList.add("hidden");

        // Accuracy / F1 banners
        const accCls = em.accuracy >= 90 ? "acc-excellent" : em.accuracy >= 70 ? "acc-good" : "acc-poor";
        const f1Cls = em.weighted_f1 >= 90 ? "acc-excellent" : em.weighted_f1 >= 70 ? "acc-good" : "acc-poor";
        document.getElementById("metrics-banners").innerHTML = `
      <div class="metric-banner-row">
        <div class="metric-banner ${accCls}">
          <div class="metric-banner-label">Overall Accuracy</div>
          <div class="metric-banner-value">${em.accuracy}%</div>
        </div>
        <div class="metric-banner ${f1Cls}">
          <div class="metric-banner-label">Weighted F1</div>
          <div class="metric-banner-value">${em.weighted_f1}%</div>
        </div>
        <div class="metric-banner acc-good">
          <div class="metric-banner-label">Macro F1</div>
          <div class="metric-banner-value">${em.macro_f1}%</div>
        </div>
      </div>`;

        // Per-class table
        const tbody = document.getElementById("eval-body");
        tbody.innerHTML = "";
        (em.per_class || []).sort((a, b) => b.support - a.support).forEach(r => {
            const f1v = r.f1;
            const fc = f1v >= 0.9 ? "conf-high" : f1v >= 0.7 ? "conf-mid" : "conf-low";
            const barPct = Math.round(f1v * 100);
            const barCl = f1v >= 0.9 ? "var(--green)" : f1v >= 0.7 ? "var(--yellow)" : "var(--red)";
            tbody.innerHTML += `<tr>
          <td style="font-weight:700;font-family:var(--font-mono)">${r.class}</td>
          <td class="${fc}" style="font-family:var(--font-mono)">${(r.precision * 100).toFixed(1)}%</td>
          <td class="${fc}" style="font-family:var(--font-mono)">${(r.recall * 100).toFixed(1)}%</td>
          <td class="${fc}" style="font-family:var(--font-mono)">${(r.f1 * 100).toFixed(1)}%</td>
          <td style="color:var(--text2)">${r.support.toLocaleString()}</td>
          <td><div class="f1-bar-wrap"><div class="f1-bar" style="width:${barPct}%;background:${barCl}"></div></div></td>
        </tr>`;
        });

    } else {
        // ── No labels: show attack breakdown ─────────────────────────────
        document.getElementById("eval-panel").classList.add("hidden");
        document.getElementById("no-label-panel").classList.remove("hidden");

        const breakBody = document.getElementById("attack-breakdown-body");
        breakBody.innerHTML = "";
        const sorted = Object.entries(data.attack_counts || {}).sort((a, b) => b[1] - a[1]);
        if (sorted.length === 0) {
            breakBody.innerHTML = `<tr><td colspan="2" style="color:var(--text3);text-align:center">No attacks detected</td></tr>`;
        } else {
            sorted.forEach(([cat, cnt]) => {
                breakBody.innerHTML += `<tr>
            <td style="font-weight:600">${cat}</td>
            <td style="font-family:var(--font-mono);color:var(--red)">${cnt.toLocaleString()}</td>
          </tr>`;
            });
        }
    }

    // ── Render Row Table (Chunked to prevent freezing) ─────────────────
    const tBodyRows = document.getElementById("detect-body");
    tBodyRows.innerHTML = "";

    const records = data.records || [];
    if (records.length === 0) return;

    const chunkSize = 100;
    let currentIndex = 0;

    function renderChunk() {
        const chunk = records.slice(currentIndex, currentIndex + chunkSize);
        if (chunk.length === 0) return;

        let html = "";
        chunk.forEach(r => {
            const tl = r.true_label
                ? `${r.true_label} ${r.true_label === r.classification
                    ? '<span style="color:var(--green)">&#10003;</span>'
                    : '<span style="color:var(--red)">&#10007;</span>'}`
                : "—";
            html += `<tr>
           <td style="color:var(--text3);font-family:var(--font-mono);font-size:11px">${r.row}</td>
           <td style="font-weight:600">${r.classification}</td>
           <td class="${confColor(r.confidence)}" style="font-family:var(--font-mono)">${r.confidence}%</td>
           <td>${tl}</td>
           <td>${alertBadge(r.alert)}</td>
         </tr>`;
        });

        // Use insertAdjacentHTML which is much faster than += innerHTML
        tBodyRows.insertAdjacentHTML('beforeend', html);
        currentIndex += chunkSize;

        if (currentIndex < records.length) {
            requestAnimationFrame(renderChunk);
        }
    }

    // Start chunking
    requestAnimationFrame(renderChunk);

    window.currentRecords = records;
}

// ---------------------------------------------------------------------------
// PDF Export
// ---------------------------------------------------------------------------
function exportCSV() {
    if (!window.tmpCsvPath) {
        showToast("No data to export", "error");
        return;
    }

    const fd = new FormData();
    fd.append("tmp_csv_path", window.tmpCsvPath);

    fetch("/api/save-report", { method: "POST", body: fd })
        .then(res => res.json())
        .then(data => {
            if (data.error) showToast(data.error, "error");
            else showToast("CSV Saved successfully in 'found' folder", "success");
        }).catch(e => {
            showToast("Error saving CSV: " + e, "error");
            console.error(e);
        });
}

// ---------------------------------------------------------------------------
// Toast
// ---------------------------------------------------------------------------
let _toastTimer = null;
function showToast(msg, type = "success") {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.className = `toast ${type}`;
    if (_toastTimer) clearTimeout(_toastTimer);
    _toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
}
