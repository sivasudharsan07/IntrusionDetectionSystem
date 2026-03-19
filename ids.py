"""
main.py  (ids.py)
=================
CLI entry point for the IDS Intrusion Detection System.

Usage
-----
  python ids.py train  --dataset nsl-kdd    --file data/KDDTrain+.txt
  python ids.py train  --dataset unsw-nb15  --file data/unsw_train.csv
  python ids.py train  --dataset cic-ids2017 --file data/Monday.csv [data/Tuesday.csv ...]

  python ids.py detect --dataset nsl-kdd    --file data/KDDTest+.txt
  python ids.py detect --dataset unsw-nb15  --file data/unsw_test.csv
  python ids.py detect --dataset cic-ids2017 --file data/sample.csv

Author: IDS Project
Python: 3.10+
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import click
import numpy as np
import pandas as pd
from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from model_engine import HybridIDSEngine
from preprocessing import NetworkDataEngineer

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
SOURCE_DIR = Path(__file__).parent
MODEL_DIR = SOURCE_DIR / "models"
LOG_FILE = SOURCE_DIR / "ids.log"

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        RichHandler(rich_tracebacks=True, markup=True),
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ],
)
logger = logging.getLogger("ids")

# ---------------------------------------------------------------------------
# Rich console
# ---------------------------------------------------------------------------
console = Console()


# ---------------------------------------------------------------------------
# Shared banner
# ---------------------------------------------------------------------------

def _print_banner() -> None:
    banner = Text()
    banner.append("⚡ IDS INTRUSION DETECTION SYSTEM ⚡\n", style="bold cyan")
    banner.append("  NSL-KDD · CIC-IDS2017 · UNSW-NB15\n", style="dim")
    banner.append("  XGBoost + Isolation Forest Hybrid Engine", style="italic magenta")
    console.print(
        Panel(banner, border_style="bright_blue", padding=(1, 4)),
        justify="center",
    )
    console.print()


# ---------------------------------------------------------------------------
# CLI root
# ---------------------------------------------------------------------------

@click.group()
def cli():
    """IDS Intrusion Detection System — Hybrid ML Engine."""


# ---------------------------------------------------------------------------
# TRAIN command
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--dataset",
    "-d",
    required=True,
    type=click.Choice(["nsl-kdd", "cic-ids2017", "unsw-nb15"], case_sensitive=False),
    help="Source dataset to train on.",
)
@click.option(
    "--file",
    "-f",
    "files",
    required=True,
    multiple=True,
    help="Path(s) to training CSV/TXT file(s). Pass multiple -f flags for CIC-IDS2017.",
)
@click.option(
    "--sample",
    "-s",
    default=None,
    type=int,
    help="Optional: limit rows per file (for quick testing).",
)
def train(dataset: str, files: tuple[str, ...], sample: int | None) -> None:
    """Train the IDS on a labelled dataset and save models to disk."""
    _print_banner()
    dataset = dataset.lower()
    logger.info("TRAIN  dataset=%s  files=%s", dataset, files)

    eng = NetworkDataEngineer()
    model = HybridIDSEngine()

    # ---- Load raw data ---------------------------------------------------
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        t_load = progress.add_task("[cyan]Loading dataset …", total=None)

        try:
            if dataset == "nsl-kdd":
                df = eng.load_nsl_kdd(files[0])
            elif dataset == "cic-ids2017":
                df = eng.load_cic_ids2017(list(files))
            else:  # unsw-nb15
                df = eng.load_unsw_nb15(files[0])
        except Exception as exc:
            logger.error("Failed to load dataset: %s", exc)
            console.print(f"[red bold]ERROR:[/] {exc}")
            sys.exit(1)

        if sample:
            df = df.sample(min(sample, len(df)), random_state=42)
            logger.info("Sampled %d rows", len(df))

        progress.update(t_load, completed=1, total=1, description="[green]Data loaded ✓")

        # ---- Preprocess --------------------------------------------------
        t_pre = progress.add_task("[cyan]Preprocessing …", total=None)
        try:
            X, y = eng.fit_transform(df, dataset=dataset)
        except Exception as exc:
            logger.error("Preprocessing failed: %s", exc)
            console.print(f"[red bold]PREPROCESSING ERROR:[/] {exc}")
            sys.exit(1)
        progress.update(t_pre, completed=1, total=1, description="[green]Preprocessing ✓")

        # ---- Train models ------------------------------------------------
        t_train = progress.add_task("[cyan]Training hybrid models …", total=None)
        try:
            metrics = model.train(X, y, label_encoder=eng.label_encoder)
        except Exception as exc:
            logger.error("Training failed: %s", exc)
            console.print(f"[red bold]TRAINING ERROR:[/] {exc}")
            sys.exit(1)
        progress.update(t_train, completed=1, total=1, description="[green]Training ✓")

        # ---- Save --------------------------------------------------------
        t_save = progress.add_task("[cyan]Saving models …", total=None)
        dataset_model_dir = MODEL_DIR / dataset.replace("-", "_")
        eng.save(dataset_model_dir / "preprocessor.joblib")
        model.save(dataset_model_dir)
        progress.update(t_save, completed=1, total=1, description="[green]Models saved ✓")

    # ---- Metrics report --------------------------------------------------
    acc = metrics["accuracy"]
    report = metrics["classification_report"]

    console.print()
    console.print(
        Panel(
            f"[bold green]Training Complete![/bold green]\n\n"
            f"[white]Dataset:[/white]  [cyan]{dataset.upper()}[/cyan]\n"
            f"[white]Samples:[/white]  [yellow]{len(df):,}[/yellow]\n"
            f"[white]Features:[/white] [yellow]{X.shape[1]}[/yellow]\n"
            f"[white]Classes:[/white]  [yellow]{len(set(y))}[/yellow]\n"
            f"[white]Models saved →[/white] [dim]{dataset_model_dir}[/dim]",
            title="[bold cyan]📊 Training Summary[/]",
            border_style="green",
            padding=(1, 4),
        )
    )

    # Accuracy badge
    color = "green" if acc >= 0.90 else ("yellow" if acc >= 0.75 else "red")
    console.print(
        f"\n  [bold]Overall Accuracy:[/bold] [{color}]{acc * 100:.2f}%[/{color}]\n"
    )

    # Classification report table
    report_table = Table(
        title="Per-Class Metrics",
        box=box.ROUNDED,
        border_style="bright_blue",
        show_header=True,
    )
    report_table.add_column("Class", style="cyan", no_wrap=True)
    report_table.add_column("Precision", justify="right")
    report_table.add_column("Recall", justify="right")
    report_table.add_column("F1-Score", justify="right")
    report_table.add_column("Support", justify="right", style="dim")

    for line in report.strip().splitlines():
        parts = line.split()
        if len(parts) == 5:
            cls_name = parts[0]
            prec, rec, f1, sup = parts[1], parts[2], parts[3], parts[4]
            f1_val = float(f1)
            f1_color = "green" if f1_val >= 0.9 else ("yellow" if f1_val >= 0.7 else "red")
            report_table.add_row(
                cls_name, prec, rec,
                f"[{f1_color}]{f1}[/{f1_color}]", sup
            )
        elif len(parts) >= 2 and parts[0] == "accuracy":
            pass  # already shown above

    console.print(report_table)
    console.print()
    logger.info("Training complete — Accuracy=%.4f", acc)


# ---------------------------------------------------------------------------
# DETECT command
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--dataset",
    "-d",
    required=True,
    type=click.Choice(["nsl-kdd", "cic-ids2017", "unsw-nb15"], case_sensitive=False),
    help="Dataset type (determines schema mapping).",
)
@click.option(
    "--file",
    "-f",
    required=True,
    help="Path to CSV/TXT file to classify (single row or batch).",
)
@click.option(
    "--top",
    "-t",
    default=50,
    show_default=True,
    help="Show at most N rows in the output table.",
)
def detect(dataset: str, file: str, top: int) -> None:
    """Classify network traffic records as Normal or Attack."""
    _print_banner()
    dataset = dataset.lower()
    logger.info("DETECT  dataset=%s  file=%s", dataset, file)

    # ---- Check models exist ----------------------------------------------
    dataset_model_dir = MODEL_DIR / dataset.replace("-", "_")
    preprocessor_path = dataset_model_dir / "preprocessor.joblib"

    missing = [
        p for p in [
            preprocessor_path,
            dataset_model_dir / HybridIDSEngine.MODEL_FILE,
            dataset_model_dir / HybridIDSEngine.ISO_FILE,
            dataset_model_dir / HybridIDSEngine.META_FILE,
        ]
        if not p.exists()
    ]
    if missing:
        console.print(
            f"[red bold]ERROR:[/] No trained model found for [cyan]{dataset}[/cyan].\n"
            f"Run first: [yellow]python ids.py train --dataset {dataset} --file <path>[/yellow]"
        )
        sys.exit(1)

    # ---- Load preprocessor and models ------------------------------------
    with console.status("[cyan]Loading models …"):
        try:
            eng = NetworkDataEngineer.load(preprocessor_path)
            model = HybridIDSEngine.load(dataset_model_dir)
        except Exception as exc:
            logger.error("Model load error: %s", exc)
            console.print(f"[red bold]MODEL LOAD ERROR:[/] {exc}")
            sys.exit(1)

    # ---- Load input data -------------------------------------------------
    with console.status("[cyan]Loading input file …"):
        try:
            if dataset == "nsl-kdd":
                df = eng.load_nsl_kdd(file)
            elif dataset == "cic-ids2017":
                df = eng.load_cic_ids2017([file])
            else:
                df = eng.load_unsw_nb15(file)
        except Exception as exc:
            logger.error("File load error: %s", exc)
            console.print(f"[red bold]FILE LOAD ERROR:[/] {exc}")
            sys.exit(1)

    # Determine if ground truth labels are available
    has_label = _has_labels(df, dataset)

    with console.status("[cyan]Preprocessing …"):
        try:
            X, y_true = eng.transform(df, dataset=dataset, has_label=has_label)
        except Exception as exc:
            logger.error("Preprocessing error: %s", exc)
            console.print(f"[red bold]PREPROCESSING ERROR:[/] {exc}")
            sys.exit(1)

    # ---- Run inference ---------------------------------------------------
    with console.status("[cyan]Running hybrid inference …"):
        try:
            labels, confidences, alert_types = model.predict(X)
        except Exception as exc:
            logger.error("Inference error: %s", exc)
            console.print(f"[red bold]INFERENCE ERROR:[/] {exc}")
            sys.exit(1)

    # ---- Build results table --------------------------------------------
    n_total = len(labels)
    n_display = min(n_total, top)

    result_table = Table(
        title=f"[bold]Detection Results[/bold] — [cyan]{dataset.upper()}[/cyan]  "
              f"({n_total:,} records, showing {n_display})",
        box=box.ROUNDED,
        border_style="bright_blue",
        show_header=True,
        header_style="bold white on dark_blue",
    )
    result_table.add_column("#", style="dim", justify="right", width=6)
    result_table.add_column("Classification", min_width=18)
    result_table.add_column("Confidence", justify="right", min_width=12)
    if has_label and y_true is not None:
        result_table.add_column("True Label", min_width=16)
    result_table.add_column("Alert", min_width=18)

    for i in range(n_display):
        alert = alert_types[i]
        conf = confidences[i]
        cls = labels[i]

        # Alert column styling
        if alert == "Normal":
            alert_text = Text("✅ NORMAL", style="bold green")
            cls_color = "green"
        elif alert == "Unknown/Anomaly":
            alert_text = Text("⚠️  ANOMALY", style="bold yellow")
            cls_color = "yellow"
        else:
            alert_text = Text("🚨 ATTACK", style="bold red")
            cls_color = "red"

        # Confidence color
        conf_color = (
            "green" if conf >= 0.80 else ("yellow" if conf >= 0.60 else "red")
        )

        row = [
            str(i + 1),
            f"[{cls_color}]{cls}[/{cls_color}]",
            f"[{conf_color}]{conf * 100:.1f}%[/{conf_color}]",
        ]
        if has_label and y_true is not None:
            true_name = eng.decode_labels(np.array([y_true[i]]))[0]
            match = ("[green]✓[/green]" if true_name == cls else "[red]✗[/red]")
            row.append(f"{true_name} {match}")
        row.append(alert_text)
        result_table.add_row(*row)

    console.print()
    console.print(result_table)

    # ---- Summary statistics ---------------------------------------------
    total_normal = alert_types.count("Normal")
    total_attack = alert_types.count("Attack")
    total_anomaly = alert_types.count("Unknown/Anomaly")

    # Attack breakdown
    attack_counts: dict[str, int] = {}
    for lbl, alert in zip(labels, alert_types):
        if alert != "Normal":
            attack_counts[lbl] = attack_counts.get(lbl, 0) + 1

    summary_table = Table(
        title="Summary",
        box=box.SIMPLE_HEAD,
        border_style="dim",
        show_header=False,
    )
    summary_table.add_column("Metric", style="bold")
    summary_table.add_column("Value", justify="right")
    summary_table.add_row("Total Records", str(n_total))
    summary_table.add_row("[green]Normal[/green]", f"[green]{total_normal}[/green]")
    summary_table.add_row("[red]Attack[/red]", f"[red]{total_attack}[/red]")
    summary_table.add_row("[yellow]Unknown/Anomaly[/yellow]", f"[yellow]{total_anomaly}[/yellow]")

    breakdown_table = Table(
        title="Attack Breakdown",
        box=box.SIMPLE_HEAD,
        border_style="dim",
    )
    breakdown_table.add_column("Category", style="red")
    breakdown_table.add_column("Count", justify="right")
    for cat, cnt in sorted(attack_counts.items(), key=lambda x: -x[1]):
        breakdown_table.add_row(cat, str(cnt))

    console.print()
    console.print(Columns([summary_table, breakdown_table]))
    console.print()

    logger.info(
        "DETECT complete — total=%d  normal=%d  attack=%d  anomaly=%d",
        n_total, total_normal, total_attack, total_anomaly,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _has_labels(df: pd.DataFrame, dataset: str) -> bool:
    """Check if the loaded DataFrame likely contains ground-truth labels."""
    if dataset == "nsl-kdd":
        # NSL-KDD has no header — columns are integers; label is col index 41
        return df.shape[1] >= 42
    # For CSV-based datasets, columns are strings
    cols_lower = {str(c).strip().lower() for c in df.columns}
    if dataset == "cic-ids2017":
        return "label" in cols_lower
    if dataset == "unsw-nb15":
        return "attack_cat" in cols_lower or "label" in cols_lower
    return False


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    cli()
