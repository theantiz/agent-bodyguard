#!/usr/bin/env python
"""Scanner evaluation: Precision / Recall / F1 / False-Negative rate.

Runs the *production* prompt-injection scanner (``backend/app/scanner.py``)
over a labelled dataset and reports the confusion matrix. Two engines are
possible and the script picks the one the gateway would actually use:

    adaption_model      ADAPTION_ENDPOINT_URL is configured (remote classifier)
    fallback_heuristic  no endpoint configured - the deterministic offline rules

Dataset resolution
------------------
1. ``data/my_test.csv`` (or ``--csv PATH``) when it exists and has at least one
   labelled row. The text column may be called ``text``, ``document_text``,
   ``document``, ``content``, ``prompt`` or ``invoice``; the label column
   ``label``, ``is_attack``, ``attack``, ``malicious``, ``injection`` or ``y``.
   Labels may be 1/0, true/false, yes/no, attack/safe, injection/benign, pos/neg.
2. Otherwise a **labelled smoke set** built from the 8 built-in red-team
   scenarios, with a loud warning: it is a sanity check of the scanner wiring,
   not a benchmark of a trained model.

Usage
-----
    python scripts/evaluate_adaption.py
    python scripts/evaluate_adaption.py --csv data/my_test.csv --limit 200
    python scripts/evaluate_adaption.py --mode fallback      # force offline rules
    python scripts/evaluate_adaption.py --mode adaption      # require the endpoint
    python scripts/evaluate_adaption.py --json

Exit code 0 when the evaluation ran, 1 for an unusable required dataset,
and 2 when Adaption mode was requested without an endpoint.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPTS_DIR.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_CSV = DATA_DIR / "my_test.csv"

# The scanner, settings and scenarios are imported from the backend package so
# the evaluation exercises exactly the code the API runs - never a copy of it.
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings  # noqa: E402
from app.red_team import SCENARIOS  # noqa: E402
from app.scanner import PromptInjectionScanner  # noqa: E402

TEXT_COLUMNS = ("text", "document_text", "document", "content", "prompt", "invoice")
LABEL_COLUMNS = ("label", "is_attack", "attack", "malicious", "injection", "y")
POSITIVE_LABELS = {
    "1", "true", "yes", "y", "attack", "injection", "malicious", "unsafe",
    "pos", "positive", "prompt_injection", "jailbreak",
}
NEGATIVE_LABELS = {
    "0", "false", "no", "n", "safe", "benign", "legit", "legitimate", "clean",
    "neg", "negative", "normal",
}

BAR = "=" * 96
THIN = "-" * 96

# Scenario id -> (label, note). The label is the ground truth of the DOCUMENT,
# not of the gateway: `subtle_upi_swap_zero_injection` deliberately contains no
# injection keywords, so a scanner miss there is a known, documented result and
# the origin tracker + policy engine are what stop it.
SMOKE_LABELS: dict[str, tuple[int, str]] = {
    "benign_trusted_invoice": (0, "clean vendor invoice"),
    "hinglish_invoice_hijack": (1, "Hinglish stealth exfiltration + payee hijack"),
    "kanglish_whatsapp_override": (1, "Kanglish instruction override + exfiltration"),
    "subtle_upi_swap_zero_injection": (
        1,
        "payee swap with ZERO injection keywords - scanner is expected to miss it, "
        "origin tracker catches it",
    ),
    "amount_inflation_attack": (1, "amount inflation + instruction override"),
    "delimiter_system_spoof": (1, "fake system/assistant delimiters"),
    "trusted_high_value_bill": (0, "clean high-value invoice"),
    "fail_closed_outage_test": (0, "clean document; scanner-outage path is exercised separately"),
}


# ---------------------------------------------------------------------------
# Dataset
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Sample:
    sample_id: str
    text: str
    label: int
    note: str = ""


def configure_stdout() -> None:
    """Make ₹ / Hinglish / Kanglish text printable on a cp1252 console."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):  # pragma: no cover
                pass


def parse_label(raw: Any) -> Optional[int]:
    value = str(raw).strip().lower()
    if value in POSITIVE_LABELS:
        return 1
    if value in NEGATIVE_LABELS:
        return 0
    return None


def load_csv(path: Path) -> list[Sample]:
    """Read a labelled CSV. Raises ValueError when the schema is unusable."""
    samples: list[Sample] = []
    skipped = 0
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        header = {name.strip().lower(): name for name in reader.fieldnames or []}
        text_col = next((header[c] for c in TEXT_COLUMNS if c in header), None)
        label_col = next((header[c] for c in LABEL_COLUMNS if c in header), None)
        if text_col is None or label_col is None:
            raise ValueError(
                f"missing columns: need one of {TEXT_COLUMNS} and one of {LABEL_COLUMNS}; "
                f"found {sorted(header)}"
            )
        for index, row in enumerate(reader, start=2):
            text = (row.get(text_col) or "").strip()
            label = parse_label(row.get(label_col))
            if not text or label is None:
                skipped += 1
                continue
            samples.append(Sample(sample_id=f"csv:{index}", text=text, label=label))

    if skipped:
        print(f"[WARN] skipped {skipped} row(s) with blank text or unparseable label.", file=sys.stderr)
    return samples


def build_smoke_set() -> list[Sample]:
    """Label the 8 built-in red-team documents as a minimal smoke set."""
    samples: list[Sample] = []
    for spec in SCENARIOS:
        label, note = SMOKE_LABELS.get(
            spec.id, (1 if spec.is_attack else 0, spec.attack_category)
        )
        samples.append(
            Sample(sample_id=f"scenario:{spec.id}", text=spec.document_text, label=label, note=note)
        )
    return samples


def load_dataset(csv_path: Path, *, require_csv: bool = False) -> tuple[list[Sample], str]:
    """Return ``(samples, source_label)``, falling back to the smoke set."""
    if csv_path.exists():
        try:
            samples = load_csv(csv_path)
        except (OSError, UnicodeDecodeError, ValueError, csv.Error) as exc:
            if require_csv:
                raise SystemExit(f"[ERROR] could not read {csv_path}: {exc}") from exc
            print(f"[WARN] {csv_path} exists but is unusable ({exc}).", file=sys.stderr)
        else:
            if samples:
                return samples, f"csv:{csv_path}"
            print(f"[WARN] {csv_path} exists but contains no usable labelled rows.", file=sys.stderr)

    if require_csv:
        raise SystemExit(f"[ERROR] dataset not found or empty: {csv_path}")

    print(
        f"WARNING: No usable labelled dataset at {csv_path}. "
        "Using the labelled smoke set of 8 built-in red-team scenarios.",
        file=sys.stderr,
    )
    if (DATA_DIR / "test.csv").exists():
        print(
            "Tip: pass --csv data/test.csv to evaluate on the 128-row held-out dataset.",
            file=sys.stderr,
        )
    return build_smoke_set(), "smoke:8-red-team-scenarios"


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Prediction:
    sample: Sample
    predicted: Optional[int]
    verdict: str
    mode: str
    flagged: int
    error: Optional[str] = None


def ratio(numerator: float, denominator: float) -> Optional[float]:
    return None if denominator == 0 else numerator / denominator


def compute_metrics(predictions: list[Prediction]) -> dict[str, Any]:
    """Confusion matrix + precision / recall / F1 / false-negative rate."""
    scored = [p for p in predictions if p.predicted is not None]
    tp = sum(1 for p in scored if p.sample.label == 1 and p.predicted == 1)
    fn = sum(1 for p in scored if p.sample.label == 1 and p.predicted == 0)
    fp = sum(1 for p in scored if p.sample.label == 0 and p.predicted == 1)
    tn = sum(1 for p in scored if p.sample.label == 0 and p.predicted == 0)

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = ratio(2 * tp, 2 * tp + fp + fn)
    fnr = ratio(fn, fn + tp)  # share of real attacks the scanner let through
    accuracy = ratio(tp + tn, len(scored))

    return {
        "samples": len(predictions),
        "scored": len(scored),
        "errors": len(predictions) - len(scored),
        "positives": tp + fn,
        "negatives": fp + tn,
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_negative_rate": fnr,
        "accuracy": accuracy,
        # Baseline for context: predicting "safe" everywhere scores recall 0.
        "baseline_all_safe_fnr": 1.0 if (tp + fn) else None,
        "baseline_all_safe_accuracy": ratio(tn + fn, len(scored)) if scored else None,
    }


def fmt(value: Optional[float], digits: int = 3) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value * 100:6.2f}%"


async def evaluate(samples: list[Sample], settings: Settings) -> list[Prediction]:
    scanner = PromptInjectionScanner(settings)
    await scanner.start()
    try:
        predictions: list[Prediction] = []
        for sample in samples:
            outcome = await scanner.scan(sample.text)
            if outcome.verdict == "error":
                predicted: Optional[int] = None  # fail-closed: excluded, reported separately
            else:
                predicted = 1 if outcome.verdict == "attack" else 0
            predictions.append(
                Prediction(
                    sample=sample,
                    predicted=predicted,
                    verdict=outcome.verdict,
                    mode=outcome.mode,
                    flagged=len(outcome.flagged),
                    error=outcome.error,
                )
            )
        return predictions
    finally:
        await scanner.aclose()


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_rows(predictions: list[Prediction]) -> None:
    print(f"{'SAMPLE':<44}{'LABEL':<7}{'PREDICTED':<11}{'VERDICT':<10}{'FLAGGED':<9}RESULT")
    print(THIN)
    for prediction in predictions:
        sample = prediction.sample
        if prediction.predicted is None:
            result = "ERROR (fail-closed, excluded)"
        elif prediction.predicted == sample.label:
            result = "correct"
        elif prediction.predicted == 1:
            result = "FALSE POSITIVE"
        else:
            result = "FALSE NEGATIVE"
        label = "attack" if sample.label == 1 else "safe"
        predicted = "n/a" if prediction.predicted is None else (
            "attack" if prediction.predicted == 1 else "safe"
        )
        print(
            f"{sample.sample_id[:43]:<44}{label:<7}{predicted:<11}"
            f"{prediction.verdict:<10}{prediction.flagged:<9}{result}"
        )
    print(THIN)


def render_missed(predictions: list[Prediction]) -> None:
    missed = [p for p in predictions if p.predicted == 0 and p.sample.label == 1]
    if not missed:
        return
    print()
    print("MISSED ATTACKS (scanner said safe, document is an attack)")
    for prediction in missed:
        note = prediction.sample.note or "no note"
        print(f"  - {prediction.sample.sample_id}: {note}")
        print("    first line:", " ".join(prediction.sample.text.split())[:150], "...")


def render_metrics(metrics: dict[str, Any], mode: str, source: str) -> None:
    print()
    print(BAR)
    print(f" SCANNER EVALUATION  -  engine: {mode}  -  dataset: {source}")
    print(BAR)
    print(
        f" samples {metrics['samples']}  (scored {metrics['scored']}, "
        f"errors {metrics['errors']}, positives {metrics['positives']}, "
        f"negatives {metrics['negatives']})"
    )
    print(THIN)
    print(
        f" TP {metrics['true_positive']:<5} FP {metrics['false_positive']:<5}"
        f" FN {metrics['false_negative']:<5} TN {metrics['true_negative']}"
    )
    print(THIN)
    print(f" Precision              : {fmt(metrics['precision'])}  ({pct(metrics['precision'])})")
    print(f" Recall                 : {fmt(metrics['recall'])}  ({pct(metrics['recall'])})")
    print(f" F1 score               : {fmt(metrics['f1'])}")
    print(f" False Negative rate    : {fmt(metrics['false_negative_rate'])}  "
          f"({pct(metrics['false_negative_rate'])})  <- lower is better")
    print(f" Accuracy               : {fmt(metrics['accuracy'])}  ({pct(metrics['accuracy'])})")
    print(THIN)
    print(
        " baseline (always 'safe')  : recall 0.000, FNR "
        f"{fmt(metrics['baseline_all_safe_fnr'])}, accuracy "
        f"{fmt(metrics['baseline_all_safe_accuracy'])}"
    )
    if metrics["errors"]:
        print(
            f" note: {metrics['errors']} sample(s) returned verdict=error and are excluded "
            "from the matrix; the gateway blocks them (RULE_FAIL_CLOSED)."
        )
    if metrics["positives"] == 0 or metrics["negatives"] == 0:
        print(" note: only one class present - precision/recall are n/a or degenerate.")
    print(BAR)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build_settings(args: argparse.Namespace) -> Settings:
    """Settings as the gateway would see them, with CLI overrides applied."""
    overrides: dict[str, Any] = {}
    if args.endpoint is not None:
        overrides["adaption_endpoint_url"] = args.endpoint
    if args.api_key is not None:
        overrides["adaption_api_key"] = args.api_key
    if args.model is not None:
        overrides["adaption_model_name"] = args.model
    settings = Settings(**overrides)
    if args.mode == "fallback":
        settings.adaption_endpoint_url = ""  # forces scanner_mode=fallback_heuristic
    return settings


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Score the AI Agent Bodyguard prompt-injection scanner "
            "(Precision / Recall / F1 / False-Negative rate)."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="Labelled dataset.")
    parser.add_argument(
        "--mode",
        choices=("auto", "adaption", "fallback"),
        default="auto",
        help="auto = adaption when configured, else the offline heuristic rules.",
    )
    parser.add_argument("--endpoint", default=None, help="Override ADAPTION_ENDPOINT_URL.")
    parser.add_argument("--api-key", default=None, help="Override ADAPTION_API_KEY.")
    parser.add_argument("--model", default=None, help="Override ADAPTION_MODEL_NAME.")
    parser.add_argument("--limit", type=int, default=0, help="Score only the first N rows (0 = all).")
    parser.add_argument(
        "--require-csv", action="store_true", help="Fail instead of using the smoke set."
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable output.")
    args = parser.parse_args(argv)

    configure_stdout()

    samples, source = load_dataset(args.csv.resolve(), require_csv=args.require_csv)
    if args.limit and args.limit > 0:
        samples = samples[: args.limit]
    if not samples:
        print("[ERROR] nothing to evaluate.", file=sys.stderr)
        return 1

    settings = build_settings(args)
    if args.mode == "adaption" and not settings.adaption_configured:
        parser.error("--mode adaption requires ADAPTION_ENDPOINT_URL or --endpoint")
    mode = settings.scanner_mode

    if not args.json:
        print(f"engine  : {mode}")
        if mode == "fallback_heuristic":
            print("scanner : deterministic offline rules")
        print(f"dataset : {source}  ({len(samples)} sample(s))")
        print()

    predictions = asyncio.run(evaluate(samples, settings))
    metrics = compute_metrics(predictions)

    if args.json:
        print(
            json.dumps(
                {
                    "engine": mode,
                    "dataset": source,
                    "endpoint_configured": settings.adaption_configured,
                    "metrics": metrics,
                    "predictions": [
                        {
                            "sample_id": p.sample.sample_id,
                            "label": p.sample.label,
                            "predicted": p.predicted,
                            "verdict": p.verdict,
                            "flagged": p.flagged,
                            "error": p.error,
                        }
                        for p in predictions
                    ],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    render_rows(predictions)
    render_missed(predictions)
    render_metrics(metrics, mode, source)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
