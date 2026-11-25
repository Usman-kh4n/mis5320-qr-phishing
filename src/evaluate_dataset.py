import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from urllib.parse import urlsplit

from scanner import assess_url

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data/raw/dataset_B_05_2020.csv"
CLEAN = ROOT / "data/processed/dataset_clean.csv"
OUT = ROOT / "evidence/week3"

CLEAN.parent.mkdir(parents=True, exist_ok=True)
OUT.mkdir(parents=True, exist_ok=True)

with SOURCE.open(encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file)
    columns = reader.fieldnames
    rows = list(reader)

if not columns or not {"url", "status"}.issubset(columns):
    raise ValueError("Dataset must contain url and status columns.")

blank_cells = sum(
    value is None or str(value).strip() == ""
    for row in rows for value in row.values()
)

# Keep the first occurrence of each URL.
# Stop if a repeated URL has conflicting ground-truth labels.
unique = {}
invalid = 0
duplicates = 0

for row in rows:
    url = row["url"].strip()
    label = row["status"].strip().lower()

    try:
        parsed = urlsplit(url)
        valid = parsed.scheme in ("http", "https") and bool(parsed.hostname)
    except ValueError:
        valid = False

    if not valid or label not in ("legitimate", "phishing"):
        invalid += 1
        continue

    if url in unique:
        if unique[url]["status"] != label:
            raise ValueError("Conflicting labels found for a repeated URL.")
        duplicates += 1
        continue

    row["url"] = url
    row["status"] = label
    unique[url] = row

clean_rows = list(unique.values())

with CLEAN.open("w", encoding="utf-8", newline="") as file:
    writer = csv.DictWriter(file, fieldnames=columns)
    writer.writeheader()
    writer.writerows(clean_rows)

# Evaluate the existing rules without visiting any URLs.
started = perf_counter()
counts = {
    label: {"LOW": 0, "REVIEW": 0, "HIGH": 0}
    for label in ("legitimate", "phishing")
}

with (OUT / "url_predictions.csv").open(
    "w", encoding="utf-8", newline=""
) as file:
    writer = csv.DictWriter(
        file,
        fieldnames=["url", "actual_label", "risk", "score", "reasons"]
    )
    writer.writeheader()

    for row in clean_rows:
        result = assess_url(row["url"])
        counts[row["status"]][result["risk"]] += 1
        writer.writerow({
            "url": row["url"],
            "actual_label": row["status"],
            "risk": result["risk"],
            "score": result["score"],
            "reasons": "; ".join(result["reasons"])
        })

summary = {
    "run_utc": datetime.now(timezone.utc).isoformat(),
    "dataset_doi": "10.17632/c2gw7fy2j4.3",
    "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
    "raw_rows": len(rows),
    "columns": len(columns),
    "blank_cells": blank_cells,
    "duplicate_urls_removed": duplicates,
    "invalid_rows_removed": invalid,
    "clean_rows": len(clean_rows),
    "class_counts": dict(Counter(row["status"] for row in clean_rows)),
    "risk_by_actual_label": counts,
    "evaluation_seconds": round(perf_counter() - started, 3),
    "method": "Existing deterministic URL rules; no training or tuning.",
    "limitations": [
        "No URLs visited.",
        "Only the URL column is scored; supplied features are retained but unused.",
        "REVIEW means unresolved and requires further investigation.",
        "LOW is not proof of safety.",
        "This evaluates URL triage, not PDF extraction or dynamic inspection."
    ]
}

(OUT / "dataset_summary.json").write_text(
    json.dumps(summary, indent=2), encoding="utf-8"
)

print(json.dumps(summary, indent=2))
print("\nSaved cleaned data, predictions and summary successfully.")