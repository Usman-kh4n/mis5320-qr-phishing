import csv
import hashlib
import io
import json
import math
import random
from collections import Counter
from pathlib import Path
from time import perf_counter

import fitz
import qrcode

from scanner import scan_pdf_bytes


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data/processed/dataset_clean.csv"
OUT = ROOT / "evidence/week6/pdf_evaluation"
PDF_FOLDER = OUT / "pdfs"
REPORT_FOLDER = OUT / "reports"

PDF_FOLDER.mkdir(parents=True, exist_ok=True)
REPORT_FOLDER.mkdir(parents=True, exist_ok=True)

with SOURCE.open(encoding="utf-8-sig", newline="") as file:
    records = list(csv.DictReader(file))

# Select 20 records from each class using a fixed seed.
random_generator = random.Random(42)
selected = []

for label in ("legitimate", "phishing"):
    group = [
        row for row in records
        if row["status"] == label
    ]
    selected.extend(random_generator.sample(group, 20))

results = []
times = []

for number, row in enumerate(selected, 1):
    case_id = f"pdf_{number:03d}"
    pdf_path = PDF_FOLDER / f"{case_id}.pdf"

    # Encode the original URL without opening it.
    image = io.BytesIO()
    qrcode.make(row["url"]).save(image, format="PNG")

    with fitz.open() as document:
        page = document.new_page(width=595, height=842)
        page.insert_image(
            fitz.Rect(100, 100, 350, 350),
            stream=image.getvalue()
        )
        document.save(pdf_path)

    result = {
        "case_id": case_id,
        "actual_label": row["status"],
        "expected_url": row["url"],
        "decoded_url": "",
        "exact_decode": False,
        "risk": "UNVERIFIED",
        "elapsed_ms": 0,
        "error": ""
    }

    started = perf_counter()

    try:
        report = scan_pdf_bytes(
            pdf_path.read_bytes(), pdf_path.name
        )

        findings = report["findings"]
        decoded = [item["payload"] for item in findings]

        # Each generated PDF contains one expected QR payload.
        result["exact_decode"] = decoded == [row["url"]]
        result["decoded_url"] = " | ".join(decoded)

        if result["exact_decode"]:
            result["risk"] = findings[0]["assessment"]["risk"]

        (REPORT_FOLDER / f"{case_id}.json").write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )

    except Exception as error:
        result["error"] = (
            f"{type(error).__name__}: {error}"
        )

    # Measure file reading and scanning, including report JSON writing.
    elapsed = (perf_counter() - started) * 1000
    result["elapsed_ms"] = round(elapsed, 2)
    times.append(elapsed)
    results.append(result)

    print(
        f"{case_id}: {row['status']} | "
        f"decoded={result['exact_decode']} | "
        f"{result['risk']} | {elapsed:.2f} ms"
    )

with (OUT / "pdf_results.csv").open(
    "w", encoding="utf-8", newline=""
) as file:
    writer = csv.DictWriter(
        file, fieldnames=list(results[0])
    )
    writer.writeheader()
    writer.writerows(results)

matched = sum(item["exact_decode"] for item in results)
ordered_times = sorted(times)
p95 = ordered_times[math.ceil(0.95 * len(times)) - 1]

risk_counts = {
    label: dict(Counter(
        item["risk"] for item in results
        if item["actual_label"] == label
    ))
    for label in ("legitimate", "phishing")
}

summary = {
    "sample_seed": 42,
    "source_sha256": hashlib.sha256(
        SOURCE.read_bytes()
    ).hexdigest(),
    "pdf_count": len(results),
    "class_counts": {
        "legitimate": 20,
        "phishing": 20
    },
    "exact_decodes": matched,
    "decode_success_percent": round(
        matched / len(results) * 100, 2
    ),
    "errors": sum(bool(item["error"]) for item in results),
    "mean_processing_ms": round(sum(times) / len(times), 2),
    "p95_processing_ms": round(p95, 2),
    "maximum_processing_ms": round(max(times), 2),
    "timing_scope": (
        "PDF file reading, scanning and report JSON writing; "
        "excludes QR/PDF generation"
    ),
    "risk_by_actual_label": risk_counts,
    "limitations": [
        "Generated PDFs, not collected phishing attachments.",
        "No URLs visited.",
        "Single standard-size QR code per PDF.",
        "Decoding success is not phishing detection accuracy.",
        "Sample comes from the previously evaluated dataset; "
        "it is not an independent holdout set.",
        "Risk results use deterministic rules, not a trained model."
    ]
}

(OUT / "pdf_summary.json").write_text(
    json.dumps(summary, indent=2),
    encoding="utf-8"
)

print("\nSummary:")
print(json.dumps(summary, indent=2))