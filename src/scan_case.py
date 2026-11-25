import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from scanner import scan_pdf_bytes

RULE_VERSION = "static-url-v1"


def create_case(pdf_path, output_folder):
    pdf_path = Path(pdf_path)
    output_folder = Path(output_folder)
    output_folder.mkdir(parents=True, exist_ok=True)

    case = {
        "case_id": str(uuid4()),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "filename": pdf_path.name,
        "rule_version": RULE_VERSION,
        "status": "INCOMPLETE",
        "overall_risk": "UNVERIFIED",
        "proposed_action": "HOLD FOR REVIEW"
    }

    try:
        data = pdf_path.read_bytes()
        case["sha256"] = hashlib.sha256(data).hexdigest()
        report = scan_pdf_bytes(data, pdf_path.name)
        case["scan_report"] = report

        if report["findings"]:
            order = {"LOW": 0, "REVIEW": 1, "HIGH": 2}
            risk = max(
                (item["assessment"]["risk"] for item in report["findings"]),
                key=order.get
            )
            case["status"] = "STATIC_COMPLETE"
            case["overall_risk"] = risk
            case["proposed_action"] = {
                "LOW": "RELEASE CANDIDATE - APPROVAL REQUIRED",
                "REVIEW": "HOLD FOR REVIEW",
                "HIGH": "QUARANTINE PROPOSED"
            }[risk]
        else:
            case["reason"] = "No QR decoded; document remains unverified."

    except Exception as error:
        case["error"] = f"{type(error).__name__}: {error}"

    result_path = output_folder / f"{case['case_id']}.json"
    result_path.write_text(
        json.dumps(case, indent=2), encoding="utf-8"
    )

    # Each line records one scan case.
    with (output_folder / "case_log.jsonl").open(
        "a", encoding="utf-8"
    ) as log:
        log.write(json.dumps(case) + "\n")

    print(
        f"{pdf_path.name}: {case['overall_risk']} | "
        f"{case['status']} | {result_path}"
    )
    return case


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("pdf")
    parser.add_argument("--output", default="evidence/week3/cases")
    args = parser.parse_args()
    create_case(args.pdf, args.output)