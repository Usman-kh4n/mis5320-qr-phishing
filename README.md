# PDF QR Phishing Detection — MIS5320 Part B

## Project

Extends the Part A offline PDF QR scanner towards a hybrid
static and dynamic inspection system.

## Team

- Muhammad Usman Khan — 250150
- Umair Tahir — 250152
- Jassy Rani Das — 250189

## Current status

The scanner extracts QR payloads from PDFs, applies explainable
URL rules and generates JSON and HTML reports.

Week 3 additions:
- Dataset preparation and offline URL evaluation.
- Unique scan case IDs, UTC timestamps and rule versions.
- Overall case results and a JSONL case log.
- UNVERIFIED status for missing files and QR-free PDFs.

The dataset contained 11,430 records. One repeated URL was removed,
leaving 11,429 URLs for evaluation. Existing rules were used without
training a machine-learning model or visiting websites.

All 10 baseline tests passed in the Week 3 run. Additional checks
verified dataset outputs and five scan case records.

The rules have detection limitations. LOW does not guarantee safety,
and REVIEW requires further investigation.

Dynamic inspection, authenticated analyst review and integration
remain planned.

## Folders

- src: scanner, dataset evaluation and case-logging scripts
- tests: automated baseline tests
- samples: synthetic test PDFs
- results: supplied Part A results
- data/raw: original dataset
- data/processed: cleaned dataset
- evidence/week1: Week 1 execution evidence
- evidence/week3: evaluation results, validation logs and scan cases

## Dataset

Web page phishing detection, Version 3.
Creators: Abdelhakim Hannousse and Salima Yahiouche.
Source: https://doi.org/10.17632/c2gw7fy2j4.3
Licence: CC BY 4.0.

Only URL strings are scored by the current rules. The supplied
feature columns are retained but unused. PDF/QR extraction is
tested separately using sample PDFs.

## Environment

Standard Python 3.14.10.
Installed package versions are recorded in requirements.txt.

## Run

Run these commands from the project folder on Windows:

    .\.venv\Scripts\python.exe -m unittest discover -s tests -v
    .\.venv\Scripts\python.exe src\evaluate_dataset.py
    .\.venv\Scripts\python.exe src\scan_case.py samples\low.pdf