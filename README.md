# PDF QR Phishing Detection — MIS5320 Part B

## Project
Extends the Part A offline PDF QR scanner towards a hybrid
static and dynamic inspection system.

## Team

- Muhammad Usman Khan — 250150
- Umair Tahir — 250152
- Jassy Rani Das — 250189

## Current status
The offline scanner extracts QR payloads, applies explainable URL
rules, and generates JSON and HTML reports. All 10 baseline tests
passed during Week 1 setup.

Dynamic inspection, analyst review and integration remain planned.

## Folders
- src: scanner source code
- tests: automated tests
- samples: synthetic test PDFs
- results: supplied Part A results
- evidence/week1: new Part B execution evidence

## Environment
Standard Python 3.14.10.
Installed package versions are recorded in requirements.txt.