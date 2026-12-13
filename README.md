# Asset Risk Report

A small Python tool that turns a vulnerability-scan export into a ranked risk summary. It answers the first triage question: **which asset should I look at first?**

Each asset is scored as `open vulnerabilities × average CVSS`. The tool totals the risk across all assets, names the highest-risk one, and writes a plain-text report. Malformed scan data is rejected with a clear message instead of silently producing a wrong report.

## Features

- Parses a CSV scan export, skipping blank lines and `#` comment lines
- Validates every row: field count, numeric values, no negatives, CVSS between 0 and 10
- Scores each asset and identifies the highest-risk asset
- Writes a plain-text report, with CVSS shown to 2 decimals
- Never crashes on bad input: it reports the problem and asks for the file names again
- Files are always closed, including when an error happens mid-read (`try/finally`)
- 17 automated tests (`unittest`) covering parsing, every rejection case, scoring, the report, and the retry loop

## Quick start

```bash
python asset_risk_report.py          # run interactively
python -m unittest -v                # run the 17 tests
```

## Example

Input (`assets.csv`):

```
asset,open_vulns,avg_cvss
# Weekly vulnerability scan export
web-01,4,6.5
db-01,3,9.8
mail-01,1,5.0

vpn-01,2,7.2
```

Session:

```
Please enter input name: nope.csv
Please enter output name: report.txt
File not found
Please enter input name: assets.csv
Please enter output name: report.txt
Success!report.txt
```

Output (`report.txt`):

```
 ASSET Risk Report
web-01,4,6.50
db-01,3,9.80
mail-01,1,5.00
vpn-01,2,7.20
 Total Risk: 74.80
 Highest Risk: db-01
```

`db-01` has fewer open vulnerabilities than `web-01` (3 vs. 4) but a higher score (29.4 vs. 26.0), because its vulnerabilities are more severe. Counting vulnerabilities alone would have pointed you at the wrong host first.

## Input validation

| Bad input | Exception | Message shown |
|---|---|---|
| File missing | `FileNotFoundError` | `File not found` |
| Empty file | `RuntimeError` | `Error: File is empty` |
| Header but no data rows | `RuntimeError` | `Error: No valid scan data` |
| Wrong field count, non-numeric value, negative value, or CVSS above 10 | `ValueError` | `Invalid value` |

Test files for each case are included: `assets_empty.csv`, `assets_header_only.csv`, `assets_bad_format.csv`, `assets_non_numeric.csv`.

## Design

| Function | Responsibility |
|---|---|
| `read_data()` | Parse rows into three parallel lists, raise on invalid data |
| `read_file()` | Open the file, hand it to `read_data()`, always close it |
| `calculate_risk()` | Running total and running maximum |
| `write_report()` | Write the per-asset lines, the total, and the top asset |
| `main()` | Retry loop: each exception type gets its own message |

Each step is its own function, so the parsing, scoring, and reporting can be tested separately.

## Limitations

- The scoring model is deliberately simple (`count × average CVSS`). It ignores exploitability, asset criticality, and exposure.
- Input is a simple 3-column CSV, not a real scanner export format (Nessus, OpenVAS).
- The report is plain text only.
- File names are entered interactively rather than passed as command-line arguments.

## Next steps

- Parse a real OpenVAS or Nessus CSV export from a homelab scan
- Take file paths as command-line arguments (`argparse`)
- Weight scores by asset criticality

## Build note

The project spec, test suite, and sample data were AI-generated. All implementation code is hand-written.