
# Python Security Log Analyzer

A lightweight, zero-dependency **Python 3** command-line utility for defensive cybersecurity monitoring. It parses authentication and server log files to detect brute-force login attempts, identify suspicious IP addresses, track targeted usernames, and generate structured security reports.

---

## Key Features

- **Brute-Force Detection:** Flags IP addresses exceeding a configurable failed-login threshold (default: 5 failed attempts).
- **Targeted Account Analysis:** Identifies the most frequently targeted usernames (e.g., `root`, `admin`, `ubuntu`) to highlight credential-stuffing or dictionary attacks.
- **Suspicious Activity Summary:** Distinguishes between failed authentications, invalid users, and successful logins.
- **Automated Report Export:** Outputs a clean summary to the terminal and optionally exports a structured **JSON** security report (`security_report.json`) for further auditing.
- **Zero External Dependencies:** Built entirely with the Python Standard Library (`re`, `argparse`, `collections`, `json`, `datetime`).

---

## Quick Start

```bash
# Analyze the included sample log file (default threshold: 5 failed attempts)
python3 log_analyzer.py sample_auth.log

# Customize the brute-force alert threshold and export a JSON report
python3 log_analyzer.py sample_auth.log --threshold 3 --json security_report.json
