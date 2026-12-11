# Python Security Log Analyzer (CLI Tool)

A lightweight, zero-dependency **Python 3** command-line utility for defensive cybersecurity monitoring. It parses authentication and server log files to perform **Failed Login & Anomaly Detection**, identify suspicious IP addresses, track targeted usernames, and generate structured security audit reports.

> **Note:** Because this is a local Python command-line utility (`CLI`) rather than a browser-based web app, it runs via terminal instead of GitHub Pages. Usage commands and sample JSON output are provided below for quick evaluation.

---

## Key Features

- **Failed Login & Anomaly Detection:** Flags IP addresses exceeding a configurable failed-login threshold (default: 5 failed attempts).
- **Targeted Account Analysis:** Identifies the most frequently targeted usernames (e.g., `root`, `admin`, `ubuntu`) to highlight repeated unauthorized access patterns.
- **Suspicious Activity Summary:** Distinguishes between failed authentications, invalid users, and successful logins.
- **Automated Report Export:** Outputs a clean summary to the terminal and optionally exports a structured **JSON** security report (`security_report.json`) for further auditing.
- **Zero External Dependencies:** Built entirely with the Python Standard Library (`re`, `argparse`, `collections`, `json`, `datetime`).

---

## Quick Start

```bash
# Analyze the included sample log file (default threshold: 5 failed attempts)
python3 log_analyzer.py sample_auth.log

# Customize the anomaly alert threshold and export a JSON report
python3 log_analyzer.py sample_auth.log --threshold 3 --json security_report.json
```

---

## Sample JSON Report (`security_report.json`)

```json
{
  "summary": {
    "total_events_parsed": 1420,
    "failed_authentications": 87,
    "invalid_users": 19,
    "successful_logins": 14,
    "flagged_ips": 2
  },
  "anomalies": [
    {
      "ip_address": "192.0.2.45",
      "failed_attempts": 54,
      "targeted_usernames": ["root", "admin", "ubuntu"],
      "risk_level": "HIGH"
    },
    {
      "ip_address": "198.51.100.19",
      "failed_attempts": 18,
      "targeted_usernames": ["deploy", "test"],
      "risk_level": "MEDIUM"
    }
  ]
}
```

---

## Author

**Thabit Abdullah Yahya Salem Suwaid**  
Aspiring Computer Science Student — Defensive Cybersecurity & Python Automation
