#!/usr/bin/env python3
"""
Python Security Log Analyzer
Author: Thabit Abdullah Yahya Salem Suwaid
Description: Defensive CLI tool to parse authentication logs, detect brute-force
             attacks, identify targeted accounts, and export JSON security reports.
"""

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# Regex patterns for standard Linux/SSH authentication logs
FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
INVALID_USER_PATTERN = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_PATTERN = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def analyze_log(file_path: Path, threshold: int) -> dict:
    failed_by_ip = Counter()
    targeted_users = Counter()
    accepted_by_ip = Counter()
    invalid_user_events = 0
    total_lines = 0

    with file_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1

            failed_match = FAILED_PATTERN.search(line)
            if failed_match:
                ip = failed_match.group("ip")
                user = failed_match.group("user")
                failed_by_ip[ip] += 1
                targeted_users[user] += 1
                continue

            invalid_match = INVALID_USER_PATTERN.search(line)
            if invalid_match:
                ip = invalid_match.group("ip")
                user = invalid_match.group("user")
                invalid_user_events += 1
                failed_by_ip[ip] += 1
                targeted_users[user] += 1
                continue

            accepted_match = ACCEPTED_PATTERN.search(line)
            if accepted_match:
                ip = accepted_match.group("ip")
                accepted_by_ip[ip] += 1

    flagged_ips = [
        {"ip": ip, "failed_attempts": count, "risk_level": "HIGH" if count >= threshold * 2 else "MEDIUM"}
        for ip, count in failed_by_ip.most_common()
        if count >= threshold
    ]

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_file": str(file_path),
        "threshold": threshold,
        "summary": {
            "total_lines_scanned": total_lines,
            "total_failed_attempts": sum(failed_by_ip.values()),
            "invalid_user_attempts": invalid_user_events,
            "successful_logins": sum(accepted_by_ip.values()),
            "unique_attacking_ips": len(failed_by_ip),
            "flagged_brute_force_ips": len(flagged_ips),
        },
        "flagged_ips": flagged_ips,
        "top_targeted_usernames": [
            {"username": user, "attempts": count}
            for user, count in targeted_users.most_common(10)
        ],
        "successful_login_sources": [
            {"ip": ip, "logins": count}
            for ip, count in accepted_by_ip.most_common(10)
        ],
    }


def print_report(report: dict) -> None:
    s = report["summary"]
    print("\n" + "=" * 62)
    print("         PYTHON SECURITY LOG ANALYZER — AUDIT REPORT")
    print("=" * 62)
    print(f"Source File             : {report['source_file']}")
    print(f"Alert Threshold         : >= {report['threshold']} failed attempts")
    print(f"Lines Scanned           : {s['total_lines_scanned']}")
    print(f"Total Failed Attempts   : {s['total_failed_attempts']}")
    print(f"Invalid User Events     : {s['invalid_user_attempts']}")
    print(f"Successful Logins       : {s['successful_logins']}")
    print(f"Flagged Brute-Force IPs : {s['flagged_brute_force_ips']}")
    print("-" * 62)

    if report["flagged_ips"]:
        print("\n[!] FLAGGED SUSPICIOUS IP ADDRESSES:")
        for item in report["flagged_ips"]:
            print(f"    - {item['ip']:<16} | Attempts: {item['failed_attempts']:<4} | Risk: {item['risk_level']}")
    else:
        print("\n[+] No IPs exceeded the brute-force threshold.")

    if report["top_targeted_usernames"]:
        print("\n[*] TOP TARGETED USERNAMES:")
        for item in report["top_targeted_usernames"][:5]:
            print(f"    - {item['username']:<16} | Attempts: {item['attempts']}")

    print("=" * 62 + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze authentication logs to detect brute-force attacks and suspicious IPs."
    )
    parser.add_argument("logfile", type=Path, help="Path to the authentication log file")
    parser.add_argument(
        "-t", "--threshold", type=int, default=5,
        help="Minimum failed attempts to flag an IP as brute-force (default: 5)"
    )
    parser.add_argument(
        "-j", "--json", dest="json_out", type=Path, default=None,
        help="Optional path to export structured JSON security report"
    )
    args = parser.parse_args()

    if not args.logfile.exists():
        print(f"Error: Log file not found -> {args.logfile}", file=sys.stderr)
        sys.exit(1)

    report = analyze_log(args.logfile, args.threshold)
    print_report(report)

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] JSON report exported successfully to: {args.json_out}")


if __name__ == "__main__":
    main()
