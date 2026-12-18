"""Defensive log analyzer for incident investigation.

Parses authentication and web access logs, flags brute-force attempts,
suspicious IPs and HTTP status-code anomalies, and maps findings to
OWASP Top 10 categories and MITRE ATT&CK techniques.

Stdlib only. Defensive analysis only: no exploit or offensive code.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Common Log Format-ish: IP ... "METHOD path HTTP/x" STATUS
WEB_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})'
)
FAILED_MARKERS = ("failed password", "authentication failure", "failed login", "invalid user", "login failed")
SUCCESS_MARKERS = ("accepted password", "session opened", "login succeeded", "successful login")
SUSPICIOUS_PATHS = ("/.env", "/wp-admin", "/wp-login", "/.git", "/admin", "/phpmyadmin", "..", "%2e%2e", "<script", "union select", "' or '1'='1")

@dataclass
class Finding:
    type: str
    ip: str
    count: int
    detail: str
    owasp: str
    mitre_attack: str

@dataclass
class Report:
    total_lines: int = 0
    parsed_web_requests: int = 0
    failed_logins_by_ip: dict = field(default_factory=dict)
    successful_logins_by_ip: dict = field(default_factory=dict)
    status_codes: dict = field(default_factory=dict)
    top_ips: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)

def analyze_lines(lines, brute_force_threshold=5, error_threshold=10):
    report = Report()
    failed = Counter(); success = Counter(); statuses = Counter(); ips = Counter()
    suspicious = Counter(); server_errors = Counter()
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        report.total_lines += 1
        low = line.lower()
        m_ip = IP_RE.search(line)
        ip = m_ip.group(0) if m_ip else "unknown"
        if ip != "unknown":
            ips[ip] += 1
        if any(marker in low for marker in FAILED_MARKERS):
            failed[ip] += 1
        if any(marker in low for marker in SUCCESS_MARKERS):
            success[ip] += 1
        m = WEB_RE.match(line)
        if m:
            report.parsed_web_requests += 1
            status = m.group("status"); statuses[status] += 1
            path = m.group("path").lower()
            if any(p in path for p in SUSPICIOUS_PATHS):
                suspicious[m.group("ip")] += 1
            if status.startswith("5"):
                server_errors[m.group("ip")] += 1
        elif any(p in low for p in SUSPICIOUS_PATHS):
            suspicious[ip] += 1

    report.failed_logins_by_ip = dict(failed.most_common())
    report.successful_logins_by_ip = dict(success.most_common())
    report.status_codes = dict(sorted(statuses.items()))
    report.top_ips = [{"ip": ip, "events": n} for ip, n in ips.most_common(10)]

    findings = []
    for ip, n in failed.items():
        if n >= brute_force_threshold:
            findings.append(Finding(
                type="possible_brute_force", ip=ip, count=n,
                detail=f"{n} failed login attempts from {ip} (threshold {brute_force_threshold})",
                owasp="A07:2021 Identification and Authentication Failures",
                mitre_attack="T1110 Brute Force",
            ))
            if success.get(ip):
                findings.append(Finding(
                    type="success_after_failures", ip=ip, count=success[ip],
                    detail=f"Successful login from {ip} after {n} failures: investigate immediately",
                    owasp="A07:2021 Identification and Authentication Failures",
                    mitre_attack="T1078 Valid Accounts",
                ))
    for ip, n in suspicious.items():
        findings.append(Finding(
            type="suspicious_path_probing", ip=ip, count=n,
            detail=f"{n} requests to sensitive or injection-like paths from {ip}",
            owasp="A03:2021 Injection / A05:2021 Security Misconfiguration",
            mitre_attack="T1190 Exploit Public-Facing Application (probing)",
        ))
    for ip, n in server_errors.items():
        if n >= error_threshold:
            findings.append(Finding(
                type="status_code_anomaly", ip=ip, count=n,
                detail=f"{n} HTTP 5xx responses associated with {ip}",
                owasp="A05:2021 Security Misconfiguration",
                mitre_attack="T1499 Endpoint Denial of Service (possible)",
            ))
    report.findings = [asdict(f) for f in findings]
    return report

def analyze_file(path, **kwargs):
    text = Path(path).read_text(errors="ignore")
    return analyze_lines(text.splitlines(), **kwargs)

def render_text(report):
    lines = [
        "Security Log Analysis Report",
        "============================",
        f"Total lines: {report.total_lines}",
        f"Parsed web requests: {report.parsed_web_requests}",
        f"Status codes: {report.status_codes or '{}'}",
        f"Failed logins by IP: {report.failed_logins_by_ip or '{}'}",
        "",
        "Findings:",
    ]
    if not report.findings:
        lines.append("  No findings above threshold.")
    for f in report.findings:
        lines.append(f"  [{f['type']}] {f['detail']}")
        lines.append(f"    OWASP: {f['owasp']}")
        lines.append(f"    MITRE ATT&CK: {f['mitre_attack']}")
    return "\n".join(lines) + "\n"

def main(argv=None):
    parser = argparse.ArgumentParser(description="Defensive authentication/web log analyzer")
    parser.add_argument("logfile", help="Path to auth or web access log")
    parser.add_argument("--threshold", type=int, default=5, help="Failed-login brute-force threshold")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--output", help="Write report to this file")
    args = parser.parse_args(argv)
    report = analyze_file(args.logfile, brute_force_threshold=args.threshold)
    output = json.dumps(report.to_dict(), indent=2) if args.json else render_text(report)
    if args.output:
        Path(args.output).write_text(output)
    else:
        sys.stdout.write(output if output.endswith("\n") else output + "\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
