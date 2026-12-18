# security-log-analyzer

Defensive Python tool for incident investigation: parses authentication and web access logs, flags brute-force attempts, suspicious IPs and HTTP status-code anomalies, and maps each finding to OWASP Top 10 categories and MITRE ATT&CK techniques.

Stdlib only, no dependencies. Defensive analysis only.

## What it detects
- Possible brute force: repeated failed logins from one IP (configurable threshold)
- Successful login after many failures from the same IP
- Probing of sensitive or injection-like paths (`/.env`, `/wp-admin`, traversal and SQLi-like strings)
- HTTP 5xx status-code anomalies per IP
- Summary counts: failed/successful logins by IP, status codes, top IPs

Each finding includes an OWASP mapping (for example A07:2021 Identification and Authentication Failures) and a MITRE ATT&CK technique (for example T1110 Brute Force, T1078 Valid Accounts).

## Usage
```bash
python analyzer.py sample_logs/auth.log
python analyzer.py sample_logs/auth.log --json
python analyzer.py /var/log/auth.log --threshold 10 --output report.txt
```

## Sample output
```
Security Log Analysis Report
============================
Total lines: 10
Parsed web requests: 3
Findings:
  [possible_brute_force] 6 failed login attempts from 203.0.113.7 (threshold 5)
    OWASP: A07:2021 Identification and Authentication Failures
    MITRE ATT&CK: T1110 Brute Force
```

## Tests
```bash
pip install pytest
pytest -q
```

## Skills demonstrated
Log analysis, incident investigation, authentication and access control review, secure coding (stdlib-only, safe parsing), OWASP Top 10, MITRE ATT&CK, threat research.

By [Razaq Bello](https://github.com/razaqbello). MIT License.
