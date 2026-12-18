import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer import analyze_lines, render_text

def brute_lines(n=6):
    return [f"Jun 10 10:00:0{i} host sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2" for i in range(n)]

def test_brute_force_flagged_and_mapped():
    r = analyze_lines(brute_lines())
    types = [f["type"] for f in r.findings]
    assert "possible_brute_force" in types
    f = [x for x in r.findings if x["type"] == "possible_brute_force"][0]
    assert "T1110" in f["mitre_attack"] and "A07" in f["owasp"]

def test_below_threshold_no_finding():
    r = analyze_lines(brute_lines(3))
    assert r.findings == []
    assert r.failed_logins_by_ip["203.0.113.7"] == 3

def test_success_after_failures():
    lines = brute_lines() + ["Jun 10 10:01:00 host sshd[1]: Accepted password for root from 203.0.113.7 port 22 ssh2"]
    r = analyze_lines(lines)
    assert "success_after_failures" in [f["type"] for f in r.findings]

def test_web_log_status_and_suspicious_path():
    lines = [
        '198.51.100.4 - - [10/Jun/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 1234',
        '198.51.100.4 - - [10/Jun/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 12',
    ]
    r = analyze_lines(lines)
    assert r.parsed_web_requests == 2
    assert r.status_codes == {"200": 1, "404": 1}
    assert "suspicious_path_probing" in [f["type"] for f in r.findings]

def test_render_text_contains_mapping():
    text = render_text(analyze_lines(brute_lines()))
    assert "MITRE ATT&CK" in text and "OWASP" in text
