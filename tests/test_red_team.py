import asyncio
import os
import sys

from fastapi.testclient import TestClient

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app.engine import format_markdown_report, run_audit
from app.github_client import verify_github_signature
from app.main import app


VULN_DIR = os.path.join(ROOT_DIR, "tests", "fixtures", "vulnerable_app")
CLEAN_DIR = os.path.join(ROOT_DIR, "tests", "fixtures", "clean_app")


def test_red_team_catches_all_vulnerabilities():
    report = asyncio.run(run_audit(VULN_DIR, use_ai=False))
    rule_ids = {f.rule_id for f in report.findings}

    # Секреты
    assert "SEC001" in rule_ids  # AWS Key
    assert "SEC002" in rule_ids  # GitHub Token
    # SAST
    assert "SAST001" in rule_ids  # eval()
    assert "SAST002" in rule_ids  # pickle.loads()
    assert "SAST003" in rule_ids  # yaml.load()
    assert "SAST004" in rule_ids  # subprocess(..., shell=True)
    assert "SAST006" in rule_ids  # SQLi f-string
    # LLM Security
    assert "LLM001" in rule_ids  # Prompt Injection

    # Проверяем, что ни один реальный секрет не утёк в snippet или markdown
    md = format_markdown_report(report)
    assert "AKIAIOSFODNN7EXAMPLE" not in md
    assert "ghp_1234567890abcdef1234567890abcdef1234" not in md
    for f in report.findings:
        assert "AKIAIOSFODNN7EXAMPLE" not in f.snippet
        assert "ghp_1234567890abcdef1234567890abcdef1234" not in f.snippet
        assert f.suggested_patch


def test_clean_code_has_zero_false_positives():
    report = asyncio.run(run_audit(CLEAN_DIR, use_ai=False))
    assert report.findings == []


def test_fastapi_health_and_scan_endpoints():
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"

    scan_resp = client.post("/scan", json={"path": VULN_DIR, "use_ai": False})
    assert scan_resp.status_code == 200
    data = scan_resp.json()
    assert data["summary"]["total"] >= 8


def test_github_webhook_signature_validation():
    import hashlib
    import hmac

    body = b'{"action":"opened"}'
    secret = "super_secret_test"
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    assert verify_github_signature(body, sig, secret) is True
    assert verify_github_signature(body, "sha256=wrong", secret) is False
    assert verify_github_signature(body, None, secret) is False
