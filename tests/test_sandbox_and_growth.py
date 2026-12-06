import asyncio
import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app.cli import extract_pr_number_from_event
from app.engine import run_audit
from app.growth.auto_outreach import is_valid_target_email
from app.growth.inbox_monitor import extract_email, is_opt_out_message
from app.growth.lead_hunter import _is_production_finding, prioritize_findings
from app.growth.outreach_gen import generate_outreach_email
from app.models import Finding, FindingCategory, Severity


def test_sandbox_does_not_execute_malicious_code(tmp_path):
    """Гарантирует, что статический аудит не исполняет вредоносный setup.py."""
    marker = tmp_path / "pwned_marker.txt"
    malicious_setup = tmp_path / "setup.py"
    malicious_setup.write_text(
        f"open({str(marker)!r}, 'w').write('PWNED')\n"
        "eval('__import__(\"os\").system(\"whoami\")')\n",
        encoding="utf-8",
    )

    report = asyncio.run(run_audit(str(tmp_path), use_ai=False))
    assert not marker.exists(), "Вредоносный код был исполнен во время сканирования!"
    assert any(f.rule_id == "SAST001" for f in report.findings)


def test_outreach_email_generation_masks_secrets():
    mock_lead = {
        "repo_full_name": "founder/cool-mcp-server",
        "html_url": "https://github.com/founder/cool-mcp-server",
        "stars": 24,
        "owner": "founder",
        "author_name": "Alex Founder",
        "email": "alex@example.com",
        "twitter": "alex_dev",
        "blog": None,
        "top_findings": [
            {
                "rule_id": "SEC003",
                "title": "OpenAI / LLM API Key",
                "severity": "CRITICAL",
                "file_path": "server.py",
                "line": 12,
                "snippet": "OPENAI_API_KEY = 'sk-p****1234'",
                "suggested_patch": "Use os.getenv('OPENAI_API_KEY')",
            }
        ],
    }
    email_md = generate_outreach_email(mock_lead)
    assert "Hi Alex," in email_md
    assert "Quick note on OpenAI / LLM API Key in server.py (line 12)" in email_md
    assert "founder/cool-mcp-server" in email_md
    assert "server.py:12" in email_md
    assert "sk-p****1234" in email_md
    assert "didn't open a public GitHub issue" in email_md
    assert "https://ag-k08.github.io/ai-appsec-bot/" in email_md
    assert 'reply "stop"' in email_md


def test_production_path_filter_excludes_tests_and_benchmarks():
    assert _is_production_finding("osint_mcp/case_tools.py") is True
    assert _is_production_finding("src/app/db.py") is True
    assert _is_production_finding("tests/test_skm.py") is False
    assert _is_production_finding("benchmarks/bird_minidev_2026.py") is False
    assert _is_production_finding("examples/demo.py") is False


def test_email_domain_filter_blocks_invalid_and_local():
    assert is_valid_target_email("founder@startup.ai") is True
    assert is_valid_target_email("agent@example.invalid") is False
    assert is_valid_target_email("user@Mac.lan") is False
    assert is_valid_target_email("noreply@company.com") is False
    assert is_valid_target_email("dev@localhost") is False


def test_extract_pr_number_from_github_event(tmp_path):
    ev = tmp_path / "event.json"
    ev.write_text('{"pull_request": {"number": 42}}', encoding="utf-8")
    assert extract_pr_number_from_event(str(ev)) == 42
    assert extract_pr_number_from_event(str(tmp_path / "missing.json")) is None


def test_prioritize_findings_puts_secrets_and_rce_first():
    f_sqli = Finding(rule_id="SAST006", title="SQLi", severity=Severity.CRITICAL, category=FindingCategory.SAST, file_path="a.py", line=10, description="x")
    f_sec = Finding(rule_id="SEC003", title="Key", severity=Severity.CRITICAL, category=FindingCategory.SECRET, file_path="b.py", line=1, description="y")
    f_rce = Finding(rule_id="SAST004", title="RCE", severity=Severity.CRITICAL, category=FindingCategory.SAST, file_path="c.py", line=5, description="z")
    ordered = prioritize_findings([f_sqli, f_rce, f_sec])
    assert [f.rule_id for f in ordered] == ["SEC003", "SAST004", "SAST006"]


def test_inbox_monitor_opt_out_detection():
    assert is_opt_out_message("Please stop emailing me") is True
    assert is_opt_out_message("Unsubscribe from this list") is True
    assert is_opt_out_message("Thanks, fixed it! How much for audit?") is False
    assert extract_email("John Doe <John@Startup.io>") == "john@startup.io"
