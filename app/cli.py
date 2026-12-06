import argparse
import asyncio
import json
import os
import sys
from typing import Optional

from app.engine import format_markdown_report, run_audit
from app.github_client import post_pr_comment


def extract_pr_number_from_event(event_path: Optional[str]) -> Optional[int]:
    """Извлекает номер PR из GITHUB_EVENT_PATH, если запуск идёт в GitHub Actions на PR."""
    if not event_path or not os.path.exists(event_path):
        return None
    try:
        with open(event_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        pr = data.get("pull_request")
        if isinstance(pr, dict) and pr.get("number"):
            return int(pr["number"])
    except Exception:
        return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="AI AppSec Bot CLI")
    parser.add_argument("--path", required=True, help="Путь к репозиторию или файлу для аудита")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--no-ai", action="store_true", help="Отключить вызовы LLM (только локальные сканеры)")
    parser.add_argument("--fail-on-critical", action="store_true", help="Вернуть код 1 при CRITICAL/HIGH находках")
    parser.add_argument("--post-pr-comment", action="store_true", help="Опубликовать отчёт в PR через GitHub API")
    args = parser.parse_args()

    report = asyncio.run(run_audit(args.path, use_ai=not args.no_ai))
    md_report = format_markdown_report(report)

    if args.format == "json":
        print(json.dumps(report.model_dump(), ensure_ascii=False, indent=2))
    else:
        print(md_report)

    if args.post_pr_comment:
        repo = os.getenv("GITHUB_REPOSITORY", "").strip()
        pr_num = extract_pr_number_from_event(os.getenv("GITHUB_EVENT_PATH"))
        if repo and pr_num and os.getenv("GITHUB_TOKEN", "").strip():
            posted = asyncio.run(post_pr_comment(repo, pr_num, md_report))
            print(f"[GitHub PR Comment] posted={posted} repo={repo} pr=#{pr_num}", file=sys.stderr)

    if args.fail_on_critical:
        sev = report.summary.get("by_severity", {})
        if sev.get("CRITICAL", 0) > 0 or sev.get("HIGH", 0) > 0:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
