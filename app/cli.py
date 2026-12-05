import argparse
import asyncio
import json
import sys

from app.engine import format_markdown_report, run_audit


def main() -> int:
    parser = argparse.ArgumentParser(description="AI AppSec Bot CLI")
    parser.add_argument("--path", required=True, help="Путь к репозиторию или файлу для аудита")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--no-ai", action="store_true", help="Отключить вызовы LLM (только локальные сканеры)")
    parser.add_argument("--fail-on-critical", action="store_true", help="Вернуть код 1 при CRITICAL/HIGH находках")
    args = parser.parse_args()

    report = asyncio.run(run_audit(args.path, use_ai=not args.no_ai))

    if args.format == "json":
        print(json.dumps(report.model_dump(), ensure_ascii=False, indent=2))
    else:
        print(format_markdown_report(report))

    if args.fail_on_critical:
        sev = report.summary.get("by_severity", {})
        if sev.get("CRITICAL", 0) > 0 or sev.get("HIGH", 0) > 0:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
