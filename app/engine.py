from collections import Counter
from typing import List

from app.ai_patcher import enrich_findings_with_patches
from app.models import Finding, ScanReport
from app.scanners.scanner_sast import scan_python_sast
from app.scanners.scanner_secrets import scan_secrets


async def run_audit(target_path: str, use_ai: bool = True) -> ScanReport:
    """Запускает полный двухэшелонный AppSec-аудит директории или файла."""
    secret_findings, secret_files = scan_secrets(target_path)
    sast_findings, py_files = scan_python_sast(target_path)

    all_findings: List[Finding] = secret_findings + sast_findings
    # Сортировка по критичности
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    all_findings.sort(key=lambda f: (sev_order.get(f.severity.value, 9), f.file_path, f.line))

    if all_findings:
        await enrich_findings_with_patches(all_findings, use_ai=use_ai)

    counts = Counter(f.severity.value for f in all_findings)
    return ScanReport(
        target_path=target_path,
        files_scanned=max(secret_files, py_files),
        findings=all_findings,
        summary={
            "total": len(all_findings),
            "by_severity": dict(counts),
        },
    )


def format_markdown_report(report: ScanReport) -> str:
    lines = [
        "# AI AppSec Bot — Отчёт аудита безопасности",
        f"- **Объект:** `{report.target_path}`",
        f"- **Проверено файлов:** {report.files_scanned}",
        f"- **Найдено проблем:** {report.summary.get('total', 0)}",
        "",
    ]
    if not report.findings:
        lines.append("✅ Критических уязвимостей и утечек секретов не обнаружено.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Файл:Строка | Проблема | Рекомендация / Патч |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for f in report.findings:
        patch = (f.suggested_patch or "").replace("\n", " ")[:180]
        lines.append(
            f"| **{f.severity.value}** | `{f.rule_id}` | `{f.file_path}:{f.line}` | {f.title} | {patch} |"
        )
    return "\n".join(lines)
