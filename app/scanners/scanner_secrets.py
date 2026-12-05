import math
import os
import re
from typing import Iterable, List, Tuple

from app.models import Finding, FindingCategory, Severity

SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str], Severity]] = [
    (
        "SEC001",
        "AWS Access Key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        Severity.CRITICAL,
    ),
    (
        "SEC002",
        "GitHub Personal Access Token",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
        Severity.CRITICAL,
    ),
    (
        "SEC003",
        "OpenAI / LLM API Key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
        Severity.CRITICAL,
    ),
    (
        "SEC004",
        "Google / Gemini API Key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        Severity.CRITICAL,
    ),
    (
        "SEC005",
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "SEC006",
        "Telegram Bot Token",
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
        Severity.HIGH,
    ),
]

ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret_?key|secret|password|passwd|access_?token|auth_?token|private_?key)\b\s*[:=]\s*["']([^"'\n]{12,})["']"""
)

PLACEHOLDER_HINTS = {
    "your_",
    "example",
    "changeme",
    "placeholder",
    "dummy",
    "test_key",
    "xxxx",
    "****",
    "<your",
    "${",
    "{",
}

IGNORED_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}
TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".ini",
    ".cfg",
    ".toml",
    ".sh",
}


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq = {ch: data.count(ch) for ch in set(data)}
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def _iter_files(root_path: str) -> Iterable[str]:
    if os.path.isfile(root_path):
        yield root_path
        return
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            ext = os.path.splitext(fname)[1].lower()
            if ext in TEXT_EXTENSIONS or fname.startswith(".env"):
                yield os.path.join(dirpath, fname)


def scan_secrets(root_path: str) -> Tuple[List[Finding], int]:
    """Сканирует файлы на утечки секретов по сигнатурам и энтропии Шеннона."""
    findings: List[Finding] = []
    files_count = 0

    for fpath in _iter_files(root_path):
        files_count += 1
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            continue

        rel_path = os.path.relpath(fpath, root_path) if os.path.isdir(root_path) else os.path.basename(fpath)

        for idx, raw_line in enumerate(lines, 1):
            matched_on_line = False
            for rule_id, title, pattern, severity in SECRET_PATTERNS:
                m = pattern.search(raw_line)
                if m:
                    masked = mask_secret(m.group(0))
                    safe_snippet = raw_line.replace(m.group(0), masked).strip()[:160]
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            severity=severity,
                            category=FindingCategory.SECRET,
                            file_path=rel_path,
                            line=idx,
                            snippet=safe_snippet,
                            description=f"Обнаружен потенциальный секрет ({title}) в коде/конфигурации.",
                            owasp_ref="OWASP A07:2021 / CWE-798",
                            scanner="builtin_secrets",
                        )
                    )
                    matched_on_line = True
                    break

            if matched_on_line:
                continue

            m_assign = ASSIGNMENT_RE.search(raw_line)
            if m_assign:
                val = m_assign.group(1)
                low_val = val.lower()
                if any(h in low_val for h in PLACEHOLDER_HINTS):
                    continue
                if shannon_entropy(val) >= 3.2:
                    masked = mask_secret(val)
                    safe_snippet = raw_line.replace(val, masked).strip()[:160]
                    findings.append(
                        Finding(
                            rule_id="SEC007",
                            title="Hardcoded High-Entropy Secret",
                            severity=Severity.HIGH,
                            category=FindingCategory.SECRET,
                            file_path=rel_path,
                            line=idx,
                            snippet=safe_snippet,
                            description="Обнаружено жёстко заданное секретное значение с высокой энтропией.",
                            owasp_ref="OWASP A07:2021 / CWE-798",
                            scanner="builtin_secrets",
                        )
                    )

    return findings, files_count
