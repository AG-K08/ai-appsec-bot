import ast
import os
from typing import Iterable, List, Tuple

from app.models import Finding, FindingCategory, Severity

IGNORED_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}
UNTRUSTED_VAR_HINTS = {"user", "input", "query", "prompt", "message", "body", "comment", "pr_"}


def _get_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _has_keyword(call: ast.Call, name: str, expected_bool: bool) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is expected_bool:
            return True
    return False


def _has_any_keyword(call: ast.Call, name: str) -> bool:
    return any(kw.arg == name for kw in call.keywords)


def _is_dynamic_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _extract_var_names(node: ast.AST) -> List[str]:
    return [n.id.lower() for n in ast.walk(node) if isinstance(n, ast.Name)]


class PythonSASTVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: List[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: List[Finding] = []

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()[:160]
        return ""

    def _add(
        self,
        rule_id: str,
        title: str,
        severity: Severity,
        category: FindingCategory,
        lineno: int,
        description: str,
        owasp_ref: str,
    ) -> None:
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category=category,
                file_path=self.rel_path,
                line=lineno,
                snippet=self._snippet(lineno),
                description=description,
                owasp_ref=owasp_ref,
                scanner="builtin_ast",
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _get_call_name(node.func)

        # 1. Code injection: eval / exec
        if name in {"eval", "exec"}:
            self._add(
                "SAST001",
                f"Dangerous Call: {name}()",
                Severity.HIGH,
                FindingCategory.SAST,
                node.lineno,
                f"Использование {name}() может привести к удалённому выполнению кода (RCE).",
                "OWASP A03:2021 / CWE-95",
            )

        # 2. Unsafe deserialization: pickle.loads / pickle.load
        elif name in {"pickle.loads", "pickle.load"}:
            self._add(
                "SAST002",
                f"Unsafe Deserialization: {name}()",
                Severity.HIGH,
                FindingCategory.SAST,
                node.lineno,
                "Десериализация недоверенных данных через pickle позволяет выполнить произвольный код.",
                "OWASP A08:2021 / CWE-502",
            )

        # 3. Unsafe YAML load
        elif name == "yaml.load" and not _has_any_keyword(node, "Loader"):
            self._add(
                "SAST003",
                "Unsafe YAML Deserialization",
                Severity.HIGH,
                FindingCategory.SAST,
                node.lineno,
                "yaml.load() без SafeLoader уязвим к выполнению произвольного кода.",
                "OWASP A08:2021 / CWE-502",
            )

        # 4. Command Injection: subprocess(..., shell=True) / os.system
        elif name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"}:
            if _has_keyword(node, "shell", True):
                self._add(
                    "SAST004",
                    "OS Command Injection (shell=True)",
                    Severity.CRITICAL,
                    FindingCategory.SAST,
                    node.lineno,
                    f"Вызов {name} с shell=True открывает вектор Command Injection.",
                    "OWASP A03:2021 / CWE-78",
                )
        elif name == "os.system":
            self._add(
                "SAST005",
                "OS Command Injection (os.system)",
                Severity.HIGH,
                FindingCategory.SAST,
                node.lineno,
                "Использование os.system() небезопасно при наличии пользовательского ввода.",
                "OWASP A03:2021 / CWE-78",
            )

        # 5. SQL Injection in .execute(...)
        elif name.endswith(".execute") and node.args:
            first_arg = node.args[0]
            if _is_dynamic_string(first_arg):
                self._add(
                    "SAST006",
                    "Potential SQL Injection",
                    Severity.CRITICAL,
                    FindingCategory.SAST,
                    node.lineno,
                    "Динамическое формирование SQL-запроса (f-string / конкатенация) в execute().",
                    "OWASP A03:2021 / CWE-89",
                )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # 6. OWASP LLM01: Prompt Injection в системных/агентских промптах
        target_names = [t.id.lower() for t in node.targets if isinstance(t, ast.Name)]
        if any("prompt" in tn for tn in target_names) and _is_dynamic_string(node.value):
            vars_used = _extract_var_names(node.value)
            if any(any(h in v for h in UNTRUSTED_VAR_HINTS) for v in vars_used):
                self._add(
                    "LLM001",
                    "Potential Prompt Injection in Prompt Template",
                    Severity.MEDIUM,
                    FindingCategory.LLM_SECURITY,
                    node.lineno,
                    "Прямая интерполяция пользовательских данных в шаблон промпта без изоляции/экранирования.",
                    "OWASP LLM01:2025",
                )
        self.generic_visit(node)


def _iter_python_files(root_path: str) -> Iterable[str]:
    if os.path.isfile(root_path):
        if root_path.endswith(".py"):
            yield root_path
        return
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            if fname.endswith(".py"):
                yield os.path.join(dirpath, fname)


def scan_python_sast(root_path: str) -> Tuple[List[Finding], int]:
    """Выполняет AST-анализ Python-файлов на уязвимости OWASP Top 10 и OWASP LLM Top 10."""
    findings: List[Finding] = []
    files_count = 0

    for fpath in _iter_python_files(root_path):
        files_count += 1
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                source = f.read()
        except OSError:
            continue

        try:
            tree = ast.parse(source, filename=fpath)
        except SyntaxError:
            continue

        rel_path = os.path.relpath(fpath, root_path) if os.path.isdir(root_path) else os.path.basename(fpath)
        visitor = PythonSASTVisitor(rel_path, source.splitlines())
        visitor.visit(tree)
        findings.extend(visitor.findings)

    return findings, files_count
