import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx
from dotenv import load_dotenv

from app.engine import run_audit
from app.growth.outreach_gen import save_outreach_drafts

load_dotenv()

DEFAULT_TOPICS = [
    "mcp-server",
    "ai-agent",
    "langchain",
    "fastapi",
    "rag",
    "openai",
    "langgraph",
    "crewai",
]
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LEADS_JSON_PATH = os.path.join(BASE_DIR, "data", "leads_report.json")
OUTREACH_MD_PATH = os.path.join(BASE_DIR, "data", "outreach_drafts.md")


def _github_headers() -> Dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "AI-AppSec-Bot-LeadHunter",
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def search_fresh_repos(
    topics: Optional[List[str]] = None,
    days_back: int = 30,
    per_topic: int = 5,
    page: int = 1,
) -> List[Dict[str, Any]]:
    """Ищет свежие Python-репозитории с 5..100 звёздами через GitHub Search API."""
    topics = topics or DEFAULT_TOPICS
    since_date = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%d")
    seen_ids = set()
    repos: List[Dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=20.0, headers=_github_headers()) as client:
        for topic in topics:
            query = f"{topic} language:python stars:5..100 created:>={since_date}"
            url = "https://api.github.com/search/repositories"
            try:
                resp = await client.get(
                    url,
                    params={"q": query, "sort": "stars", "order": "desc", "per_page": per_topic, "page": page},
                )
                if resp.status_code != 200:
                    print(f"[GitHub Search] topic='{topic}' status={resp.status_code}")
                    continue
                for item in resp.json().get("items", []):
                    rid = item.get("id")
                    if rid and rid not in seen_ids:
                        seen_ids.add(rid)
                        repos.append(item)
                await asyncio.sleep(1.2)
            except Exception as e:
                print(f"[GitHub Search Error] topic='{topic}': {e}")
    return repos


async def fetch_owner_profile(owner_login: str) -> Dict[str, Optional[str]]:
    """Получает публичные контакты автора из профиля GitHub."""
    url = f"https://api.github.com/users/{owner_login}"
    try:
        async with httpx.AsyncClient(timeout=15.0, headers=_github_headers()) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "name": data.get("name") or owner_login,
                    "email": data.get("email"),
                    "twitter": data.get("twitter_username"),
                    "blog": data.get("blog") or None,
                }
    except Exception:
        pass
    return {"name": owner_login, "email": None, "twitter": None, "blog": None}


def _extract_git_commit_author(repo_dir: str) -> Dict[str, Optional[str]]:
    """Читает имя и не-noreply email из последних 15 коммитов локально (без исполнения кода)."""
    try:
        res = subprocess.run(
            ["git", "-C", repo_dir, "log", "-n", "15", "--format=%an|%ae"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            fallback_name: Optional[str] = None
            for line in res.stdout.strip().splitlines():
                if "|" not in line:
                    continue
                name, email = line.split("|", 1)
                name, email = name.strip(), email.strip()
                if not fallback_name and name:
                    fallback_name = name
                if email and "noreply.github.com" not in email.lower():
                    return {"name": name or fallback_name, "email": email}
            return {"name": fallback_name, "email": None}
    except Exception:
        pass
    return {"name": None, "email": None}


NON_PROD_PATH_PARTS = ("tests/", "test/", "benchmarks/", "examples/", "fixtures/", "tests\\", "test\\", "benchmarks\\", "examples\\", "fixtures\\")


def _is_production_finding(file_path: str) -> bool:
    norm = file_path.lower().lstrip("./\\")
    return not any(norm.startswith(p) or f"/{p}" in norm or f"\\{p}" in norm for p in NON_PROD_PATH_PARTS)


RULE_PRIORITY = {
    "SEC001": 0,
    "SEC002": 0,
    "SEC003": 0,
    "SEC004": 0,
    "SEC005": 0,
    "SEC006": 0,
    "SEC007": 1,
    "SAST004": 2,
    "SAST005": 2,
    "SAST001": 3,
    "SAST002": 4,
    "SAST003": 4,
    "SAST006": 5,
    "LLM001": 6,
}


def prioritize_findings(findings: List[Any]) -> List[Any]:
    """Сортирует находки по реальной ценности для фаундера (секреты и RCE первыми)."""
    return sorted(findings, key=lambda f: (RULE_PRIORITY.get(f.rule_id, 9), f.file_path, f.line))


async def clone_and_audit_sandbox(
    repo: Dict[str, Any],
    use_ai: bool = False,
    strict_profile_email: bool = True,
) -> Optional[Dict[str, Any]]:
    """Клонирует репозиторий в песочницу (--depth 1, без хуков) и запускает статический аудит."""
    clone_url = repo.get("clone_url")
    full_name = repo.get("full_name", "")
    owner_login = repo.get("owner", {}).get("login", "")
    if not clone_url:
        return None

    null_hooks = "NUL" if os.name == "nt" else "/dev/null"
    git_env = os.environ.copy()
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    with tempfile.TemporaryDirectory(prefix="appsec_sandbox_", ignore_cleanup_errors=True) as tmpdir:
        try:
            depth = "1" if strict_profile_email else "15"
            proc = subprocess.run(
                [
                    "git",
                    "clone",
                    "--depth",
                    depth,
                    "--single-branch",
                    "--quiet",
                    "-c",
                    f"core.hooksPath={null_hooks}",
                    clone_url,
                    tmpdir,
                ],
                env=git_env,
                capture_output=True,
                text=True,
                timeout=35,
                check=False,
            )
            if proc.returncode != 0:
                return None

            report = await run_audit(tmpdir, use_ai=use_ai)
            high_crit = prioritize_findings(
                [
                    f
                    for f in report.findings
                    if f.severity.value in {"CRITICAL", "HIGH"} and _is_production_finding(f.file_path)
                ]
            )
            if not high_crit:
                return None

            profile = await fetch_owner_profile(owner_login)
            if strict_profile_email:
                email = profile.get("email")
                author_name = profile.get("name") or owner_login
            else:
                git_author = _extract_git_author_safe(tmpdir)
                email = profile.get("email") or git_author.get("email")
                author_name = profile.get("name") or git_author.get("name") or owner_login

            return {
                "repo_full_name": full_name,
                "html_url": repo.get("html_url"),
                "stars": repo.get("stargazers_count", 0),
                "owner": owner_login,
                "author_name": author_name,
                "email": email,
                "twitter": profile.get("twitter"),
                "blog": profile.get("blog"),
                "files_scanned": report.files_scanned,
                "total_findings": len(report.findings),
                "critical_high_count": len(high_crit),
                "top_findings": [f.model_dump() for f in high_crit[:5]],
            }
        except Exception:
            return None


def _extract_git_author_safe(repo_dir: str) -> Dict[str, Optional[str]]:
    return _extract_git_commit_author(repo_dir)


async def run_growth_loop(
    limit: int = 5,
    days_back: int = 30,
    use_ai: bool = False,
    page: int = 1,
) -> Dict[str, Any]:
    """Полный цикл: поиск свежих репо -> изолированный аудит -> сохранение лидов и писем."""
    repos = await search_fresh_repos(days_back=days_back, per_topic=8, page=page)
    print(f"Найдено свежих кандидатов на GitHub: {len(repos)}. Аудируем до {limit} в песочнице...")

    leads: List[Dict[str, Any]] = []
    scanned = 0
    for repo in repos[:limit]:
        scanned += 1
        full_name = repo.get("full_name")
        print(f"  [{scanned}/{min(len(repos), limit)}] Аудит {full_name}...")
        lead = await clone_and_audit_sandbox(repo, use_ai=use_ai)
        if lead:
            leads.append(lead)
            print(f"    -> ГОРЯЧИЙ ЛИД: {lead['critical_high_count']} CRITICAL/HIGH находок")
        else:
            print("    -> чисто (или пропущено)")

    os.makedirs(os.path.dirname(LEADS_JSON_PATH), exist_ok=True)
    with open(LEADS_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(
            {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "scanned_repos": scanned,
                "hot_leads_count": len(leads),
                "leads": leads,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )

    drafts_count = save_outreach_drafts(leads, OUTREACH_MD_PATH)
    return {
        "candidates": len(repos),
        "scanned": scanned,
        "hot_leads": len(leads),
        "drafts_saved": drafts_count,
        "leads_json": LEADS_JSON_PATH,
        "outreach_md": OUTREACH_MD_PATH,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AI AppSec Bot — GitHub Lead Hunter")
    parser.add_argument("--limit", type=int, default=5, help="Макс. число репозиториев для аудита")
    parser.add_argument("--days", type=int, default=30, help="Глубина поиска в днях")
    parser.add_argument("--page", type=int, default=1, help="Страница результатов GitHub Search API")
    parser.add_argument("--use-ai", action="store_true", help="Включить Gemini AI для патчей")
    args = parser.parse_args()

    res = asyncio.run(run_growth_loop(limit=args.limit, days_back=args.days, use_ai=args.use_ai, page=args.page))
    print("Итог Growth Loop:", json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
