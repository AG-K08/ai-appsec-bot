import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Set

from app.growth.lead_hunter import clone_and_audit_sandbox, search_fresh_repos

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SENT_STATE_PATH = os.path.join(BASE_DIR, "data", "sent_emails.json")

EXTRA_TOPICS = [
    "mcp-server",
    "ai-agent",
    "langchain",
    "fastapi",
    "rag",
    "openai",
    "langgraph",
    "crewai",
    "llm",
    "chatbot",
    "pydantic-ai",
    "autogen",
    "streamlit",
    "ollama",
    "anthropic",
]

BLOCKED_DOMAINS = {
    "google.com",
    "microsoft.com",
    "amazon.com",
    "meta.com",
    "anthropic.com",
    "openai.com",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
}

INVALID_TLDS = (".local", ".invalid", ".lan", ".internal", ".test", ".localhost", ".home")


def load_state() -> Dict[str, Any]:
    if os.path.exists(SENT_STATE_PATH):
        with open(SENT_STATE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"sent_emails": [], "delivered_count": 0, "scanned_repos": []}


def save_state(state: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(SENT_STATE_PATH), exist_ok=True)
    with open(SENT_STATE_PATH, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def is_valid_target_email(email: str) -> bool:
    if not email or "@" not in email:
        return False
    low = email.lower().strip()
    if "noreply" in low or "no-reply" in low or "bot@" in low:
        return False
    domain = low.split("@", 1)[1]
    if domain in BLOCKED_DOMAINS or any(domain.endswith(tld) for tld in INVALID_TLDS):
        return False
    if "." not in domain:
        return False
    return True


def send_via_gmail_cli(lead: Dict[str, Any], gmail_bin: str) -> str:
    """Отправляет письмо через gmail CLI. Возвращает 'sent', 'rate_limit' или 'fatal'."""
    email = lead["email"].strip()
    f0 = lead["top_findings"][0]
    first = (lead.get("author_name") or lead.get("owner") or "there").split()[0]
    fpath = f0["file_path"].replace("\\", "/")
    sev = str(f0["severity"]).replace("Severity.", "")
    subj = f"Quick note on {f0['title']} in {fpath} (line {f0['line']})"
    body = f"""Hi {first},

I ran a static security check on `{lead['repo_full_name']}` while testing my AI AppSec scanner and spotted a **{sev}** issue (`{f0['rule_id']}`: {f0['title']}) in `{fpath}:{f0['line']}`:

```python
{f0['snippet']}
```

**Suggested fix (free, no strings attached):**
{f0['suggested_patch']}

*Note: I didn't open a public GitHub issue so this wouldn't expose anything publicly.*

If you'd like an automated AppSec guard on every Pull Request (or a full pre-launch audit of your repo & LLM prompts), happy to set up a 10-line GitHub Action (`AG-K08/ai-appsec-bot@main`) for you in 5 minutes.

Best,
Andrey
AI AppSec Bot | https://ag-k08.github.io/ai-appsec-bot/ | Telegram: @And_gk | Email: mznxncbv888@gmail.com

If you'd prefer not to receive security notes like this, just reply "stop" and I won't reach out again.
"""
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tf:
        tf.write(body)
        tmp_body_path = tf.name

    try:
        res = subprocess.run(
            [gmail_bin, "mutate", "send", "--to", email, "--subject", subj, "--md", "--body-file", tmp_body_path],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            print(f"  [SENT] {lead['repo_full_name']} -> {email} | {res.stdout.strip()}", flush=True)
            return "sent"
        err = (res.stderr or res.stdout).strip()
        if "RATE_LIMIT_EXCEEDED" in err or "rateLimitExceeded" in err:
            print(f"  [RATE_LIMIT] Пауза 65 сек на {email}...", flush=True)
            return "rate_limit"
        print(f"  [ERROR] {email}: {err[:200]}", flush=True)
        return "fatal"
    finally:
        if os.path.exists(tmp_body_path):
            os.remove(tmp_body_path)


async def run_until_target(target_total: int = 100, days_back: int = 60, max_pages: int = 10) -> None:
    state = load_state()
    sent_emails: Set[str] = set(state.get("sent_emails", []))
    opt_out_emails: Set[str] = set(state.get("opt_out_emails", []))
    scanned_repos: Set[str] = set(state.get("scanned_repos", []))
    delivered_count: int = int(state.get("delivered_count", len(sent_emails)))
    gmail_bin = shutil.which("gmail") or "gmail"

    print(f"Старт авто-рассылки. Уже доставлено: {delivered_count}. Цель: {target_total}.", flush=True)

    for page in range(1, max_pages + 1):
        if delivered_count >= target_total:
            break

        print(f"\n=== Страница GitHub Search #{page} ===", flush=True)
        repos = await search_fresh_repos(topics=EXTRA_TOPICS, days_back=days_back, per_topic=8, page=page)
        if not repos:
            print("Кандидаты на этой странице закончились.", flush=True)
            continue

        for repo in repos:
            if delivered_count >= target_total:
                break
            full_name = repo.get("full_name", "")
            if not full_name or full_name in scanned_repos:
                continue

            scanned_repos.add(full_name)
            state["scanned_repos"] = sorted(scanned_repos)
            save_state(state)

            lead = await clone_and_audit_sandbox(repo, use_ai=False)
            if not lead:
                continue

            email = (lead.get("email") or "").strip()
            if not is_valid_target_email(email) or email in sent_emails or email.lower() in opt_out_emails:
                continue

            status = send_via_gmail_cli(lead, gmail_bin)
            if status == "rate_limit":
                time.sleep(65.0)
                status = send_via_gmail_cli(lead, gmail_bin)

            if status == "sent":
                sent_emails.add(email)
                delivered_count += 1
                state["sent_emails"] = sorted(sent_emails)
                state["delivered_count"] = delivered_count
                save_state(state)
                print(f"  Прогресс: {delivered_count}/{target_total}", flush=True)
                time.sleep(20.0)
            elif status == "fatal":
                print("Критическая ошибка Gmail (возможно, достигнут дневной лимит). Останавливаем цикл.", flush=True)
                return

    print(f"\nЗавершено. Итого доставлено писем: {delivered_count}/{target_total}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Autonomous Lead Search & Gmail Outreach")
    parser.add_argument("--target", type=int, default=100, help="Целевое общее число отправленных писем")
    parser.add_argument("--days", type=int, default=60, help="Глубина поиска в днях")
    parser.add_argument("--max-pages", type=int, default=12, help="Макс. страниц GitHub Search")
    args = parser.parse_args()

    asyncio.run(run_until_target(target_total=args.target, days_back=args.days, max_pages=args.max_pages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
