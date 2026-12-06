import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List

from app.growth.auto_outreach import load_state, save_state

OPT_OUT_PATTERNS = re.compile(
    r"\b(stop|unsubscribe|opt[- ]?out|remove me|don't contact|do not contact)\b",
    re.IGNORECASE,
)

EMAIL_ADDR_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")

IGNORED_SENDERS = {
    "mailer-daemon@googlemail.com",
    "noreply@github.com",
    "hello@ollama.com",
    "no-reply@accounts.google.com",
}


def is_opt_out_message(text: str) -> bool:
    return bool(OPT_OUT_PATTERNS.search(text or ""))


def extract_email(from_header: str) -> str:
    m = EMAIL_ADDR_RE.search(from_header or "")
    return m.group(0).lower() if m else ""


def check_inbox_replies(days: int = 7) -> Dict[str, Any]:
    """Проверяет входящие Gmail на ответы лидов и обрабатывает opt-out."""
    gmail_bin = shutil.which("gmail") or "gmail"
    query = f"in:inbox -from:mailer-daemon newer_than:{days}d"
    res = subprocess.run(
        [gmail_bin, "readonly", "search", query, "--max", "25", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return {"error": (res.stderr or res.stdout).strip(), "replies": [], "opt_outs": []}

    try:
        items = json.loads(res.stdout)
    except json.JSONDecodeError:
        return {"error": "Failed to parse gmail JSON output", "replies": [], "opt_outs": []}

    if isinstance(items, dict):
        items = items.get("messages", items.get("items", []))

    state = load_state()
    opt_out_set = set(state.get("opt_out_emails", []))
    new_opt_outs: List[str] = []
    human_replies: List[Dict[str, str]] = []

    for msg in items or []:
        sender = str(msg.get("from") or msg.get("From") or "")
        sender_email = extract_email(sender)
        if not sender_email or sender_email in IGNORED_SENDERS:
            continue
        subject = str(msg.get("subject") or msg.get("Subject") or "")
        snippet = str(msg.get("snippet") or msg.get("Snippet") or "")
        combined = f"{subject}\n{snippet}"

        if is_opt_out_message(combined):
            if sender_email not in opt_out_set:
                opt_out_set.add(sender_email)
                new_opt_outs.append(sender_email)
        else:
            human_replies.append(
                {
                    "id": str(msg.get("id") or msg.get("ID") or ""),
                    "from": sender,
                    "email": sender_email,
                    "subject": subject,
                    "snippet": snippet[:200],
                }
            )

    if new_opt_outs:
        state["opt_out_emails"] = sorted(opt_out_set)
        save_state(state)

    return {
        "total_checked": len(items or []),
        "human_replies": human_replies,
        "new_opt_outs": new_opt_outs,
    }


def main() -> int:
    result = check_inbox_replies()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
