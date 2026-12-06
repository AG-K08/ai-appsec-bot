import json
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
MSG_SPLIT_RE = re.compile(r"^--- Message \d+ ---$", re.MULTILINE)

IGNORED_SENDERS = {
    "mailer-daemon@googlemail.com",
    "noreply@github.com",
    "hello@ollama.com",
    "no-reply@accounts.google.com",
    "mznxncbv888@gmail.com",
}


def is_opt_out_message(text: str) -> bool:
    return bool(OPT_OUT_PATTERNS.search(text or ""))


def extract_email(from_header: str) -> str:
    m = EMAIL_ADDR_RE.search(from_header or "")
    return m.group(0).lower() if m else ""


def parse_read_output(raw_text: str) -> List[Dict[str, str]]:
    """Парсит plain-text вывод `gmail readonly read` в список сообщений."""
    messages: List[Dict[str, str]] = []
    blocks = MSG_SPLIT_RE.split(raw_text or "")
    for block in blocks:
        block = block.strip()
        if not block:
            continue
        header_part, _, body_part = block.partition("\n---\n")
        sender = ""
        subject = ""
        date = ""
        for line in header_part.splitlines():
            low = line.lower()
            if low.startswith("from:"):
                sender = line.split(":", 1)[1].strip()
            elif low.startswith("subject:"):
                subject = line.split(":", 1)[1].strip()
            elif low.startswith("date:"):
                date = line.split(":", 1)[1].strip()
        if sender or subject:
            clean_body = re.sub(r"<[^>]+>", " ", body_part)
            clean_body = re.sub(r"\s+", " ", clean_body).strip()
            messages.append(
                {
                    "from": sender,
                    "subject": subject,
                    "date": date,
                    "snippet": clean_body[:240],
                }
            )
    return messages


def check_inbox_replies(days: int = 7) -> Dict[str, Any]:
    """Проверяет входящие Gmail на ответы лидов и обрабатывает opt-out."""
    gmail_bin = shutil.which("gmail") or "gmail"
    query = f"in:inbox -from:mailer-daemon newer_than:{days}d"
    res = subprocess.run(
        [gmail_bin, "readonly", "read", query, "--max", "20"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if res.returncode != 0:
        return {"error": (res.stderr or res.stdout).strip(), "replies": [], "opt_outs": []}

    items = parse_read_output(res.stdout)
    state = load_state()
    opt_out_set = set(state.get("opt_out_emails", []))
    new_opt_outs: List[str] = []
    human_replies: List[Dict[str, str]] = []

    for msg in items:
        sender = msg["from"]
        sender_email = extract_email(sender)
        if not sender_email or sender_email in IGNORED_SENDERS:
            continue
        combined = f"{msg['subject']}\n{msg['snippet']}"

        if is_opt_out_message(combined):
            if sender_email not in opt_out_set:
                opt_out_set.add(sender_email)
                new_opt_outs.append(sender_email)
        else:
            human_replies.append(
                {
                    "from": sender,
                    "email": sender_email,
                    "subject": msg["subject"],
                    "date": msg["date"],
                    "snippet": msg["snippet"],
                }
            )

    if new_opt_outs:
        state["opt_out_emails"] = sorted(opt_out_set)
        save_state(state)

    return {
        "total_checked": len(items),
        "human_replies": human_replies,
        "new_opt_outs": new_opt_outs,
    }


def main() -> int:
    result = check_inbox_replies()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
