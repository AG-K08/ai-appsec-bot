import asyncio
import os
import re
import subprocess
import tempfile
from typing import Any, Dict, Optional

import httpx
from dotenv import load_dotenv

from app.engine import run_audit
from app.payments.cryptobot import CryptoBotClient

load_dotenv()

GITHUB_REPO_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/)?$")

PLANS: Dict[str, Dict[str, Any]] = {
    "audit_149": {
        "title": "Pre-Launch Security Audit",
        "price": 149.0,
        "description": "Full private repo audit + LLM prompt injection & MCP review + ready-to-merge PR with fixes.",
    },
    "guard_299": {
        "title": "CI/CD Guard Setup",
        "price": 299.0,
        "description": "Full audit + 10-line GitHub Action (AG-K08/ai-appsec-bot@main) + custom OWASP/LLM ruleset.",
    },
}

USER_STATE: Dict[int, str] = {}


def parse_github_repo_url(text: str) -> Optional[str]:
    """Валидирует публичный GitHub URL (защита от SSRF и произвольных URL)."""
    cleaned = text.strip().split()[0] if text.strip() else ""
    m = GITHUB_REPO_RE.match(cleaned)
    if not m:
        return None
    return f"https://github.com/{m.group(1)}"


def main_menu_keyboard() -> Dict[str, Any]:
    return {
        "inline_keyboard": [
            [{"text": "🔍 Free Scan ($0)", "callback_data": "plan:free_scan"}],
            [{"text": "🛡 Pre-Launch Audit ($149)", "callback_data": "plan:audit_149"}],
            [{"text": "⚡ CI/CD Guard Setup ($299)", "callback_data": "plan:guard_299"}],
        ]
    }


def payment_method_keyboard(plan_key: str) -> Dict[str, Any]:
    price = int(PLANS[plan_key]["price"])
    return {
        "inline_keyboard": [
            [{"text": f"💎 Pay ${price} in USDT (CryptoBot)", "callback_data": f"pay_usdt:{plan_key}"}],
            [{"text": f"💳 Pay ${price} by Card (Invoice)", "callback_data": f"pay_card:{plan_key}"}],
            [{"text": "⬅️ Back", "callback_data": "menu"}],
        ]
    }


async def tg_api_call(token: str, method: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    url = f"https://api.telegram.org/bot{token}/{method}"
    async with httpx.AsyncClient(timeout=35.0) as client:
        resp = await client.post(url, json=payload)
        return resp.json() if resp.status_code == 200 else {}


async def run_free_sandbox_scan(repo_url: str) -> str:
    """Клонирует публичный репозиторий в песочницу и возвращает топ-3 находки."""
    null_hooks = "NUL" if os.name == "nt" else "/dev/null"
    git_env = os.environ.copy()
    git_env["GIT_TERMINAL_PROMPT"] = "0"

    with tempfile.TemporaryDirectory(prefix="tg_free_scan_", ignore_cleanup_errors=True) as tmpdir:
        proc = subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--single-branch",
                "--quiet",
                "-c",
                f"core.hooksPath={null_hooks}",
                f"{repo_url}.git",
                tmpdir,
            ],
            env=git_env,
            capture_output=True,
            text=True,
            timeout=35,
            check=False,
        )
        if proc.returncode != 0:
            return "❌ Could not clone repository. Make sure it is public and the URL is valid."

        report = await run_audit(tmpdir, use_ai=False)
        if not report.findings:
            return (
                f"✅ **Free Scan complete for** `{repo_url}`\n"
                f"Files scanned: {report.files_scanned}\n"
                "No obvious static secrets or AST vulnerabilities found.\n\n"
                "For deep business-logic, RBAC & LLM prompt testing, book a **Pre-Launch Audit ($149)**."
            )

        lines = [
            f"🔍 **Free Scan (Top-3 findings) for** `{repo_url}`",
            f"Files scanned: {report.files_scanned} | Total findings: {len(report.findings)}\n",
        ]
        for f in report.findings[:3]:
            sev = str(f.severity.value)
            lines.append(f"• **[{sev}]** `{f.rule_id}` in `{f.file_path}:{f.line}` — {f.title}")
        lines.append("\nWant a full audit + ready-to-merge fixes PR? Choose **Pre-Launch Audit ($149)** or **CI/CD Guard ($299)**.")
        return "\n".join(lines)


async def notify_admin(token: str, text: str) -> None:
    admin_id = os.getenv("ADMIN_CHAT_ID", "").strip()
    if admin_id:
        await tg_api_call(token, "sendMessage", {"chat_id": admin_id, "text": text})


async def handle_update(token: str, update: Dict[str, Any], crypto: CryptoBotClient) -> None:
    if "callback_query" in update:
        cq = update["callback_query"]
        cq_id = cq["id"]
        chat_id = cq["message"]["chat"]["id"]
        username = cq["from"].get("username") or str(chat_id)
        data = cq.get("data", "")
        await tg_api_call(token, "answerCallbackQuery", {"callback_query_id": cq_id})

        if data == "menu":
            USER_STATE.pop(chat_id, None)
            await tg_api_call(
                token,
                "sendMessage",
                {
                    "chat_id": chat_id,
                    "text": "Choose an option below:",
                    "reply_markup": main_menu_keyboard(),
                },
            )
            return

        if data == "plan:free_scan":
            USER_STATE[chat_id] = "awaiting_free_repo"
            await tg_api_call(
                token,
                "sendMessage",
                {
                    "chat_id": chat_id,
                    "text": "Send a public GitHub repository URL (e.g. `https://github.com/owner/repo`):",
                    "parse_mode": "Markdown",
                },
            )
            return

        if data.startswith("plan:") and data.split(":", 1)[1] in PLANS:
            plan_key = data.split(":", 1)[1]
            plan = PLANS[plan_key]
            await tg_api_call(
                token,
                "sendMessage",
                {
                    "chat_id": chat_id,
                    "text": f"**{plan['title']} (${int(plan['price'])})**\n\n{plan['description']}\n\nSelect payment method:",
                    "parse_mode": "Markdown",
                    "reply_markup": payment_method_keyboard(plan_key),
                },
            )
            return

        if data.startswith("pay_usdt:"):
            plan_key = data.split(":", 1)[1]
            plan = PLANS.get(plan_key)
            if not plan:
                return
            invoice = await crypto.create_invoice(
                amount_usd=plan["price"],
                description=f"AI AppSec Bot: {plan['title']}",
                payload=f"{chat_id}:{plan_key}",
            )
            if invoice and invoice.get("bot_invoice_url"):
                inv_id = invoice["invoice_id"]
                kb = {
                    "inline_keyboard": [
                        [{"text": "💸 Open Payment Invoice", "url": invoice["bot_invoice_url"]}],
                        [{"text": "✅ Check Payment", "callback_data": f"check_pay:{inv_id}:{plan_key}"}],
                    ]
                }
                await tg_api_call(
                    token,
                    "sendMessage",
                    {
                        "chat_id": chat_id,
                        "text": f"Invoice #{inv_id} created for **${int(plan['price'])} USDT**.\nClick below to pay, then press **Check Payment**:",
                        "parse_mode": "Markdown",
                        "reply_markup": kb,
                    },
                )
            else:
                await tg_api_call(
                    token,
                    "sendMessage",
                    {
                        "chat_id": chat_id,
                        "text": (
                            f"USDT invoice generator is not configured yet.\n"
                            f"Message @And_gk directly or email mznxncbv888@gmail.com to get a USDT (TRC-20/TON) address for **${int(plan['price'])}**."
                        ),
                        "parse_mode": "Markdown",
                    },
                )
            return

        if data.startswith("check_pay:"):
            _, inv_id_str, plan_key = data.split(":", 2)
            status = await crypto.get_invoice_status(int(inv_id_str))
            if status == "paid":
                USER_STATE[chat_id] = f"paid:{plan_key}"
                await notify_admin(token, f"💰 NEW PAID ORDER: @{username} paid for {plan_key} (invoice #{inv_id_str})!")
                await tg_api_call(
                    token,
                    "sendMessage",
                    {
                        "chat_id": chat_id,
                        "text": "✅ Payment confirmed! Please send your GitHub repository URL (or contact @And_gk to grant read access for private repos).",
                    },
                )
            else:
                await tg_api_call(
                    token,
                    "sendMessage",
                    {"chat_id": chat_id, "text": f"⏳ Current invoice status: `{status or 'unknown'}`. Try again after completing payment."},
                )
            return

        if data.startswith("pay_card:"):
            plan_key = data.split(":", 1)[1]
            plan = PLANS.get(plan_key)
            if not plan:
                return
            await notify_admin(token, f"💳 Card Invoice Request from @{username} (chat_id={chat_id}) for {plan['title']} (${int(plan['price'])})")
            await tg_api_call(
                token,
                "sendMessage",
                {
                    "chat_id": chat_id,
                    "text": (
                        f"To pay **${int(plan['price'])}** by card via Freelance Invoice (EasyStaff / Solar Staff / Upwork):\n"
                        "Please message **@And_gk** or email **mznxncbv888@gmail.com** with your repo link and billing email."
                    ),
                    "parse_mode": "Markdown",
                },
            )
            return

    msg = update.get("message")
    if not msg:
        return
    chat_id = msg["chat"]["id"]
    text = (msg.get("text") or "").strip()
    username = msg.get("from", {}).get("username") or str(chat_id)

    if text.startswith("/start") or text.startswith("/menu"):
        USER_STATE.pop(chat_id, None)
        parts = text.split(maxsplit=1)
        start_param = parts[1].strip() if len(parts) > 1 else ""

        if start_param == "free_scan":
            USER_STATE[chat_id] = "awaiting_free_repo"
            await tg_api_call(
                token,
                "sendMessage",
                {
                    "chat_id": chat_id,
                    "text": "🔍 **Free Scan ($0)**\nSend a public GitHub repository URL (e.g. `https://github.com/owner/repo`):",
                    "parse_mode": "Markdown",
                },
            )
            return

        if start_param in PLANS:
            plan = PLANS[start_param]
            await tg_api_call(
                token,
                "sendMessage",
                {
                    "chat_id": chat_id,
                    "text": f"**{plan['title']} (${int(plan['price'])})**\n\n{plan['description']}\n\nSelect payment method:",
                    "parse_mode": "Markdown",
                    "reply_markup": payment_method_keyboard(start_param),
                },
            )
            return

        await tg_api_call(
            token,
            "sendMessage",
            {
                "chat_id": chat_id,
                "text": (
                    "👋 Welcome to **AI AppSec Bot**!\n"
                    "Ship Python, FastAPI, AI Agents & MCP servers without leaked keys or injections.\n\n"
                    "Choose an option below:"
                ),
                "parse_mode": "Markdown",
                "reply_markup": main_menu_keyboard(),
            },
        )
        return

    state = USER_STATE.get(chat_id, "")
    if state == "awaiting_free_repo":
        repo_url = parse_github_repo_url(text)
        if not repo_url:
            await tg_api_call(
                token,
                "sendMessage",
                {"chat_id": chat_id, "text": "Please send a valid public GitHub URL like `https://github.com/owner/repo`."},
            )
            return
        USER_STATE.pop(chat_id, None)
        await tg_api_call(token, "sendMessage", {"chat_id": chat_id, "text": f"⏳ Scanning `{repo_url}` in sandbox...", "parse_mode": "Markdown"})
        result_text = await run_free_sandbox_scan(repo_url)
        await notify_admin(token, f"🔍 Free Scan requested by @{username}: {repo_url}")
        await tg_api_call(
            token,
            "sendMessage",
            {"chat_id": chat_id, "text": result_text, "parse_mode": "Markdown", "reply_markup": main_menu_keyboard()},
        )
    elif state.startswith("paid:"):
        USER_STATE.pop(chat_id, None)
        await notify_admin(token, f"📦 Order details from @{username} ({state}): {text}")
        await tg_api_call(
            token,
            "sendMessage",
            {"chat_id": chat_id, "text": "✅ Received! Andrey (@And_gk) has been notified and will start your audit shortly."},
        )


async def run_polling() -> None:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN is not set in .env")
    crypto = CryptoBotClient()
    print(f"AI AppSec Telegram Bot started (CryptoBot configured: {crypto.is_configured})")
    offset = 0
    while True:
        try:
            res = await tg_api_call(token, "getUpdates", {"offset": offset, "timeout": 25})
            for upd in res.get("result", []):
                offset = upd["update_id"] + 1
                await handle_update(token, upd, crypto)
        except Exception as e:
            print(f"[Bot Error]: {e}")
            await asyncio.sleep(3)


if __name__ == "__main__":
    asyncio.run(run_polling())
