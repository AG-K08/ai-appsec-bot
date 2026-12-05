import asyncio
import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app.payments.cryptobot import CryptoBotClient
from app.telegram_bot import handle_update, main_menu_keyboard, parse_github_repo_url, payment_method_keyboard


def test_parse_github_repo_url_prevents_ssrf():
    assert parse_github_repo_url("https://github.com/AG-K08/ai-appsec-bot") == "https://github.com/AG-K08/ai-appsec-bot"
    assert parse_github_repo_url("https://github.com/AG-K08/ai-appsec-bot.git") == "https://github.com/AG-K08/ai-appsec-bot"
    assert parse_github_repo_url("http://127.0.0.1:8080/internal") is None
    assert parse_github_repo_url("https://evil.com/owner/repo") is None
    assert parse_github_repo_url("file:///etc/passwd") is None


def test_telegram_keyboards_structure():
    menu = main_menu_keyboard()
    buttons = [btn["callback_data"] for row in menu["inline_keyboard"] for btn in row]
    assert buttons == ["plan:free_scan", "plan:audit_149", "plan:guard_299"]

    pay_kb = payment_method_keyboard("audit_149")
    pay_callbacks = [btn["callback_data"] for row in pay_kb["inline_keyboard"] for btn in row]
    assert "pay_usdt:audit_149" in pay_callbacks
    assert "pay_card:audit_149" in pay_callbacks


def test_cryptobot_unconfigured_returns_none():
    client = CryptoBotClient(api_token="")
    assert client.is_configured is False
    res = asyncio.run(client.create_invoice(149.0, "Test Audit"))
    assert res is None
    status = asyncio.run(client.get_invoice_status(12345))
    assert status is None


def test_deeplink_start_opens_payment_directly(monkeypatch):
    sent_calls = []

    async def fake_tg_api(token, method, payload):
        sent_calls.append((method, payload))
        return {"ok": True}

    monkeypatch.setattr("app.telegram_bot.tg_api_call", fake_tg_api)
    crypto = CryptoBotClient(api_token="")
    update = {"message": {"chat": {"id": 999}, "text": "/start audit_149", "from": {"username": "tester"}}}
    asyncio.run(handle_update("fake_token", update, crypto))

    assert len(sent_calls) == 1
    method, payload = sent_calls[0]
    assert method == "sendMessage"
    assert "Pre-Launch Security Audit ($149)" in payload["text"]
    assert "reply_markup" in payload
