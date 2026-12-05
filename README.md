# AI AppSec Bot

Autonomous two-tier security audit & patch suggestion bot for Python, AI Agents, FastAPI, and MCP servers.

## Quick Start (GitHub Action — 0 $)

Add this to `.github/workflows/appsec.yml` in your repository:

```yaml
name: AI AppSec Audit
on: [pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AG-K08/ai-appsec-bot@main
        with:
          target_path: "."
          fail_on_critical: "true"
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
```

## Local CLI

```bash
pip install -r requirements.txt
python -m app.cli --path . --format markdown
```

## Telegram Sales & Payment Bot (`@CryptoBot` USDT)

1. Create a bot via `@BotFather` and set `TELEGRAM_BOT_TOKEN` in `.env`.
2. (Optional) Enable Crypto Pay in `@CryptoBot` -> Crypto Pay -> Create App and set `CRYPTOBOT_API_TOKEN` in `.env` for instant USDT ($149 / $299) invoices.
3. Set `ADMIN_CHAT_ID` to your Telegram user ID for instant order notifications.
4. Run:
```bash
python -m app.telegram_bot
```

## Contact
- Telegram: [@And_gk](https://t.me/And_gk)
- Email: mznxncbv888@gmail.com
