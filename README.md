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

## Contact
- Telegram: [@And_gk](https://t.me/And_gk)
- Email: mznxncbv888@gmail.com
