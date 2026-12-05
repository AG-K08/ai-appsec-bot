# Готовые посты для запуска (Show HN, X/Twitter, Reddit)

## 1. Hacker News (Show HN)

**Title:**
`Show HN: AI AppSec Bot – Zero-token AST & secret scanner with ready-to-merge fixes for MCP servers`

**URL:**
`https://github.com/AG-K08/ai-appsec-bot`

**Comment (post immediately after submitting):**
```text
Hi HN, I built AI AppSec Bot — an open-source, two-tier security scanner designed for Python, FastAPI, AI agents, and MCP servers.

Most AI security tools send your entire codebase to an LLM on every commit, which burns tokens and produces hallucinated findings. I took a different approach:

1. Tier 1 (0 tokens, deterministic): Runs a local Python AST analyzer (SQLi, Command Injection, eval/exec, unsafe pickle/yaml, and OWASP LLM01 prompt injection patterns) + a Shannon-entropy & regex secret scanner that automatically masks credentials (e.g., AKIA****MPLE) before anything leaves your CI.
2. Tier 2 (Optional AI triage): Only confirmed findings with exact file/line context are passed to Gemini Free Tier (or offline deterministic patch hints) to generate concise fixes.

You can plug it into any repository in 10 lines of YAML using GitHub Actions without giving an external bot write permissions:

  - uses: AG-K08/ai-appsec-bot@main

Repo: https://github.com/AG-K08/ai-appsec-bot
Landing / Live Sample: https://ag-k08.github.io/ai-appsec-bot/

Would love feedback on the AST rules and false-positive rate!
```

---

## 2. X (Twitter) Thread

```text
1/ Just open-sourced AI AppSec Bot — a zero-cost security scanner for Python, FastAPI & MCP servers.

Most vibe-coded AI repos ship with leaked API keys, SQLi, or prompt injections.

Here's how it catches them with 0 LLM tokens on Tier 1 🧵👇

https://github.com/AG-K08/ai-appsec-bot
```

```text
2/ How it works:
- Tier 1: Local Python AST + entropy secret scanner (masks keys automatically)
- Tier 2: Optional Gemini Free Tier / offline patch hints
- 0 server costs: runs inside your own GitHub Actions in 10 lines of YAML

Try it or check the sample report: https://ag-k08.github.io/ai-appsec-bot/
```

---

## 3. Reddit (`r/LocalLLaMA` / `r/Python`)

**Title:**
`I built an open-source, zero-token-first AppSec scanner (GitHub Action) for Python AI Agents & MCP servers`

**Body:**
```text
Hey everyone! While auditing recent open-source MCP servers and AI agent repos, I kept seeing the same issues: hardcoded API keys, f-string SQL queries, `shell=True`, and unisolated user inputs in system prompts (OWASP LLM01).

So I built **AI AppSec Bot** (https://github.com/AG-K08/ai-appsec-bot):
- **Static & Zero-Token First:** Uses Python `ast` + regex/Shannon entropy locally (never executes scanned code).
- **Safe by Design:** Automatically masks leaked secrets before generating reports or calling any LLM.
- **10-line GitHub Action:** Drop `uses: AG-K08/ai-appsec-bot@main` into your workflow — runs on your own CI minutes, no third-party bot permissions needed.

Sample report & details: https://ag-k08.github.io/ai-appsec-bot/

Happy to hear your thoughts or ideas for new AST/LLM security rules!
```
