from typing import Any, Dict, List


def generate_outreach_email(lead: Dict[str, Any]) -> str:
    """Формирует не-спамное персональное письмо на английском для фаундера."""
    repo_name = lead["repo_full_name"]
    author = lead.get("author_name") or lead.get("owner") or "there"
    first_name = author.split()[0] if author else "there"
    top_finding = lead["top_findings"][0]

    file_loc = f"{top_finding['file_path']}:{top_finding['line']}"
    title = top_finding["title"]
    rule_id = top_finding["rule_id"]
    snippet = top_finding.get("snippet", "")
    patch = top_finding.get("suggested_patch", "")

    subject = f"Quick note on {title} in {top_finding['file_path']} (line {top_finding['line']})"

    sev = str(top_finding["severity"]).replace("Severity.", "")
    body = f"""### Target: `{repo_name}`
- **Owner:** `{lead.get('owner', '')}` | **Stars:** {lead.get('stars', 0)}
- **Contacts:** Email: `{lead.get('email') or 'N/A'}` | X: `{lead.get('twitter') or 'N/A'}` | Blog: `{lead.get('blog') or 'N/A'}`
- **Repo URL:** {lead.get('html_url', '')}

**Subject:** `{subject}`

```text
Hi {first_name},

I ran a static security check on {repo_name} while testing my AI AppSec scanner and spotted a {sev} issue ({rule_id}: {title}) in `{file_loc}`:

  {snippet}

Suggested fix (free, no strings attached):
  {patch}

Note: I didn't open a public GitHub issue so this wouldn't expose anything publicly.
If you'd like an automated AppSec guard on every Pull Request (or a full pre-launch audit of your repo & LLM prompts), happy to set up a 10-line GitHub Action for you in 5 minutes.

Best,
Andrey
AI AppSec Bot | https://ag-k08.github.io/ai-appsec-bot/ | Telegram: @And_gk | Email: mznxncbv888@gmail.com

If you'd prefer not to receive security notes like this, just reply "stop" and I won't reach out again.
```
"""
    return body


def save_outreach_drafts(leads: List[Dict[str, Any]], output_path: str) -> int:
    """Сохраняет черновики персональных писем в Markdown-файл."""
    sections = [
        "# Outbound Growth Loop — Персональные черновики (English)\n",
        "> **Guardrail:** Перед отправкой проверьте адресата. Никогда не публикуйте эти находки в публичных GitHub Issues.\n\n",
    ]
    for lead in leads:
        if lead.get("top_findings"):
            sections.append(generate_outreach_email(lead))
            sections.append("\n---\n\n")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("".join(sections))
    return len(leads)
