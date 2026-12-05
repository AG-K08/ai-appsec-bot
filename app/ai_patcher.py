import os
from typing import Dict, List, Optional

import httpx

from app.models import Finding

DETERMINISTIC_PATCH_HINTS: Dict[str, str] = {
    "SEC001": "Remove the AWS key from code, revoke it in IAM, and use os.getenv('AWS_ACCESS_KEY_ID').",
    "SEC002": "Revoke the GitHub token in account settings and pass it via Secrets / os.getenv('GITHUB_TOKEN').",
    "SEC003": "Remove the OpenAI/LLM key from source code and load it via os.getenv('OPENAI_API_KEY').",
    "SEC004": "Remove the Google/Gemini key from source code and load it via os.getenv('GEMINI_API_KEY').",
    "SEC005": "Move the private key out of the repository into a secure secrets manager.",
    "SEC006": "Regenerate the bot token via @BotFather and store it in .env / os.getenv('BOT_TOKEN').",
    "SEC007": "Move the hardcoded secret value into environment variables (.env).",
    "SAST001": "Replace eval()/exec() with ast.literal_eval() or an explicit allowlist of operations.",
    "SAST002": "Replace pickle.loads() with safe serialization such as json.loads().",
    "SAST003": "Replace yaml.load(...) with yaml.safe_load(...).",
    "SAST004": "Remove shell=True and pass arguments as a list: subprocess.run(['cmd', arg], shell=False).",
    "SAST005": "Replace os.system() with subprocess.run([...], shell=False).",
    "SAST006": "Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
    "LLM001": "Isolate untrusted user input in a separate role='user' message or wrap it with strict delimiters and validation.",
}


async def _call_gemini_for_patch(finding: Finding, api_key: str) -> Optional[str]:
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.0-flash:generateContent?key={api_key}"
    )
    prompt = (
        "Ты строгий AppSec-инженер. Дан фрагмент уязвимого кода (секреты уже замаскированы).\n"
        f"Правило: {finding.rule_id} ({finding.title})\n"
        f"Файл: {finding.file_path}:{finding.line}\n"
        f"Код: {finding.snippet}\n"
        "Дай краткий совет (1-2 предложения) и безопасный вариант кода в unified diff или коротком блоке. "
        "Не выдумывай несуществующие переменные."
    )
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                data = resp.json()
                return (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text")
                )
    except Exception:
        return None
    return None


async def enrich_findings_with_patches(
    findings: List[Finding],
    use_ai: bool = True,
) -> List[Finding]:
    """Добавляет рекомендации и патчи к находкам (Gemini Free Tier с fallback на offline-шаблоны)."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    for f in findings:
        fallback = DETERMINISTIC_PATCH_HINTS.get(
            f.rule_id, "Проверьте валидацию входных данных и следуйте принципу наименьших привилегий."
        )
        if use_ai and api_key:
            ai_text = await _call_gemini_for_patch(f, api_key)
            if ai_text:
                f.ai_analysis = ai_text.strip()
                f.suggested_patch = ai_text.strip()
                continue
        f.ai_analysis = f"Offline AppSec Triage: {fallback}"
        f.suggested_patch = fallback
    return findings
