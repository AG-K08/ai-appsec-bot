import os
from typing import Dict, List, Optional

import httpx

from app.models import Finding

DETERMINISTIC_PATCH_HINTS: Dict[str, str] = {
    "SEC001": "Удалите AWS-ключ из кода, отзовите его в IAM и используйте os.getenv('AWS_ACCESS_KEY_ID').",
    "SEC002": "Отзовите GitHub-токен в настройках аккаунта и передавайте его через Secrets / os.getenv('GITHUB_TOKEN').",
    "SEC003": "Удалите OpenAI/LLM ключ из кода и используйте os.getenv('OPENAI_API_KEY').",
    "SEC004": "Удалите Google/Gemini ключ из кода и используйте os.getenv('GEMINI_API_KEY').",
    "SEC005": "Вынесите приватный ключ из репозитория в защищённое хранилище секретов.",
    "SEC006": "Перевыпустите токен через @BotFather и храните его в .env / os.getenv('BOT_TOKEN').",
    "SEC007": "Перенесите секретное значение в переменные окружения (.env).",
    "SAST001": "Замените eval()/exec() на ast.literal_eval() или явный маппинг разрешённых операций.",
    "SAST002": "Замените pickle.loads() на безопасную сериализацию json.loads().",
    "SAST003": "Замените yaml.load(...) на yaml.safe_load(...).",
    "SAST004": "Уберите shell=True и передавайте аргументы списком: subprocess.run(['cmd', arg], shell=False).",
    "SAST005": "Замените os.system() на subprocess.run([...], shell=False).",
    "SAST006": "Используйте параметризованный запрос: cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
    "LLM001": "Изолируйте пользовательский ввод в отдельном сообщении role='user' или оберните в чёткие разделители с валидацией.",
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
