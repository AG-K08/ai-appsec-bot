import hashlib
import hmac
import os
from typing import Optional

import httpx


def verify_github_signature(payload_body: bytes, signature_header: Optional[str], secret: str) -> bool:
    """Проверяет HMAC-SHA256 подпись X-Hub-Signature-256 от GitHub Webhook."""
    if not secret:
        return True
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


async def post_pr_comment(repo_full_name: str, pr_number: int, body: str, token: Optional[str] = None) -> bool:
    """Публикует комментарий с отчётом аудита в GitHub Pull Request."""
    gh_token = token or os.getenv("GITHUB_TOKEN", "").strip()
    if not gh_token:
        return False
    url = f"https://api.github.com/repos/{repo_full_name}/issues/{pr_number}/comments"
    headers = {
        "Authorization": f"Bearer {gh_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(url, headers=headers, json={"body": body})
        return resp.status_code in (200, 201)
