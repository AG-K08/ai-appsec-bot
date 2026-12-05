import os
import tempfile
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from app.engine import format_markdown_report, run_audit
from app.github_client import post_pr_comment, verify_github_signature

load_dotenv()

app = FastAPI(title="AI AppSec Bot", version="0.1.0")


class ScanRequest(BaseModel):
    path: str
    use_ai: bool = True


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "ai-appsec-bot"}


@app.post("/scan")
async def scan_endpoint(req: ScanRequest) -> dict:
    if not os.path.exists(req.path):
        raise HTTPException(status_code=404, detail=f"Path not found: {req.path}")
    report = await run_audit(req.path, use_ai=req.use_ai)
    return {
        "summary": report.summary,
        "markdown": format_markdown_report(report),
        "findings": [f.model_dump() for f in report.findings],
    }


@app.post("/webhook/github")
async def github_webhook(
    request: Request,
    x_hub_signature_256: Optional[str] = Header(default=None),
    x_github_event: Optional[str] = Header(default=None),
) -> dict:
    raw_body = await request.body()
    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
    if not verify_github_signature(raw_body, x_hub_signature_256, secret):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    payload = await request.json()
    if x_github_event == "pull_request" and payload.get("action") in {"opened", "synchronize"}:
        repo = payload.get("repository", {}).get("full_name", "")
        pr_number = payload.get("number")
        pr_body = payload.get("pull_request", {}).get("body") or ""
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_file = os.path.join(tmpdir, "pr_context.py")
            with open(sample_file, "w", encoding="utf-8") as f:
                f.write(f"# PR #{pr_number} metadata\n")
                f.write(f"pr_description = {pr_body!r}\n")
            report = await run_audit(tmpdir, use_ai=True)
            md = format_markdown_report(report)
            if repo and pr_number:
                await post_pr_comment(repo, int(pr_number), md)
            return {"status": "audited", "findings": report.summary.get("total", 0)}

    return {"status": "ignored", "event": x_github_event}
