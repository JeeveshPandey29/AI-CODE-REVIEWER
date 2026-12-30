"""Local Ollama LLM judge using structured JSON schema outputs.

Official docs: https://ollama.com/blog/structured-outputs
Calls POST {base_url}/api/chat with `format: <JSON Schema>` so no cloud call is made.
"""

from __future__ import annotations

import httpx

from ai_code_reviewer.core.llm.base import (
    LLMJudge,
    LLMJudgeResponse,
    SYSTEM_PROMPT,
    build_judge_prompt,
    extract_relevant_code,
    parse_and_verify_judgment,
)
from ai_code_reviewer.models import Finding, LLMJudgment, LLMVerdictStatus


class OllamaJudge(LLMJudge):
    provider_name = "ollama"
    is_cloud = False

    def __init__(
        self,
        model: str = "qwen2.5-coder:7b",
        base_url: str = "http://localhost:11434",
        timeout_seconds: int = 60,
        redact_secrets_flag: bool = True,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.redact_secrets_flag = redact_secrets_flag

    def list_models(self) -> list[str]:
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=3.0)
            if resp.status_code != 200:
                return []
            data = resp.json()
            return [str(m.get("name")) for m in (data.get("models") or []) if m.get("name")]
        except (httpx.HTTPError, ValueError):
            return []

    def is_available(self) -> bool:
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=3.0)
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    def judge(self, finding: Finding, file_text: str, context_lines: int = 12) -> LLMJudgment:
        code_slice = extract_relevant_code(file_text, finding, context_lines=context_lines)
        prompt, _, injection_detected = build_judge_prompt(
            finding, code_slice, redact=self.redact_secrets_flag
        )
        payload = {
            "model": self.model,
            "stream": False,
            "format": LLMJudgeResponse.model_json_schema(),
            "options": {"temperature": 0},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }
        try:
            resp = httpx.post(
                f"{self.base_url}/api/chat",
                json=payload,
                timeout=self.timeout_seconds,
            )
            if resp.status_code == 404:
                detail = ""
                try:
                    detail = str((resp.json() or {}).get("error", ""))
                except ValueError:
                    detail = resp.text[:200]
                hint = f" Pull it with: ollama pull {self.model}" if "not found" in detail.lower() else ""
                installed = self.list_models()
                avail_note = f" Installed models: {', '.join(installed)}." if installed else ""
                return LLMJudgment(
                    status=LLMVerdictStatus.ERROR,
                    rationale=f"Ollama 404: {detail or 'model or endpoint not found'}.{hint}{avail_note}"[:500],
                    provider=self.provider_name,
                    model=self.model,
                    injection_warning=injection_detected,
                )
            resp.raise_for_status()
            data = resp.json()
            content = str((data.get("message") or {}).get("content", ""))
        except (httpx.HTTPError, ValueError) as exc:
            return LLMJudgment(
                status=LLMVerdictStatus.ERROR,
                rationale=f"Ollama request failed: {exc}"[:300],
                provider=self.provider_name,
                model=self.model,
                injection_warning=injection_detected,
            )

        return parse_and_verify_judgment(
            content,
            provider=self.provider_name,
            model=self.model,
            injection_detected=injection_detected,
            finding=finding,
        )
