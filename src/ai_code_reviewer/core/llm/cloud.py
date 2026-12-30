"""Cloud LLM judge (OpenAI-compatible) with MANDATORY secret redaction."""

from __future__ import annotations

import os

import httpx

from ai_code_reviewer.core.llm.base import (
    LLMJudge,
    SYSTEM_PROMPT,
    build_judge_prompt,
    extract_relevant_code,
    parse_and_verify_judgment,
)
from ai_code_reviewer.models import Finding, LLMJudgment, LLMVerdictStatus


class OpenAICompatJudge(LLMJudge):
    """Calls any OpenAI-compatible /chat/completions endpoint with mandatory redaction."""

    provider_name = "openai_compat"
    is_cloud = True

    def __init__(
        self,
        model: str,
        base_url: str,
        api_key_env: str | None = "OPENAI_API_KEY",
        timeout_seconds: int = 60,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.timeout_seconds = timeout_seconds

    def _get_api_key(self) -> str:
        if not self.api_key_env:
            return ""
        return os.environ.get(self.api_key_env, "")

    def judge(self, finding: Finding, file_text: str, context_lines: int = 12) -> LLMJudgment:
        api_key = self._get_api_key()
        if self.api_key_env and not api_key:
            return LLMJudgment(
                status=LLMVerdictStatus.SKIPPED,
                rationale=f"Environment variable '{self.api_key_env}' not set; cloud LLM skipped.",
                provider=self.provider_name,
                model=self.model,
            )

        code_slice = extract_relevant_code(file_text, finding, context_lines=context_lines)
        # ALWAYS redact=True for cloud providers regardless of config
        prompt, _, injection_detected = build_judge_prompt(
            finding, code_slice, redact=True
        )
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        payload = {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }
        try:
            resp = httpx.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
                json=payload,
                timeout=self.timeout_seconds,
            )
            resp.raise_for_status()
            data = resp.json()
            choices = data.get("choices") or []
            content = str(((choices[0] if choices else {}).get("message") or {}).get("content", ""))
        except (httpx.HTTPError, ValueError, IndexError) as exc:
            return LLMJudgment(
                status=LLMVerdictStatus.ERROR,
                rationale=f"Cloud LLM request failed: {exc}"[:300],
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
