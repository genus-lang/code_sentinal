"""Provider-independent LLM client supporting OpenAI-compatible, Anthropic, and Gemini APIs.

Uses `httpx` directly so there is no heavy SDK lock-in, supports custom `LLM_BASE_URL`
(OpenRouter, Ollama, vLLM, Azure-compatible gateways), enforces timeouts and JSON parsing,
and tracks token usage + rough cost estimates per review.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import Settings
from app.core.llm_runtime import get_effective_llm_settings

# Approximate per-1M-token USD pricing for common models (fallback estimate only).
_MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "claude-3-5-haiku": (0.80, 4.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-pro": (1.25, 10.00),
}


class LLMClientError(RuntimeError):
    """Raised when an LLM request fails or returns unusable output."""


@dataclass
class LLMUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0

    def add(self, other: LLMUsage) -> None:
        self.prompt_tokens += other.prompt_tokens
        self.completion_tokens += other.completion_tokens
        self.total_tokens += other.total_tokens
        self.estimated_cost_usd = round(self.estimated_cost_usd + other.estimated_cost_usd, 6)


@dataclass
class LLMResponse:
    raw_text: str
    parsed_json: dict[str, Any] | list[Any] | None = None
    usage: LLMUsage = field(default_factory=LLMUsage)
    provider: str = ""
    model: str = ""


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    lower = model.lower()
    for prefix, (in_rate, out_rate) in _MODEL_PRICING_PER_1M.items():
        if prefix in lower:
            return round((prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000.0, 6)
    return 0.0


def extract_json_payload(text: str) -> dict[str, Any] | list[Any] | None:
    """Safely extract JSON from plain text or fenced markdown code blocks."""
    cleaned = text.strip()
    if not cleaned:
        return None
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.IGNORECASE)
    if fence_match:
        try:
            return json.loads(fence_match.group(1).strip())
        except json.JSONDecodeError:
            pass

    start_obj = cleaned.find("{")
    end_obj = cleaned.rfind("}")
    if start_obj != -1 and end_obj > start_obj:
        try:
            return json.loads(cleaned[start_obj : end_obj + 1])
        except json.JSONDecodeError:
            pass

    return None


class LLMClient:
    """Thin provider-agnostic JSON completion client."""

    def __init__(
        self,
        settings: Settings | None = None,
        transport: httpx.BaseTransport | None = None,
        model_override: str | None = None,
    ) -> None:
        self.settings = settings or get_effective_llm_settings()
        self.provider = self.settings.llm_provider.lower().strip()
        self.model = (model_override or self.settings.llm_model).strip()
        self.api_key = self.settings.llm_api_key.strip()
        self.base_url = self.settings.llm_base_url.strip().rstrip("/")
        self.timeout = self.settings.llm_timeout_seconds
        self.temperature = self.settings.llm_temperature
        self._transport = transport

    def resolve_model_for_tier(self, tier: str | None) -> str:
        """Select a cheaper/stronger model based on task tier, falling back to default llm_model."""
        if tier == "fast" and self.settings.llm_fast_model.strip():
            return self.settings.llm_fast_model.strip()
        if tier == "reasoning" and self.settings.llm_reasoning_model.strip():
            return self.settings.llm_reasoning_model.strip()
        if tier == "coding" and self.settings.llm_coding_model.strip():
            return self.settings.llm_coding_model.strip()
        return self.model

    def for_tier(self, tier: str) -> LLMClient:
        """Return a lightweight LLMClient clone pinned to the routed model for `tier`."""
        return LLMClient(
            settings=self.settings,
            transport=self._transport,
            model_override=self.resolve_model_for_tier(tier),
        )

    @property
    def is_configured(self) -> bool:
        return self.provider not in {"", "disabled", "none"} and bool(self.api_key)

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        max_retries: int = 2,
        task_tier: str | None = None,
    ) -> LLMResponse:
        if not self.is_configured:
            raise LLMClientError("LLM provider is not configured (missing LLM_API_KEY).")

        active_model = self.resolve_model_for_tier(task_tier) if task_tier is not None else self.model
        last_err: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                if self.provider == "openai":
                    return self._call_openai(system_prompt, user_prompt, active_model)
                if self.provider == "anthropic":
                    return self._call_anthropic(system_prompt, user_prompt, active_model)
                if self.provider == "gemini":
                    return self._call_gemini(system_prompt, user_prompt, active_model)
                raise LLMClientError(f"Unsupported LLM provider: {self.provider}")
            except httpx.HTTPStatusError as exc:
                last_err = exc
                status = exc.response.status_code
                if status in {429, 500, 502, 503, 504} and attempt < max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise LLMClientError(f"LLM HTTP {status} from {self.provider}") from exc
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_err = exc
                if attempt < max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise LLMClientError(f"LLM transport error ({self.provider}): {exc}") from exc

        raise LLMClientError(f"LLM request failed: {last_err}")

    def _post(self, url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            try:
                data = resp.json()
            except ValueError as exc:
                raise LLMClientError(f"LLM provider {self.provider} returned invalid JSON.") from exc
            if not isinstance(data, dict):
                raise LLMClientError(f"LLM provider {self.provider} returned non-object JSON payload.")
            return data

    def _call_openai(self, system_prompt: str, user_prompt: str, model: str | None = None) -> LLMResponse:
        active_model = model or self.model
        base = self.base_url or "https://api.openai.com/v1"
        url = f"{base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": active_model,
            "temperature": self.temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        data = self._post(url, headers, payload)
        choices = data.get("choices") or []
        text = ((choices[0].get("message") or {}).get("content") or "") if choices else ""
        usage_raw = data.get("usage") or {}
        prompt_tok = int(usage_raw.get("prompt_tokens") or 0)
        comp_tok = int(usage_raw.get("completion_tokens") or 0)
        usage = LLMUsage(
            prompt_tokens=prompt_tok,
            completion_tokens=comp_tok,
            total_tokens=int(usage_raw.get("total_tokens") or (prompt_tok + comp_tok)),
            estimated_cost_usd=estimate_cost_usd(active_model, prompt_tok, comp_tok),
        )
        return LLMResponse(
            raw_text=text,
            parsed_json=extract_json_payload(text),
            usage=usage,
            provider="openai",
            model=active_model,
        )

    def _call_anthropic(self, system_prompt: str, user_prompt: str, model: str | None = None) -> LLMResponse:
        active_model = model or self.model
        base = self.base_url or "https://api.anthropic.com/v1"
        url = f"{base}/messages"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": active_model,
            "max_tokens": 2048,
            "temperature": self.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        data = self._post(url, headers, payload)
        blocks = data.get("content") or []
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        usage_raw = data.get("usage") or {}
        prompt_tok = int(usage_raw.get("input_tokens") or 0)
        comp_tok = int(usage_raw.get("output_tokens") or 0)
        usage = LLMUsage(
            prompt_tokens=prompt_tok,
            completion_tokens=comp_tok,
            total_tokens=prompt_tok + comp_tok,
            estimated_cost_usd=estimate_cost_usd(active_model, prompt_tok, comp_tok),
        )
        return LLMResponse(
            raw_text=text,
            parsed_json=extract_json_payload(text),
            usage=usage,
            provider="anthropic",
            model=active_model,
        )

    def _call_gemini(self, system_prompt: str, user_prompt: str, model: str | None = None) -> LLMResponse:
        active_model = model or self.model
        base = self.base_url or "https://generativelanguage.googleapis.com/v1beta"
        url = f"{base}/models/{quote(active_model, safe='')}:generateContent"
        headers = {
            "x-goog-api-key": self.api_key,
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": self.temperature,
                "responseMimeType": "application/json",
            },
        }
        data = self._post(url, headers, payload)
        candidates = data.get("candidates") or []
        parts = (((candidates[0].get("content") or {}).get("parts")) or []) if candidates else []
        text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
        usage_raw = data.get("usageMetadata") or {}
        prompt_tok = int(usage_raw.get("promptTokenCount") or 0)
        comp_tok = int(usage_raw.get("candidatesTokenCount") or 0)
        usage = LLMUsage(
            prompt_tokens=prompt_tok,
            completion_tokens=comp_tok,
            total_tokens=int(usage_raw.get("totalTokenCount") or (prompt_tok + comp_tok)),
            estimated_cost_usd=estimate_cost_usd(active_model, prompt_tok, comp_tok),
        )
        return LLMResponse(
            raw_text=text,
            parsed_json=extract_json_payload(text),
            usage=usage,
            provider="gemini",
            model=active_model,
        )
