"""
Local / self-hosted model provider (Ollama, LM Studio, vLLM, llama.cpp server,
LocalAI, ... -- anything exposing an OpenAI-compatible /v1 endpoint).

It reuses the OpenAI provider's wire schemas and wire->app conversion (so the
model only ever picks logical intents from the fixed catalog, never raw DSL),
but talks to the **Chat Completions** API instead of the Responses API, because
local servers implement chat/completions, not responses.parse. Output is
requested as JSON and validated into the same strict wire schemas; anything that
does not validate is dropped, exactly as for the hosted providers.

On any failure it falls back to the deterministic heuristic engine when
AI_FALLBACK_TO_HEURISTIC is set, so a flaky or absent local model never breaks
the product loop. Pointed at localhost, no data leaves the machine.
"""

from __future__ import annotations

import json
import logging

from ...config import settings
from .openai_provider import OpenAIProvider

log = logging.getLogger("soc.ai.local")


class LocalProvider(OpenAIProvider):
    """OpenAI-compatible chat-completions provider for local models."""

    name = "ollama"

    def __init__(self):
        # Build our own client/fallback; skip OpenAIProvider.__init__ (it wires
        # the hosted Responses client).
        from .heuristic import HeuristicProvider
        self._fallback = HeuristicProvider()
        self._client = None
        self._model = settings.ollama_model
        self._timeout = settings.ollama_timeout_seconds
        try:
            from openai import OpenAI
            self._client = OpenAI(
                base_url=settings.ollama_base_url,
                # Local servers usually ignore the key but the SDK requires one.
                api_key=settings.ollama_api_key or "not-needed",
                timeout=settings.ollama_timeout_seconds,
            )
        except Exception as exc:                          # noqa: BLE001
            log.warning("Local model client init failed: %s", exc)

    def describe(self) -> dict:
        return {"provider": self.name, "model": settings.ollama_model,
                "live": self._client is not None,
                "endpoint": settings.ollama_base_url}

    # ------------------------------------------------------------------
    # Chat-completions + JSON, replacing the Responses-API _parse used by the
    # hosted OpenAI provider. generate_queries / evaluate_results / draft_query
    # are inherited unchanged -- they call self._parse.
    # ------------------------------------------------------------------

    def _parse(self, *, instructions: str, user: str, schema):
        schema_json = schema.model_json_schema()
        system = (f"{instructions}\n\nYou MUST respond with a single JSON object "
                  f"and nothing else. It must conform to this JSON schema:\n"
                  f"{json.dumps(schema_json)}")
        messages = [{"role": "system", "content": system},
                    {"role": "user", "content": user}]

        # Prefer structured json_schema; fall back to json_object, then to a
        # plain call -- coverage varies across local servers.
        content = None
        for rf in (
            {"type": "json_schema",
             "json_schema": {"name": schema.__name__, "schema": schema_json}},
            {"type": "json_object"},
            None,
        ):
            try:
                kwargs = dict(model=self._model, messages=messages, temperature=0)
                if rf is not None:
                    kwargs["response_format"] = rf
                resp = self._client.chat.completions.create(**kwargs)
                content = resp.choices[0].message.content
                if content:
                    break
            except Exception as exc:                      # noqa: BLE001
                log.info("local _parse attempt (response_format=%s) failed: %s",
                         rf and rf.get("type"), exc)
                continue

        if not content:
            raise RuntimeError("local model returned no usable content")
        return schema.model_validate_json(_extract_json(content))


def _extract_json(text: str) -> str:
    """Local models sometimes wrap JSON in prose or ``` fences. Pull out the
    outermost JSON object."""
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        if t.lower().startswith("json"):
            t = t[4:]
        t = t.strip()
    start, end = t.find("{"), t.rfind("}")
    if start != -1 and end != -1 and end > start:
        return t[start:end + 1]
    return t
