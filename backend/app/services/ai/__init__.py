"""AI provider factory."""

from __future__ import annotations

from functools import lru_cache

from ...config import settings
from .provider import (AIProvider, EvaluationContext, EventForAI, ResultForAI)


@lru_cache(maxsize=1)
def get_provider() -> AIProvider:
    if settings.ai_provider == "anthropic":
        from .anthropic_provider import AnthropicProvider
        return AnthropicProvider()
    if settings.ai_provider == "openai":
        from .openai_provider import OpenAIProvider
        return OpenAIProvider()
    if settings.ai_provider == "ollama":
        from .local_provider import LocalProvider
        return LocalProvider()
    from .heuristic import HeuristicProvider
    return HeuristicProvider()


def reset_provider_cache() -> None:
    get_provider.cache_clear()


__all__ = ["AIProvider", "EvaluationContext", "EventForAI", "ResultForAI",
           "get_provider", "reset_provider_cache"]
