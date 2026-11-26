"""
AI provider abstraction (Part 15 / 19).

The engine calls AIProvider methods; it never talks to an LLM SDK directly.
Three implementations ship:

  * HeuristicProvider  -- deterministic, no network, no key. Uses the intent
    template library and rule-based result analysis. This is the DEFAULT so the
    product's full loop works, and is testable end-to-end with no external
    dependency. It is a real provider, not a stub: it produces valid, useful
    queries, evaluations and pivots.

  * AnthropicProvider  -- calls Claude via the official SDK with validated
    structured output. Falls back to the heuristic provider on any error when
    AI_FALLBACK_TO_HEURISTIC is set.

  * OpenAIProvider     -- calls an OpenAI model via the official SDK's
    Responses API with strict Structured Outputs, converted and re-validated
    into these same schemas. Same fallback behaviour.

Both return the SAME validated Pydantic schemas (app.schemas.ai), so the rest of
the system cannot tell them apart. Swapping to a customer-hosted or local model
later means adding one more implementation here (Part 19).

Each operation has: explicit input, explicit output schema, validation, error
handling. There is no single mega-prompt -- generate / evaluate / pivots are
separate methods with separate contracts.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

from ...schemas.ai import (EntityRef, EvaluationOutput, QueryGenerationOutput,
                           ResultReviewOutput)
from ...schemas.canonical import CanonicalEvent


@dataclass
class EventForAI:
    """One timeline event, as presented to a provider."""
    id: str
    event: CanonicalEvent
    uncovered_intents: list[str]      # template keys with no query yet (New Events)


@dataclass
class ResultForAI:
    """One query result, as presented to a provider for evaluation."""
    result_id: str
    summary: dict
    raw_excerpt: str


@dataclass
class EvaluationContext:
    query_title: str
    query_objective: str
    query_reason: str
    intent_key: str
    intent_params: dict
    total_hits: int
    total_is_exact: bool
    returned: int
    results: list[ResultForAI]
    # result_ids whose underlying event is already represented on the main
    # timeline (promoted earlier, or same source document as a timeline event).
    # Providers use this to say whether the result set contains NEW findings.
    on_timeline_result_ids: set[str] = field(default_factory=set)
    # The case brief (title, hypothesis, questions, scope, what was already
    # run or dismissed). Every LLM call sees it so it stops re-proposing.
    case_brief: str = ""
    # Time of the event that motivated the query: pivots are windowed around
    # it, never around "now".
    anchor: datetime | None = None
    # complete | truncated | partial | failed | empty, with the analyst-facing
    # explanation. A truncated or partial set is not evidence of absence.
    completeness: str = "complete"
    completeness_note: str = ""


class AIProvider(ABC):
    name: str

    # Per-thread record of the last call that was answered by the rule-based
    # fallback instead of the configured LLM. The engine reads it after each
    # call so a fallback is labelled as such, never shown as the LLM's answer.
    _tls = threading.local()

    def _fell_back(self, reason: str):
        """Record that the heuristic answered, and return it to call."""
        type(self)._tls.fallback = (reason or "LLM call failed")[:500]
        return self._fallback            # type: ignore[attr-defined]

    def clear_fallback(self) -> None:
        type(self)._tls.fallback = None

    def take_fallback(self) -> str | None:
        reason = getattr(type(self)._tls, "fallback", None)
        type(self)._tls.fallback = None
        return reason

    def describe(self) -> dict:
        """Reported by /api/system/health. LLM providers override it to say
        which model is configured and whether the live client actually came up
        -- a provider that silently fell back to heuristics must be visible to
        the analyst, not hidden behind its name."""
        return {"provider": self.name, "model": None, "live": True}

    @abstractmethod
    def generate_queries(self, events: list[EventForAI], *, scope: str,
                         case_brief: str = "") -> QueryGenerationOutput:
        """scope is 'new' or 'all'. Returns validated query plans."""

    @abstractmethod
    def evaluate_results(self, ctx: EvaluationContext) -> EvaluationOutput:
        """Evaluate one execution's results. Returns a validated evaluation."""

    @abstractmethod
    def draft_query(self, title: str, entities: list[EntityRef]) -> str:
        """Draft a plaintext Lucene query string from an analyst's plain-English
        title, given the investigation's known entities. The analyst reviews and
        edits the draft; nothing is executed."""

    @abstractmethod
    def review_results(self, ctx: "EvaluationContext") -> ResultReviewOutput:
        """Judge EACH result row in ctx.results for relevance to the objective
        (one verdict per result_id). Used by the full 'AI-review every line'
        pass, which batches so it can cover result sets larger than the summary
        evaluation's context sample."""
