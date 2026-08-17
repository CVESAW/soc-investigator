"""
AI output contracts (Part 15).

Every AI operation has an explicit output schema, and the application validates
against it before using anything the model produced. These schemas are shared
by BOTH providers -- the deterministic heuristic engine and the Anthropic
provider must return the same shapes, so the rest of the system cannot tell
them apart and tests exercise the real pipeline.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .intents import QueryIntent

Relevance = Literal["high", "medium", "low"]


class EntityRef(BaseModel):
    kind: Literal["user", "host", "ip", "hash", "process", "domain"]
    value: str


# ---------------------------------------------------------------------------
# Query generation
# ---------------------------------------------------------------------------

class GeneratedQueryPlan(BaseModel):
    """One proposed investigation query. Validated before it becomes a
    persisted InvestigationQuery; the intent is validated again by the adapter
    at translation time."""
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=300)
    objective: str = Field(min_length=3)
    reason: str = Field(min_length=3)
    intent: QueryIntent
    entities: list[EntityRef] = Field(default_factory=list)
    source_event_ids: list[str] = Field(default_factory=list)

    @field_validator("title", "objective", "reason")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()


class QueryGenerationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    queries: list[GeneratedQueryPlan]


class DraftQueryOutput(BaseModel):
    """A plaintext Lucene query string drafted from an analyst's title."""
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=2000)


class ResultReview(BaseModel):
    """Per-line relevance judgement for one result row. The new-vs-similar
    split is applied by the engine from timeline novelty, not the model."""
    model_config = ConfigDict(extra="forbid")
    result_id: str
    relevant: bool
    reason: str = ""


class ResultReviewOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdicts: list[ResultReview] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

class KeyFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["event", "user", "host", "process", "ip", "file",
                  "hash", "domain", "relationship", "pattern"]
    value: str
    detail: str = ""


class RecommendedEvidence(BaseModel):
    """Points at a specific stored QueryResult row by id."""
    model_config = ConfigDict(extra="forbid")
    result_id: str
    reason: str


class PivotSuggestion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=3, max_length=300)   # actionable, e.g. "Investigate ..."
    reason: str = Field(min_length=3)                  # WHY this pivot
    intent: QueryIntent
    entities: list[EntityRef] = Field(default_factory=list)


class EvaluationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str = Field(min_length=3)
    relevance: Relevance
    relevance_explanation: str = Field(min_length=3)
    key_findings: list[KeyFinding] = Field(default_factory=list)
    recommended_evidence: list[RecommendedEvidence] = Field(default_factory=list)
    suggested_pivots: list[PivotSuggestion] = Field(default_factory=list)
