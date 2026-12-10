"""Request/response schemas for the HTTP API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


# ---- requests ----

class CreateInvestigationRequest(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    description: str = ""
    connection_id: str | None = None      # data source; null -> default connector


class PasteEventRequest(BaseModel):
    raw: str = Field(min_length=1)


class GenerateRequest(BaseModel):
    scope: str = Field(pattern="^(new|all)$")


class AutoRunRequest(BaseModel):
    mode: str = Field(default="full", pattern="^(full|configured)$")


class DraftQueryRequest(BaseModel):
    title: str = Field(min_length=1, max_length=300)


class CreateManualQueryRequest(BaseModel):
    """Analyst-authored plaintext query (Lucene query string syntax)."""
    title: str = Field(default="", max_length=300)
    query: str = Field(min_length=1, max_length=5000)
    time_range_start: datetime
    time_range_end: datetime


class NoteRequest(BaseModel):
    text: str = ""


class TagRequest(BaseModel):
    tags: list[str]


class AddResultsRequest(BaseModel):
    result_ids: list[str] = Field(min_length=1)


class SetVerdictRequest(BaseModel):
    verdict: str | None = Field(
        default=None, pattern="^(relevant|relevant_new|irrelevant)$")


# ---- responses (serialized from ORM in routers) ----

class Ok(BaseModel):
    ok: bool = True


class ErrorResponse(BaseModel):
    error: str
    detail: str | None = None


# ---- case management ----

class UpdateInvestigationRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = None
    hypothesis: str | None = None
    disposition: str | None = Field(
        default=None, pattern="^(undetermined|true_positive|false_positive|benign)$")
    severity: str | None = Field(
        default=None, pattern="^(unknown|low|medium|high|critical)$")
    confidence: str | None = Field(default=None, pattern="^(low|medium|high)$")
    root_cause: str | None = None
    first_malicious_at: datetime | None = None
    last_malicious_at: datetime | None = None
    status: str | None = Field(default=None, pattern="^(open|contained|closed)$")
    force: bool = False


class CreateQuestionRequest(BaseModel):
    text: str = Field(min_length=3, max_length=2000)


class UpdateQuestionRequest(BaseModel):
    status: str | None = Field(
        default=None, pattern="^(unknown|partial|answered|not_applicable)$")
    answer: str | None = None
    evidence_event_ids: list[str] | None = None


class UpdateEntityRequest(BaseModel):
    scope_status: str | None = Field(
        default=None, pattern="^(unchecked|suspected|compromised|cleared)$")
    scope_note: str | None = None


_ACTION_KIND = ("^(isolate_host|disable_account|reset_credentials|block_ip|"
                "block_domain|block_hash|remove_persistence|other)$")
_ACTION_STATUS = "^(planned|in_progress|done|not_needed)$"


class CreateActionRequest(BaseModel):
    kind: str = Field(pattern=_ACTION_KIND)
    target: str = Field(min_length=1, max_length=500)
    owner: str = ""
    notes: str = ""
    status: str = Field(default="planned", pattern=_ACTION_STATUS)


class UpdateActionRequest(BaseModel):
    kind: str | None = Field(default=None, pattern=_ACTION_KIND)
    target: str | None = Field(default=None, min_length=1, max_length=500)
    status: str | None = Field(default=None, pattern=_ACTION_STATUS)
    owner: str | None = None
    notes: str | None = None


class KeyEventRequest(BaseModel):
    is_key: bool


class BulkPivotRequest(BaseModel):
    pivot_ids: list[str] = Field(min_length=1, max_length=500)
    action: str = Field(pattern="^(accept|dismiss)$")


class BulkQueryRequest(BaseModel):
    query_ids: list[str] = Field(min_length=1, max_length=200)
    action: str = Field(pattern="^(execute|reject|restore|review)$")
    # review only: also have the AI judge every stored row (not just the
    # evaluation's context sample).
    every_line: bool = True
