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
