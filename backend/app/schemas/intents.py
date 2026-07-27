"""
Logical query intents (Part 12).

An intent expresses investigative meaning independent of any SIEM:
    "Find other PowerShell executions for user X within +/-24h of event Y."
becomes
    QueryIntent(intent_key="process.powershell_by_user",
                params={"user": "x"},
                time_range=TimeWindow(...))

Adapters translate intents into backend-specific syntax. The engine never
emits DSL/SPL itself.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

EntityKind = Literal["user", "host", "ip", "hash", "process", "domain"]


class TimeWindow(BaseModel):
    gte: datetime
    lte: datetime


class QueryIntent(BaseModel):
    """A backend-agnostic investigative question."""
    model_config = ConfigDict(extra="forbid")

    intent_key: str
    params: dict[str, str | int | float | bool | None] = Field(default_factory=dict)
    time_range: TimeWindow
    limit: int = 100


class TranslatedQuery(BaseModel):
    """An adapter's rendering of an intent for one specific backend."""
    data_source: str                      # "elastic"
    query_language: str                   # "Elasticsearch Query DSL"
    index: str
    body: dict                            # the read-only query shown to the analyst
