"""
Query adapter interface (Part 12).

The investigation engine expresses logical intents; adapters translate them to
backend-specific syntax and execute them. Adding a SIEM means implementing this
interface and registering the class -- nothing in the engine, routers, or
frontend changes.

Adapters are constructed per Connection from a non-secret `config` dict and a
decrypted `secret` dict (both supplied by the connection resolver), NOT from
global settings -- so many instances of many platforms coexist.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ...schemas.canonical import CanonicalEvent
from ...schemas.intents import QueryIntent, TranslatedQuery


class AdapterError(RuntimeError):
    """Raised when translation or execution fails. message is analyst-safe."""


@dataclass
class AdapterResultRecord:
    """One result from the backend, in both raw and normalized forms."""
    source_ref: str | None            # backend-native reference (index/_id, ...)
    raw_content: str                  # original event, verbatim
    event: CanonicalEvent             # normalized


@dataclass
class AdapterExecutionResult:
    records: list[AdapterResultRecord]
    total_hits: int
    total_is_exact: bool
    took_ms: int
    partial: bool = False             # timed out / shard failures
    warnings: list[str] = field(default_factory=list)
    # Top values per field counted over ALL hits (not just stored records),
    # when the backend can aggregate. Keys follow the facet contract.
    facets: dict | None = None
    # How the stored records were chosen when hits exceed the cap:
    # "all" | "anchored" (nearest the anchor time) | "oldest-first".
    strategy: str = "all"


class QueryAdapter(ABC):
    """One SIEM/EDR backend instance."""

    platform: str                     # "elastic", "wazuh", "splunk", ...
    display_name: str
    verified: bool = False            # True only where execution is live-tested

    def __init__(self, config: dict | None = None, secret: dict | None = None):
        self.config = config or {}
        self.secret = secret or {}

    @property
    def supported_intents(self) -> frozenset[str]:
        """Intent keys this adapter can translate. Drives capability display
        and the engine's drop-unsupported behaviour."""
        return frozenset()

    @abstractmethod
    def translate(self, intent: QueryIntent) -> TranslatedQuery:
        """Render a logical intent into this backend's query syntax.
        Raises AdapterError for unsupported intents or missing params."""

    @abstractmethod
    def execute(self, translated: TranslatedQuery, *, max_results: int,
                anchor=None) -> AdapterExecutionResult:
        """Run a translated query, bounded, and normalize the results. When
        hits exceed max_results, adapters that can should return the records
        nearest `anchor` (the time of the event under investigation)."""

    @abstractmethod
    def health(self) -> dict:
        """Connectivity check. Returns {'ok': bool, 'detail': str}."""


# --- platform registry (class-level; instances are built per Connection) ---

_PLATFORMS: dict[str, type[QueryAdapter]] = {}


def register_platform(cls: type[QueryAdapter]) -> type[QueryAdapter]:
    _PLATFORMS[cls.platform] = cls
    return cls


def platform_class(platform: str) -> type[QueryAdapter]:
    try:
        return _PLATFORMS[platform]
    except KeyError:
        raise AdapterError(
            f"No adapter registered for platform '{platform}'. "
            f"Available: {sorted(_PLATFORMS)}")


def build_adapter(platform: str, config: dict, secret: dict) -> QueryAdapter:
    return platform_class(platform)(config=config, secret=secret)


def registered_platforms() -> list[str]:
    return sorted(_PLATFORMS)
