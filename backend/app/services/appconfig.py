"""
Editable application settings, layered over the env defaults in config.settings.

Design: env values are the defaults (and the seed for a fresh deployment). A row
in the AppSetting table overrides one at runtime. On startup, and on every edit,
overrides are applied by mutating the shared `settings` singleton -- so every
existing `settings.X` read across the codebase transparently sees the effective
value with no plumbing. The DB is the persistence; `settings` is the live view.

Secret settings (LLM API keys) are stored encrypted and never returned to the
browser -- the public view reports only whether each is set.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..config import settings
from ..models import AppSetting
from .secrets import decrypt_secret, encrypt_secret

# key -> spec. `env` names the config.settings attribute holding the default.
EDITABLE: dict[str, dict] = {
    # --- Analysis engine (AI) ---
    "ai_provider": {"type": "enum", "env": "ai_provider", "group": "ai",
                    "choices": ["heuristic", "anthropic", "openai", "ollama"]},
    "anthropic_model": {"type": "str", "env": "anthropic_model", "group": "ai"},
    "anthropic_api_key": {"type": "secret", "env": "anthropic_api_key", "group": "ai"},
    "openai_model": {"type": "str", "env": "openai_model", "group": "ai"},
    "openai_api_key": {"type": "secret", "env": "openai_api_key", "group": "ai"},
    "openai_base_url": {"type": "str", "env": "openai_base_url", "group": "ai"},
    "openai_reasoning_effort": {"type": "enum", "env": "openai_reasoning_effort",
                                "group": "ai", "choices": ["", "low", "medium", "high"]},
    # local / self-hosted model (Ollama & any OpenAI-compatible endpoint)
    "ollama_base_url": {"type": "str", "env": "ollama_base_url", "group": "ai"},
    "ollama_model": {"type": "str", "env": "ollama_model", "group": "ai"},
    "ollama_api_key": {"type": "secret", "env": "ollama_api_key", "group": "ai"},
    "ai_fallback_to_heuristic": {"type": "bool", "env": "ai_fallback_to_heuristic",
                                 "group": "ai"},
    "ai_max_results_in_context": {"type": "int", "env": "ai_max_results_in_context",
                                  "group": "ai", "min": 1, "max": 200},
    # --- Query execution & safety ---
    "query_timeout_seconds": {"type": "int", "env": "query_timeout_seconds",
                              "group": "execution", "min": 1, "max": 600},
    "max_results_per_execution": {"type": "int", "env": "max_results_per_execution",
                                  "group": "execution", "min": 1, "max": 10000},
    "track_total_hits": {"type": "int", "env": "track_total_hits",
                         "group": "execution", "min": 0, "max": 1000000},
    "results_page_size": {"type": "int", "env": "results_page_size",
                          "group": "execution", "min": 1, "max": 500},
    # --- Investigation defaults ---
    "default_pivot_window_hours": {"type": "int", "env": "default_pivot_window_hours",
                                   "group": "defaults", "min": 1, "max": 720},
    # --- Automation (off by default; manual review is the default workflow) ---
    "auto_generate": {"type": "bool", "env": "auto_generate", "group": "automation"},
    "auto_execute": {"type": "bool", "env": "auto_execute", "group": "automation"},
    "auto_evaluate": {"type": "bool", "env": "auto_evaluate", "group": "automation"},
    "auto_enumerate_pivots": {"type": "bool", "env": "auto_enumerate_pivots",
                              "group": "automation"},
    "auto_max_queries": {"type": "int", "env": "auto_max_queries",
                         "group": "automation", "min": 1, "max": 200},
    "auto_max_pivot_depth": {"type": "int", "env": "auto_max_pivot_depth",
                             "group": "automation", "min": 0, "max": 5},
    "auto_run_on_new_event": {"type": "bool", "env": "auto_run_on_new_event",
                              "group": "automation"},
}

_SECRET_KEYS = {k for k, s in EDITABLE.items() if s["type"] == "secret"}
_env_defaults: dict[str, Any] = {k: getattr(settings, s["env"])
                                 for k, s in EDITABLE.items()}


def apply_overrides(db: Session) -> None:
    """Load stored overrides and apply them onto the live settings singleton.
    Called on startup and after every edit."""
    for key, spec in EDITABLE.items():
        setattr(settings, spec["env"], _env_defaults[key])   # reset to env first
    for row in db.query(AppSetting).all():
        spec = EDITABLE.get(row.key)
        if not spec:
            continue
        stored = (row.value or {}).get("v")
        if spec["type"] == "secret":
            value = decrypt_secret(stored).get("v", "") if stored else _env_defaults[row.key]
        elif stored is not None:
            value = stored
        else:
            value = _env_defaults[row.key]
        setattr(settings, spec["env"], value)


def public_view() -> dict:
    """Non-secret effective values (read from the live settings), plus a *_set
    boolean for each secret. Secret VALUES are never included."""
    out: dict[str, Any] = {}
    for key, spec in EDITABLE.items():
        val = getattr(settings, spec["env"])
        if spec["type"] == "secret":
            out[key + "_set"] = bool(val)
        else:
            out[key] = val
    return out


def set_many(db: Session, updates: dict[str, Any]) -> list[str]:
    """Validate and persist overrides, then re-apply onto settings. Secret
    values are encrypted; a secret sent as "" clears the override (env default).
    A secret omitted (None) is left unchanged. Returns the changed keys."""
    changed: list[str] = []
    for key, value in updates.items():
        spec = EDITABLE.get(key)
        if not spec:
            continue
        row = db.get(AppSetting, key)
        if spec["type"] == "secret":
            if value is None:
                continue
            stored = encrypt_secret({"v": value}) if value != "" else None
            payload = {"v": stored}
        else:
            payload = {"v": _coerce(spec, value)}
        if row is None:
            db.add(AppSetting(key=key, value=payload))
        else:
            row.value = payload
        changed.append(key)
    if changed:
        db.commit()
        apply_overrides(db)
        from .ai import reset_provider_cache
        reset_provider_cache()
    return changed


def _coerce(spec: dict, value: Any) -> Any:
    t = spec["type"]
    if t == "bool":
        return bool(value)
    if t == "int":
        v = int(value)
        if "min" in spec:
            v = max(spec["min"], v)
        if "max" in spec:
            v = min(spec["max"], v)
        return v
    if t == "enum":
        if value not in spec["choices"]:
            raise ValueError(f"{value!r} is not a valid choice for this setting")
        return value
    return str(value)
