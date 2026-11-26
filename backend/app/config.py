"""Application configuration, loaded from environment / backend/.env."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- application ---
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'data' / 'soc.db').as_posix()}"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Elastic (the SIEM data source; credentials never reach the browser) ---
    elastic_url: str = "http://127.0.0.1:9200"
    elastic_username: str = "soc_app"
    elastic_password: str = ""
    elastic_api_key: str = ""          # preferred over basic auth when set
    elastic_index_pattern: str = "soc-events-*"
    elastic_verify_tls: bool = True

    # --- query execution bounds (Part 13 / Part 18) ---
    query_timeout_seconds: int = 30
    max_results_per_execution: int = 1000   # stored locally per execution
    track_total_hits: int = 50000           # count exactly up to N, then "N+"
    results_page_size: int = 100

    # --- AI provider (Part 15 / Part 19) ---
    ai_provider: str = "heuristic"          # "heuristic" | "anthropic" | "openai"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-5"
    openai_api_key: str = ""
    openai_model: str = "gpt-5.4"
    openai_base_url: str = ""               # for Azure / gateway / compatible hosts
    openai_reasoning_effort: str = "low"     # "" | low | medium | high (gpt-5/o-series)
    openai_max_output_tokens: int = 8000
    openai_timeout_seconds: int = 90
    ai_max_results_in_context: int = 50     # sample size sent to the LLM
    ai_fallback_to_heuristic: bool = True   # if the LLM call fails, fall back

    # --- local / self-hosted model (Ollama, LM Studio, vLLM, llama.cpp, ...) ---
    # Any OpenAI-compatible /v1 chat-completions endpoint. Nothing leaves the
    # machine when this points at localhost.
    ollama_base_url: str = "http://127.0.0.1:11434/v1"
    ollama_model: str = "llama3.1"
    ollama_api_key: str = ""                 # usually unused; some servers require one
    ollama_timeout_seconds: int = 180        # local inference can be slow

    # --- default investigation pivot window ---
    default_pivot_window_hours: int = 24

    # --- automation (all OFF by default: manual review stays the default) ---
    auto_generate: bool = False              # auto-generate queries for new events
    auto_execute: bool = False               # auto-run generated queries
    auto_evaluate: bool = False              # auto-evaluate executed results
    auto_enumerate_pivots: bool = False      # auto-accept suggested pivots (breadth)
    auto_max_queries: int = 25               # cap on queries auto-run per pass
    auto_max_pivot_depth: int = 2            # how many pivot generations to follow
    auto_run_on_new_event: bool = False      # run the pipeline when an event is added


settings = Settings()
