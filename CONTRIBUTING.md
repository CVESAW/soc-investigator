# Contributing to SOC Investigator

Thanks for your interest in contributing. This document covers licensing,
how to get set up, and where the natural extension points are.

## Licensing of contributions

SOC Investigator is released under the [Apache License 2.0](LICENSE). By
submitting a pull request you agree that your contribution is licensed under the
same terms (Apache 2.0, section 5). No separate agreement is needed.

## Development setup

- **Backend:** Python 3.12, FastAPI. See `backend/` — create the venv, install
  `requirements.txt`, copy `backend/.env.example` to `backend/.env`.
- **Frontend:** Node + Vite/React. See `frontend/` — `npm install`, `npm run dev`.
- **Data source:** a local Elastic stack for the reference connector; see
  `infrastructure/elastic/`. The APT29 evaluation dataset is fetched by the
  downloader script, not committed.
- **Tests:** `cd backend && pytest`. The suite runs against a stub adapter by
  default; the `e2e` tests require a live local Elastic and skip otherwise.

Never commit secrets. `backend/data/` (database and `secret.key`) and all `.env`
files are gitignored — keep it that way.

## Where to contribute

The architecture is designed so most additions are small and localized:

- **New investigative intents** — add a template in
  `backend/app/services/templates.py` (activity-phrased, no product artifacts)
  and a predicate in `services/predicates.py`. Coverage tracking, pivots, and the
  LLM catalog pick it up automatically. Keep intents SIEM-agnostic.
- **New data connectors** — implement the adapter interface
  (`services/adapters/base.py`): a field map + a predicate compiler + a
  normalizer + `health()`. Product-specific field names and query syntax belong
  only in the adapter, never in the intent layer. See `docs/INTENT_ROADMAP.md`
  and the existing adapters for the pattern.
- **Adapter verification** — the non-Elastic connectors are marked
  `verified=False` until validated against a live instance. Validating one
  (fixing its field/value maps and confirming its execute path) is high-value.

## Conventions

- Match the surrounding code's style; keep comments to constraints the code can't
  express, not narration.
- New intents describe *activity*, not vendor telemetry artifacts (no event IDs,
  channel names, or product field names in the intent layer).
- Add or update tests for behavior changes.

## Pull requests

Keep PRs focused. Describe what changed and why, and note anything you couldn't
verify (e.g. a connector change you couldn't test against a live tenant).
