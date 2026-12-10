#!/usr/bin/env bash
# One-command start: local Elastic + example dataset + backend + frontend.
# Needs only Docker (with the compose plugin). Safe to re-run.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

ES=infrastructure/elastic

command -v docker >/dev/null 2>&1 || { echo "ERROR: Docker is not installed or not on PATH." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: the 'docker compose' plugin is required." >&2; exit 1; }

rand() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }
env_value() { grep -E "^$2=" "$1" | head -n 1 | cut -d= -f2-; }

# 1. Secrets for the local Elastic stack (generated once, never committed).
if [[ ! -f "$ES/.env" ]]; then
  echo "[1/4] Generating $ES/.env with random local passwords"
  sed -e "s|^ELASTIC_PASSWORD=.*|ELASTIC_PASSWORD=$(rand 16)|" \
      -e "s|^KIBANA_PASSWORD=.*|KIBANA_PASSWORD=$(rand 16)|" \
      -e "s|^SOC_APP_PASSWORD=.*|SOC_APP_PASSWORD=$(rand 16)|" \
      -e "s|^KIBANA_ENCRYPTION_KEY=.*|KIBANA_ENCRYPTION_KEY=$(rand 24)|" \
      "$ES/.env.example" > "$ES/.env"
else
  echo "[1/4] Using existing $ES/.env"
fi

# 2. Elasticsearch + Kibana, then the example dataset (first run only, ~4 min).
echo "[2/4] Starting Elasticsearch and Kibana"
(cd "$ES" && docker compose up -d)
if [[ ! -f "$ES/data/.loaded" ]]; then
  echo "      Downloading and indexing the APT29 example dataset (about 4 minutes)"
  (cd "$ES" && docker compose run --rm loader setup)
  touch "$ES/data/.loaded"
else
  echo "      Example dataset already loaded"
fi

# 3. Backend config. The AI provider defaults to the offline rule-based engine;
#    edit backend/.env to add an OpenAI, Claude or local-model provider.
if [[ ! -f backend/.env ]]; then
  echo "[3/4] Creating backend/.env"
  app_pw="$(env_value "$ES/.env" SOC_APP_PASSWORD)"
  sed -e "s|^ELASTIC_PASSWORD=.*|ELASTIC_PASSWORD=${app_pw}|" backend/.env.example > backend/.env
else
  echo "[3/4] Using existing backend/.env"
fi

# 4. The application.
echo "[4/4] Building and starting the backend and frontend"
docker compose up -d --build

cat <<MSG

Running.
  App     http://localhost:5173
  API     http://localhost:8000/docs
  Kibana  http://localhost:5601   (user: elastic, password: ELASTIC_PASSWORD in $ES/.env)

Kibana can take a minute or two to come up on a cold start.
Stop the app:      docker compose down
Stop Elastic too:  (cd $ES && docker compose down)
MSG
