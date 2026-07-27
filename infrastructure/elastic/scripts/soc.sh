#!/usr/bin/env bash
# Thin wrapper around the Compose commands. Everything here can equally be typed
# by hand -- see README.md. Run from anywhere: ./scripts/soc.sh <command>
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

usage() {
  cat <<'EOF'
Usage: ./scripts/soc.sh <command>

  up          Start Elasticsearch and Kibana, then wait until both are ready
  setup       Download, verify, bootstrap and index the dataset
  down        Stop and remove the containers (keeps all data)
  destroy     Stop and remove the containers AND delete all indexed data
  status      Container state and corpus summary
  validate    Full end-to-end check; exits non-zero if the environment is broken
  queries     Run the example query pack
  reload      Wipe the event data and re-index it
  apikey      Mint a read-only API key for the backend service
  logs        Follow the Elasticsearch and Kibana logs
EOF
}

require_env() {
  if [[ ! -f .env ]]; then
    echo "ERROR: .env not found. Copy .env.example to .env and fill in the secrets." >&2
    echo "       cp .env.example .env" >&2
    exit 1
  fi
}

cmd="${1:-help}"
shift || true

case "$cmd" in
  up)
    require_env
    docker compose up -d
    docker compose run --rm loader wait
    echo
    echo "Kibana:        http://localhost:$(grep -E '^KIBANA_PORT=' .env | cut -d= -f2)"
    echo "Elasticsearch: http://localhost:$(grep -E '^ES_PORT=' .env | cut -d= -f2)"
    ;;
  setup)    require_env; docker compose run --rm loader setup "$@" ;;
  down)     docker compose down ;;
  destroy)  docker compose down -v ;;
  status)   docker compose ps; docker compose run --rm loader stats ;;
  validate) require_env; docker compose run --rm loader validate "$@" ;;
  queries)  require_env; docker compose run --rm loader queries "$@" ;;
  reload)   require_env
            docker compose run --rm loader reset --yes
            docker compose run --rm loader load ;;
  apikey)   require_env; docker compose run --rm loader apikey "$@" ;;
  logs)     docker compose logs -f elasticsearch kibana ;;
  help|-h|--help) usage ;;
  *) echo "Unknown command: $cmd" >&2; echo >&2; usage >&2; exit 2 ;;
esac
