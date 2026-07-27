# Local Elastic environment — SOC Tool

A reproducible, single-node Elasticsearch + Kibana stack preloaded with realistic
Windows security telemetry. This is the **SIEM/data source** the SOC analyst
application queries during development. It contains no application code.

- **Elastic version:** 9.4.4 (pinned; Elasticsearch and Kibana are always the same version)
- **Services:** Elasticsearch, Kibana, plus a one-shot `setup` container and an
  on-demand `loader` tooling container. Nothing else.
- **Dataset:** ~197k events — the MITRE ATT&CK Evaluations APT29 capture
  (OTRF Security-Datasets / Mordor) normalised to ECS, plus a small synthetic
  baseline. See [DATASET.md](DATASET.md).
- **API integration:** see [API.md](API.md).
- **Query reference:** see [QUERIES.md](QUERIES.md) and
  [queries/query-pack.json](queries/query-pack.json).

---

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Installation](#2-installation)
3. [Starting and stopping](#3-starting-and-stopping)
4. [Checking health](#4-checking-health)
5. [Accessing Kibana](#5-accessing-kibana)
6. [Loading and resetting the dataset](#6-loading-and-resetting-the-dataset)
7. [Running test queries](#7-running-test-queries)
8. [Validation](#8-validation)
9. [API access](#9-api-access)
10. [Resource usage](#10-resource-usage)
11. [Architecture notes](#11-architecture-notes)
12. [Troubleshooting](#12-troubleshooting)
13. [Complete removal](#13-complete-removal)

---

## 1. Prerequisites

| Requirement | Minimum | Notes |
|---|---|---|
| Docker Engine | 24.x | Docker Desktop 4.30+ on macOS/Windows |
| Docker Compose | v2.20+ | `docker compose`, not the legacy `docker-compose` |
| RAM available to Docker | **6 GB** | 8 GB recommended. See [Resource usage](#10-resource-usage). |
| Free disk | **6 GB** | ~2.5 GB images, ~1 GB indices, ~400 MB dataset |
| CPU | 2 cores | 4 recommended; the initial load is CPU-bound |

Python is **not** required. Every script runs inside the `loader` container.
(If you would rather run them natively, any Python 3.9+ works — they are
standard-library only, with no `pip install` step.)

**Linux only:** Elasticsearch needs a raised `vm.max_map_count`. Docker Desktop
on macOS and Windows already sets this.

```bash
sudo sysctl -w vm.max_map_count=262144
# persist it:
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elasticsearch.conf
```

---

## 2. Installation

```bash
cd infrastructure/elastic

# 1. Create your local .env from the template.
cp .env.example .env            # PowerShell: Copy-Item .env.example .env

# 2. Fill in the four secrets. They are placeholders in the template and the
#    stack refuses to start until they are set.
```

Generate strong values:

```bash
# bash / zsh
openssl rand -base64 24        # -> ELASTIC_PASSWORD
openssl rand -base64 24        # -> KIBANA_PASSWORD
openssl rand -base64 24        # -> SOC_APP_PASSWORD
openssl rand -hex 32           # -> KIBANA_ENCRYPTION_KEY (must be >= 32 chars)
```

```powershell
# PowerShell
[Convert]::ToBase64String((1..24 | % { Get-Random -Max 256 }))   # passwords
-join ((1..64) | % { '{0:x}' -f (Get-Random -Max 16) })          # encryption key
```

`.env` is git-ignored. **Never commit it.** `.env.example` documents every
variable and is the only file that belongs in version control.

---

## 3. Starting and stopping

```bash
# start (Elasticsearch + Kibana). Kibana takes ~60-90s on first boot.
docker compose up -d

# first time only: fetch the dataset, create the template/roles, index the data
docker compose run --rm loader setup

# stop, keeping all data
docker compose stop

# start again
docker compose start

# stop and remove the containers, keeping all data in the named volumes
docker compose down

# check what is running
docker compose ps
```

The `loader` service sits behind the `tools` Compose profile, so
`docker compose up -d` never starts it. It is invoked explicitly with
`docker compose run --rm loader <command>`.

Available loader commands:

| Command | What it does |
|---|---|
| `setup` | `download` + `bootstrap` + `load` in one shot |
| `download` | Fetch the dataset archives and verify their SHA-256 |
| `bootstrap` | Install the index template, the read-only app role/user, the Kibana data view |
| `load` | Transform and index every enabled dataset (idempotent) |
| `validate` | End-to-end health and data checks; **exits non-zero on failure** |
| `queries` | Run the example query pack and report hit counts |
| `stats` | Document counts and a corpus summary |
| `reset --yes` | Delete the `soc-events-*` indices (keeps the cluster and users) |
| `apikey` | Mint a read-only Elasticsearch API key for the backend service |
| `wait` | Block until Elasticsearch and Kibana are ready (useful in CI) |

---

## 4. Checking health

```bash
docker compose ps                          # container state + healthchecks
docker compose run --rm loader validate    # full end-to-end check, exit code 0/1
```

Direct against the API (reads `ELASTIC_PASSWORD` from your shell — `source .env`
first, or substitute the value):

```bash
curl -u "elastic:$ELASTIC_PASSWORD" http://localhost:9200/_cluster/health?pretty
curl -u "elastic:$ELASTIC_PASSWORD" 'http://localhost:9200/_cat/indices/soc-events-*?v'
curl http://localhost:5601/api/status | head -c 200
```

> **`yellow` is the correct healthy state here.** Kibana's own system indices
> ask for one replica, and a single-node cluster can never allocate it. The
> `soc-events-*` indices are created with `number_of_replicas: 0` and are green.

---

## 5. Accessing Kibana

| | URL | Credentials |
|---|---|---|
| Kibana | <http://localhost:5601> | `elastic` / your `ELASTIC_PASSWORD` |
| Elasticsearch | <http://localhost:9200> | `elastic` / your `ELASTIC_PASSWORD` |

Both are bound to `127.0.0.1` by default and are not reachable from your local
network. Change `ES_BIND_HOST` / `KIBANA_BIND_HOST` in `.env` if you need that.

`bootstrap` pre-configures Kibana so the data is immediately visible:

- A data view **`soc-events-*`** with `@timestamp` as the time field.
- `securitySolution:defaultIndex` → `soc-events-*`, so **Security → Timelines /
  Hosts / Users / Network** query this corpus instead of the empty default
  `logs-*` set.
- The default time picker range → the window the dataset actually occupies.

**The dataset is from 2 May 2020.** With the default `SHIFT_TIMESTAMPS=false`,
Kibana's "Last 15 minutes" shows nothing. Use the absolute range
`2020-04-25 00:00 → 2020-05-02 06:00 UTC` (already set as the default), or set
`SHIFT_TIMESTAMPS=true` and reload to move the whole corpus up to "now".

Useful starting points: **Discover** (data view `soc-events-*`), **Dev Tools →
Console** for raw DSL, and **Security → Hosts** for the ECS-driven views.

---

## 6. Loading and resetting the dataset

```bash
# download + verify + bootstrap + index, all in one
docker compose run --rm loader setup

# individual steps
docker compose run --rm loader download
docker compose run --rm loader bootstrap
docker compose run --rm loader load

# what is in there now
docker compose run --rm loader stats

# wipe just the event data, keeping the cluster, template, roles and users
docker compose run --rm loader reset --yes
docker compose run --rm loader load
```

**Loading is idempotent.** Every document is indexed under a deterministic
`_id` — the SHA-1 of its untransformed source record — using the `index` bulk
action. Running `load` a second time overwrites each document in place, so the
corpus stays at exactly the same document count. The loader force-merges away
the resulting tombstones afterwards so repeat runs do not grow the data volume.

This also means **an interrupted load is resumable** — if the loader is killed
part-way through, just run `load` again. It rewrites what is already there and
fills in the rest. No `reset` needed first.

Dataset selection lives in `.env`:

| Variable | Default | Effect |
|---|---|---|
| `LOAD_APT29_DAY1` | `true` | 196,081 events, 14 MB download. Enough for every scenario. |
| `LOAD_APT29_DAY2` | `false` | ~600k events, 43 MB download, 1.7 GB uncompressed. Opt-in. |
| `LOAD_BASELINE` | `true` | 1,347 synthetic events. Adds the multi-user coverage day1 lacks. |
| `INCLUDE_EVENT_ORIGINAL` | `true` | Store the complete raw event in `event.original`. |
| `SHIFT_TIMESTAMPS` | `false` | Move the whole corpus forward so the newest event is "now". |

Full dataset documentation — provenance, licence, field mappings, what it
contains and what it lacks — is in **[DATASET.md](DATASET.md)**.

---

## 7. Running test queries

```bash
# all 22 queries, with hit counts and timings
docker compose run --rm loader queries

# one query, showing three example hits
docker compose run --rm loader queries --id Q13 --show 3
```

The pack is a JSON file, [`queries/query-pack.json`](queries/query-pack.json),
so it is both executable and consumable by the application. Each entry carries
its KQL equivalent, its Query DSL body, the requirement it satisfies and a
minimum expected hit count. See **[QUERIES.md](QUERIES.md)** for the annotated
walkthrough of Scenario A (suspicious login) and Scenario B (suspicious
PowerShell).

---

## 8. Validation

```bash
docker compose run --rm loader validate
echo $?     # 0 = healthy, 1 = broken
```

40 checks across six groups:

1. **Elasticsearch** — reachable, healthy, version 9.x.
2. **Authentication** — anonymous requests rejected (401), wrong passwords
   rejected (401), the application user can read, and the application user
   **cannot write** (403 — proves least privilege actually holds).
3. **Template and data** — index template installed, corpus present, alias
   resolves, all 17 key ECS fields mapped.
4. **Scenario queries** — every query in the pack meets its minimum hit count.
5. **API behaviour** — `search_after` pagination returns disjoint ordered pages,
   deep pagination via point-in-time + `_shard_doc` returns 2,000 unique docs,
   time-range filtering narrows results, sorting is honoured, aggregations run,
   ES|QL responds.
6. **Kibana** — status available, data view present.

Suitable for CI. Add `--skip-kibana` to check only the data plane.

---

## 9. API access

Full detail — endpoints, auth, pagination strategy, response shapes, error
handling and the adapter interface — is in **[API.md](API.md)**. The essentials:

```
Elasticsearch  http://localhost:9200
Kibana         http://localhost:5601
Index pattern  soc-events-*        (alias: soc-events)
Time field     @timestamp
```

Mint a least-privilege API key for the backend:

```bash
docker compose run --rm loader apikey --name soc-tool-backend --expiration 90d
```

```bash
curl -H "Authorization: ApiKey <encoded>" \
     -H 'Content-Type: application/json' \
     'http://localhost:9200/soc-events-*/_search' \
     -d '{"size":10,"sort":[{"@timestamp":"desc"}],
          "query":{"term":{"user.name":"pbeesly"}}}'
```

> **The React frontend must never talk to Elasticsearch directly.** Elasticsearch
> has no per-investigation authorisation model, no query cost ceiling, and no way
> to stop a browser exfiltrating the whole corpus with one `match_all`. All
> queries go through the backend service, which owns the credential, validates
> and bounds the query, and applies the product's own access rules. See
> [API.md § Why the frontend must not connect directly](API.md#why-the-frontend-must-not-connect-directly).

---

## 10. Resource usage

Measured on this stack with day1 + baseline loaded (197,428 documents).

| | Idle (RSS) | Under load | Configured limit |
|---|---|---|---|
| Elasticsearch | ~1.6 GB | ~2.6 GB | `ES_MEM_LIMIT=3g`, heap `ES_HEAP=2g` |
| Kibana | ~450 MB | ~800 MB | `KIBANA_MEM_LIMIT=1500m` |
| **Total** | **~2.1 GB** | **~3.4 GB** | **4.5 GB** |

- **Give Docker at least 6 GB.** With 4 GB the JVM starts but the initial load
  triggers heap pressure and circuit-breaker errors.
- **Disk:** ~2.5 GB of images, ~200 MB for `soc-events-apt29-day1`, ~1 MB for
  the baseline, ~14 MB for the cached archive. Enabling day2 adds ~2 GB.
- **CPU:** the initial load runs at ~1,100 docs/s and takes **about 3 minutes**
  for day1 on 4 cores. It is a one-time cost; the data persists in the
  `esdata` volume across restarts.
- **Query latency** on this corpus: 4–90 ms for every query in the pack.

To shrink the footprint further: set `INCLUDE_EVENT_ORIGINAL=false` (saves
~40% of index size, but loses the raw-event pane the product needs) or drop
`ES_HEAP` to `1g` (fine for day1 alone).

---

## 11. Architecture notes

**Why single-node, and why HTTP TLS is off.**

The official Elastic Compose example builds a three-node cluster with generated
certificates. On a laptop that is ~6 GB of RAM for no functional benefit in
development, and it forces every developer to install a self-signed CA into
their backend service and browser. This stack instead runs one node with:

- `xpack.security.enabled=true` — **authentication is required.** Anonymous
  requests get 401; the validator asserts this.
- `xpack.security.http.ssl.enabled=false` — no transport encryption on a
  loopback-bound port.
- Ports bound to `127.0.0.1` — not reachable from the local network.

That trade is appropriate for a local development SIEM and wrong for anything
else. **Do not copy this compose file into a shared or production environment.**

**Enabling TLS.** When you need to rehearse the production auth path, follow the
official [Install Elasticsearch with Docker Compose](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-compose)
guide: add a cert-generating `setup` service, set `xpack.security.http.ssl.*`,
switch `ELASTICSEARCH_HOSTS` to `https://`, and point the backend at the CA.
The application-side change is one client option, because the backend already
reads its URL from configuration.

**Why regular indices and not data streams.** Data streams are append-only and
reject writes with an explicit `_id`. Deterministic ids are what make reloading
idempotent, which the brief requires. A production ingest pipeline receiving live
telemetry should use data streams; a reproducible fixture corpus should not.

---

## 12. Troubleshooting

**`FATAL: ELASTIC_PASSWORD is not set`**
You have not created `.env`, or it still has placeholder values.
`cp .env.example .env` and fill in the four secrets.

**Elasticsearch exits immediately, log says `max virtual memory areas ... too low`**
Linux hosts only. `sudo sysctl -w vm.max_map_count=262144`.

**Elasticsearch container is killed / OOM during load**
Docker has too little memory. Raise it to 6 GB (Docker Desktop → Settings →
Resources), or lower `ES_HEAP` to `1g` and `BULK_BATCH_SIZE` to `500`.

**Kibana shows "Kibana server is not ready yet"**
Normal for 60–90 seconds on first boot. `docker compose logs -f kibana`. If it
persists, the `kibana_system` password is out of sync — see the next item.

**Kibana logs `authentication failed for kibana_system`**
You changed `KIBANA_PASSWORD` after the first start. Re-run the setup container:
`docker compose up -d --force-recreate setup`.

**Discover / Security views are empty**
The time picker is on a recent range but the data is from 2 May 2020. Set the
range to `2020-04-25 → 2020-05-02` (UTC), or set `SHIFT_TIMESTAMPS=true` in
`.env`, then `reset --yes` and `load`.

**`load` reports rejected documents**
The first five errors are printed with their Elasticsearch reason. The usual
cause is a stale index template — re-run `bootstrap`, then `reset --yes` and
`load`.

**Indices are read-only / `cluster_block_exception`**
Elasticsearch's disk watermark tripped. This stack disables it by default
(`ES_DISK_THRESHOLD_ENABLED=false`); if you enabled it, free disk space and
clear the block:
`curl -u elastic:$ELASTIC_PASSWORD -XPUT 'localhost:9200/soc-events-*/_settings' -H 'Content-Type: application/json' -d '{"index.blocks.read_only_allow_delete":null}'`

**Port 9200 or 5601 already in use**
Another Elastic stack is running. `docker ps`, or change `ES_PORT` /
`KIBANA_PORT` in `.env`.

**Download fails behind a corporate proxy**
Fetch the archive by hand from the URL printed by the loader and drop it in
`data/`. `download` verifies the checksum of whatever it finds there.

**`docker compose config` complains about an unset variable**
A variable referenced in `docker-compose.yml` is missing from `.env`. Diff your
`.env` against `.env.example`.

---

## 13. Complete removal

```bash
cd infrastructure/elastic

# containers + named volumes (deletes ALL indexed data)
docker compose down -v

# the cached dataset archives
rm -rf data/*.zip data/manifest.json

# the pinned images (~2.5 GB)
docker rmi docker.elastic.co/elasticsearch/elasticsearch:9.4.4 \
           docker.elastic.co/kibana/kibana:9.4.4 \
           python:3.12-slim

# your local secrets
rm .env
```

`docker compose down -v` removes the `soc-elastic_esdata` and
`soc-elastic_kibanadata` volumes. Verify with
`docker volume ls | grep soc-elastic` — nothing should remain.
