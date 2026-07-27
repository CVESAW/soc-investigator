#!/usr/bin/env python3
"""
soc_elastic.py -- lifecycle tool for the SOC Tool local Elastic environment.

Standard-library only, so it runs unchanged on a bare `python:3.12-slim`
container or on a developer's host Python with no `pip install`.

    python scripts/soc_elastic.py <command>

Commands
    wait        Block until Elasticsearch (and optionally Kibana) is ready
    download    Fetch + checksum-verify the APT29 dataset archives
    bootstrap   Index template, least-privilege app role/user, Kibana data view
    load        Transform and bulk-index every configured dataset (idempotent)
    setup       download + bootstrap + load  (the one-shot path)
    stats       Per-index / per-category document counts
    queries     Execute the example query pack and report hit counts
    validate    End-to-end health + data checks; exits non-zero on failure
    reset       Delete the soc-events-* indices (data only; keeps the cluster)
    apikey      Mint an Elasticsearch API key for the backend service
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from es_client import Elasticsearch, ElasticError, Kibana  # noqa: E402
from generate_baseline import ANCHOR, BaselineGenerator  # noqa: E402
from transform_apt29 import Apt29Transformer  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
QUERIES_DIR = ROOT / "queries"
DATA_DIR = Path(os.environ.get("SOC_DATA_DIR", ROOT / "data"))

INDEX_PATTERN = "soc-events-*"
INDEX_ALIAS = "soc-events"
TEMPLATE_NAME = "soc-events"
APP_ROLE_NAME = "soc_app_reader"

# Pinned upstream artefacts. Checksums recorded 2026-07-23 against
# github.com/OTRF/Security-Datasets @ master.
DATASETS = {
    "apt29-day1": {
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
               "datasets/compound/apt29/day1/apt29_evals_day1_manual.zip",
        "archive": "apt29_evals_day1_manual.zip",
        "sha256": "98a073140860560d70080ace9142961be4f64b4862bae892d62d0f254d0fdbe5",
        "bytes": 13944973,
        "index": "soc-events-apt29-day1",
        "env_flag": "LOAD_APT29_DAY1",
        "default": True,
    },
    "apt29-day2": {
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
               "datasets/compound/apt29/day2/apt29_evals_day2_manual.zip",
        "archive": "apt29_evals_day2_manual.zip",
        "sha256": "377f8cba5db95a453a3ee8bd19f493efafc23724541482a4da99da28ee4665f9",
        "bytes": 43033041,
        "index": "soc-events-apt29-day2",
        "env_flag": "LOAD_APT29_DAY2",
        "default": False,
    },
}

BASELINE_INDEX = "soc-events-baseline"


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def env_bool(name: str, default: bool = False) -> bool:
    raw = env(name)
    if not raw:
        return default
    return raw.lower() in ("1", "true", "yes", "on")


class Settings:
    def __init__(self):
        self.es_url = env("ES_URL") or "http://localhost:9200"
        self.kibana_url = env("KIBANA_URL") or "http://localhost:5601"
        self.username = env("ELASTIC_USERNAME") or "elastic"
        self.password = env("ELASTIC_PASSWORD")
        self.app_username = env("SOC_APP_USERNAME") or "soc_app"
        self.app_password = env("SOC_APP_PASSWORD")
        self.include_original = env_bool("INCLUDE_EVENT_ORIGINAL", True)
        self.shift = env_bool("SHIFT_TIMESTAMPS", False)
        self.batch_size = int(env("BULK_BATCH_SIZE") or "2000")
        self.verify_tls = env_bool("ES_VERIFY_TLS", True)

    def require_password(self):
        if not self.password:
            die("ELASTIC_PASSWORD is not set.\n"
                "  Running via docker:  cp .env.example .env, edit it, then\n"
                "                       docker compose run --rm loader <command>\n"
                "  Running on the host: set ELASTIC_PASSWORD in your shell first.")

    def es(self) -> Elasticsearch:
        self.require_password()
        return Elasticsearch(self.es_url, self.username, self.password, self.verify_tls)

    def kibana(self) -> Kibana:
        self.require_password()
        return Kibana(self.kibana_url, self.username, self.password, self.verify_tls)


# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------

def info(msg: str):
    print(msg, flush=True)


def step(msg: str):
    print(f"\n==> {msg}", flush=True)


def ok(msg: str):
    print(f"  [ok]   {msg}", flush=True)


def warn(msg: str):
    print(f"  [warn] {msg}", flush=True)


def fail(msg: str):
    print(f"  [FAIL] {msg}", flush=True)


def die(msg: str, code: int = 1):
    print(f"\nERROR: {msg}", file=sys.stderr, flush=True)
    raise SystemExit(code)


def human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


# ---------------------------------------------------------------------------
# time shifting
# ---------------------------------------------------------------------------

def time_shift(settings: Settings) -> timedelta:
    """
    A single uniform offset applied to every document in every dataset, so the
    relative ordering of the whole corpus is preserved exactly. Computed so the
    newest APT29 day1 event lands ~5 minutes before now.
    """
    if not settings.shift:
        return timedelta(0)
    capture_end = datetime(2020, 5, 2, 3, 28, 20, tzinfo=timezone.utc)
    now = datetime.now(timezone.utc) - timedelta(minutes=5)
    # Whole seconds keeps document ids reproducible within the same second.
    return timedelta(seconds=int((now - capture_end).total_seconds()))


# ---------------------------------------------------------------------------
# download
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def selected_datasets() -> list[str]:
    names = []
    for name, spec in DATASETS.items():
        if env_bool(spec["env_flag"], spec["default"]):
            names.append(name)
    return names


def cmd_download(settings: Settings, args) -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    manifest_path = DATA_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}

    wanted = args.datasets or selected_datasets()
    if not wanted:
        warn("No APT29 dataset selected (LOAD_APT29_DAY1/DAY2 are both false).")
        return 0

    for name in wanted:
        spec = DATASETS[name]
        archive = DATA_DIR / spec["archive"]
        step(f"Dataset {name}")

        if archive.exists():
            digest = sha256_file(archive)
            if spec["sha256"].startswith("REPLACE_ME") or digest == spec["sha256"]:
                ok(f"already present, {human(archive.stat().st_size)}, sha256 {digest[:16]}...")
                manifest[name] = {"sha256": digest, "bytes": archive.stat().st_size,
                                  "url": spec["url"]}
                _verify_archive(archive)
                continue
            warn(f"checksum mismatch on the existing file -- re-downloading. "
                 f"expected {spec['sha256'][:16]}..., got {digest[:16]}...")
            archive.unlink()

        info(f"  downloading {spec['url']}")
        info(f"  -> {archive}  (~{human(spec['bytes'])})")
        tmp = archive.with_suffix(".part")
        try:
            _download(spec["url"], tmp, spec["bytes"])
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            tmp.unlink(missing_ok=True)
            die(f"download failed for {name}: {exc}\n"
                f"       You can fetch it manually and drop it at {archive}")
        tmp.replace(archive)

        digest = sha256_file(archive)
        if spec["sha256"].startswith("REPLACE_ME"):
            warn(f"no pinned checksum for {name}; recording observed sha256 {digest}")
        elif digest != spec["sha256"]:
            archive.unlink()
            die(f"checksum verification FAILED for {name}.\n"
                f"       expected {spec['sha256']}\n"
                f"       actual   {digest}\n"
                f"       Refusing to load an unverified archive.")
        else:
            ok(f"sha256 verified: {digest}")

        _verify_archive(archive)
        manifest[name] = {"sha256": digest, "bytes": archive.stat().st_size,
                          "url": spec["url"]}

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    ok(f"manifest written to {manifest_path}")
    return 0


def _download(url: str, dest: Path, expected_bytes: int):
    req = urllib.request.Request(url, headers={"User-Agent": "soc-tool-setup/1.0"})
    written = 0
    last_report = time.time()
    with urllib.request.urlopen(req, timeout=180) as resp, dest.open("wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
            written += len(chunk)
            if time.time() - last_report > 3:
                pct = (written / expected_bytes * 100) if expected_bytes else 0
                info(f"     {human(written)} ({pct:.0f}%)")
                last_report = time.time()
    info(f"     {human(written)} (100%)")


def _verify_archive(archive: Path):
    """Structural check: the zip must be readable and hold exactly one NDJSON member."""
    try:
        with zipfile.ZipFile(archive) as zf:
            bad = zf.testzip()
            if bad:
                die(f"corrupt archive {archive.name}: first bad member is {bad}")
            members = [i for i in zf.infolist() if not i.is_dir()]
            if len(members) != 1 or not members[0].filename.endswith(".json"):
                die(f"unexpected archive layout in {archive.name}: "
                    f"{[m.filename for m in members]}")
            ok(f"archive valid: {members[0].filename} "
               f"({human(members[0].file_size)} uncompressed)")
    except zipfile.BadZipFile as exc:
        die(f"{archive.name} is not a valid zip file: {exc}")


# ---------------------------------------------------------------------------
# bootstrap
# ---------------------------------------------------------------------------

def cmd_bootstrap(settings: Settings, args) -> int:
    es = settings.es()
    step("Waiting for Elasticsearch")
    if not es.wait_for_cluster(timeout_s=args.timeout):
        die("Elasticsearch did not become healthy.")
    version = es.ping()["version"]["number"]
    ok(f"cluster healthy, Elasticsearch {version}")

    step("Installing the soc-events-* index template")
    template = json.loads((CONFIG_DIR / "index-template.json").read_text())
    es.put(f"/_index_template/{TEMPLATE_NAME}", template)
    ok(f"index template '{TEMPLATE_NAME}' -> {template['index_patterns']}"
       f" (alias '{INDEX_ALIAS}')")

    step("Creating the least-privilege application role and user")
    role = json.loads((CONFIG_DIR / "soc-app-role.json").read_text())
    es.put(f"/_security/role/{APP_ROLE_NAME}", role)
    ok(f"role '{APP_ROLE_NAME}': read + view_index_metadata on {INDEX_PATTERN}")

    if settings.app_password:
        es.put(f"/_security/user/{settings.app_username}", {
            "password": settings.app_password,
            "roles": [APP_ROLE_NAME],
            "full_name": "SOC Tool backend query service",
            "metadata": {"managed_by": "soc_elastic.py"},
        })
        ok(f"user '{settings.app_username}' created/updated with role "
           f"'{APP_ROLE_NAME}'")
    else:
        warn("SOC_APP_PASSWORD is not set -- skipping the application user. "
             "The backend can still use an API key (see: apikey).")

    step("Configuring Kibana")
    _bootstrap_kibana(settings, args)
    return 0


def _bootstrap_kibana(settings: Settings, args):
    kb = settings.kibana()
    if not kb.wait_for_available(timeout_s=args.timeout):
        warn("Kibana is not available. Skipping Kibana setup -- Elasticsearch is "
             "fully usable without it. Re-run `bootstrap` once Kibana is up.")
        return

    # Data view so Discover and the Security app can see the corpus.
    try:
        existing = kb.get("/api/data_views", ok_statuses=(404,))
        titles = {dv.get("title") for dv in (existing or {}).get("data_view", [])}
        if INDEX_PATTERN in titles:
            ok(f"data view '{INDEX_PATTERN}' already exists")
        else:
            kb.post("/api/data_views/data_view", {
                "data_view": {
                    "title": INDEX_PATTERN,
                    "name": "SOC events (soc-events-*)",
                    "timeFieldName": "@timestamp",
                },
                "override": False,
            })
            ok(f"data view '{INDEX_PATTERN}' created (time field @timestamp)")
    except ElasticError as exc:
        warn(f"could not create the data view: {exc}")

    # Point the Elastic Security solution at our indices instead of the default
    # logs-*/winlogbeat-* set, which is empty here, and open the time picker on
    # the window the data actually occupies.
    changes = {
        "changes": {
            "securitySolution:defaultIndex": [INDEX_PATTERN],
            "timepicker:timeDefaults": json.dumps(
                {"from": "now-7d", "to": "now"} if settings.shift else
                {"from": "2020-04-25T00:00:00.000Z", "to": "2020-05-02T06:00:00.000Z"}
            ),
        }
    }
    for route in ("/api/kibana/settings", "/internal/kibana/settings"):
        try:
            kb.post(route, changes)
            ok("Kibana advanced settings: securitySolution:defaultIndex -> "
               f"{INDEX_PATTERN}; default time range set to the dataset window")
            return
        except ElasticError as exc:
            last = exc
    warn(f"could not set Kibana advanced settings: {last}\n"
         f"         Set them by hand under Stack Management > Advanced Settings.")


# ---------------------------------------------------------------------------
# load
# ---------------------------------------------------------------------------

def cmd_load(settings: Settings, args) -> int:
    es = settings.es()
    if not es.wait_for_cluster(timeout_s=args.timeout):
        die("Elasticsearch did not become healthy.")

    if not _template_installed(es):
        die("The soc-events index template is missing. Run `bootstrap` first.")

    shift = time_shift(settings)
    if shift:
        info(f"Timestamp shift active: +{shift} (SHIFT_TIMESTAMPS=true)")
    else:
        info("Timestamps preserved as captured (2020-04-25 .. 2020-05-02 UTC).")

    total = 0
    for name in (args.datasets or selected_datasets()):
        total += _load_apt29(es, settings, name, shift)

    if env_bool("LOAD_BASELINE", True) and not args.datasets:
        total += _load_baseline(es, settings, shift)

    step("Refreshing indices")
    es.post(f"/{INDEX_PATTERN}/_refresh", ok_statuses=(404,))
    # A reload overwrites every document, which leaves the previous copies as
    # Lucene tombstones until a merge reclaims them -- the index roughly
    # doubles on disk otherwise. Expunging deletes is cheap here and keeps
    # repeat loads from growing the data volume without bound.
    try:
        es.post(f"/{INDEX_PATTERN}/_forcemerge?only_expunge_deletes=true",
                ok_statuses=(404,), timeout=600)
        ok("reclaimed space from overwritten documents")
    except ElasticError as exc:
        warn(f"force-merge skipped: {exc}")
    ok(f"{total:,} documents indexed in total")
    _print_stats(es)
    return 0


def _template_installed(es: Elasticsearch) -> bool:
    try:
        es.get(f"/_index_template/{TEMPLATE_NAME}")
        return True
    except ElasticError:
        return False


def _load_apt29(es: Elasticsearch, settings: Settings, name: str,
                shift: timedelta) -> int:
    spec = DATASETS[name]
    archive = DATA_DIR / spec["archive"]
    step(f"Loading {name} -> {spec['index']}")
    if not archive.exists():
        die(f"{archive} is missing. Run `download` first.")

    with zipfile.ZipFile(archive) as zf:
        member = [i for i in zf.infolist() if not i.is_dir()][0]
        transformer = Apt29Transformer(
            dataset_name=name, source_file=member.filename,
            include_original=settings.include_original, time_shift=shift)
        with zf.open(member) as raw:
            count = _bulk_stream(
                es, spec["index"],
                _iter_transformed(raw, transformer),
                batch_size=settings.batch_size,
                total_hint=member.file_size)

    s = transformer.stats
    ok(f"{count:,} documents indexed "
       f"(read {s['in']:,}; skipped {s['skipped_unparseable']:,} unparseable, "
       f"{s['no_timestamp']:,} without a usable timestamp)")
    return count


def _iter_transformed(raw_stream, transformer):
    for line in raw_stream:
        result = transformer.transform_line(line.decode("utf-8", "replace"))
        if result is not None:
            yield result


def _load_baseline(es: Elasticsearch, settings: Settings, shift: timedelta) -> int:
    step(f"Loading synthetic-baseline -> {BASELINE_INDEX}")
    gen = BaselineGenerator(include_original=settings.include_original,
                            time_shift=shift)
    count = _bulk_stream(es, BASELINE_INDEX, gen.generate(),
                         batch_size=settings.batch_size)
    window_start = ANCHOR - timedelta(days=7) + shift
    ok(f"{count:,} documents indexed "
       f"({window_start:%Y-%m-%d} .. {ANCHOR + shift:%Y-%m-%d}, "
       f"12 users across 8 hosts)")
    return count


def _bulk_stream(es: Elasticsearch, index: str, docs, *, batch_size: int,
                 total_hint: int = 0) -> int:
    """
    Stream documents into `index` via _bulk with deterministic document ids.

    Using an explicit `_id` and the `index` action (not `create`) is what makes
    a reload idempotent: the second run overwrites each document in place, so
    the corpus never grows on repeat runs.
    """
    buf: list[str] = []
    indexed = errors = 0
    bytes_seen = 0
    started = time.time()
    last_report = started

    def flush():
        nonlocal indexed, errors, buf
        if not buf:
            return
        resp = es.bulk("".join(buf))
        buf = []
        if resp.get("errors"):
            for item in resp.get("items", []):
                result = next(iter(item.values()))
                if result.get("error"):
                    errors += 1
                    if errors <= 5:
                        fail(f"{result['error'].get('type')}: "
                             f"{str(result['error'].get('reason'))[:300]}")
                else:
                    indexed += 1
        else:
            indexed += len(resp.get("items", []))

    for doc_id, doc in docs:
        buf.append(json.dumps({"index": {"_index": index, "_id": doc_id}}) + "\n")
        line = json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n"
        buf.append(line)
        bytes_seen += len(line)
        if len(buf) >= batch_size * 2:
            flush()
            if time.time() - last_report > 5:
                rate = indexed / max(time.time() - started, 0.001)
                suffix = ""
                if total_hint:
                    suffix = f", ~{min(bytes_seen / total_hint * 100, 99):.0f}% of source read"
                info(f"     {indexed:,} indexed ({rate:,.0f}/s{suffix})")
                last_report = time.time()
    flush()

    if errors:
        fail(f"{errors:,} documents were rejected by Elasticsearch")
    elapsed = time.time() - started
    info(f"     done in {elapsed:.1f}s ({indexed / max(elapsed, 0.001):,.0f} docs/s)")
    return indexed


# ---------------------------------------------------------------------------
# stats / reset
# ---------------------------------------------------------------------------

def cmd_stats(settings: Settings, args) -> int:
    es = settings.es()
    _print_stats(es)
    return 0


def _print_stats(es: Elasticsearch):
    step("Corpus")
    try:
        rows = es.get(f"/_cat/indices/{INDEX_PATTERN}"
                      "?format=json&h=index,docs.count,store.size,health&s=index")
    except ElasticError:
        rows = []
    if not rows:
        warn(f"no indices match {INDEX_PATTERN}")
        return
    info(f"  {'index':<28} {'docs':>10}  {'size':>9}  health")
    for row in rows:
        info(f"  {row['index']:<28} {int(row['docs.count']):>10,}  "
             f"{row['store.size']:>9}  {row['health']}")

    body = {
        "size": 0,
        "track_total_hits": True,
        "aggs": {
            "categories": {"terms": {"field": "event.category", "size": 15}},
            "users": {"terms": {"field": "user.name", "size": 8}},
            "hosts": {"terms": {"field": "host.name", "size": 10}},
            "span": {"stats": {"field": "@timestamp"}},
        },
    }
    resp = es.search(INDEX_PATTERN, body)
    aggs = resp["aggregations"]
    info(f"\n  total documents: {resp['hits']['total']['value']:,}")
    span = aggs["span"]
    if span.get("min_as_string"):
        info(f"  time span:       {span['min_as_string']} .. {span['max_as_string']}")
    for label, key in (("event.category", "categories"), ("top user.name", "users"),
                       ("host.name", "hosts")):
        buckets = ", ".join(f"{b['key']}={b['doc_count']:,}"
                            for b in aggs[key]["buckets"])
        info(f"  {label:<15} {buckets}")


def cmd_reset(settings: Settings, args) -> int:
    es = settings.es()
    step(f"Deleting {INDEX_PATTERN}")
    if not args.yes:
        die("Refusing to delete data without --yes. "
            f"This removes every index matching {INDEX_PATTERN}.")
    try:
        rows = es.get(f"/_cat/indices/{INDEX_PATTERN}?format=json&h=index")
    except ElasticError:
        rows = []
    if not rows:
        ok("nothing to delete")
        return 0
    for row in rows:
        es.delete(f"/{row['index']}")
        ok(f"deleted {row['index']}")
    info("\nRun `load` to repopulate. The index template and users are untouched.")
    return 0


# ---------------------------------------------------------------------------
# api key
# ---------------------------------------------------------------------------

def cmd_apikey(settings: Settings, args) -> int:
    es = settings.es()
    step("Creating an Elasticsearch API key for the backend service")
    role = json.loads((CONFIG_DIR / "soc-app-role.json").read_text())
    resp = es.post("/_security/api_key", {
        "name": args.name,
        "expiration": args.expiration,
        # role_descriptors here INTERSECT with the creating user's privileges,
        # so the key can never be more powerful than the role above.
        "role_descriptors": {APP_ROLE_NAME: {
            "cluster": role["cluster"], "indices": role["indices"]}},
        "metadata": {"created_by": "soc_elastic.py", "purpose": "soc-tool-backend"},
    })
    info("")
    info(f"  id       : {resp['id']}")
    info(f"  api_key  : {resp['api_key']}")
    info(f"  encoded  : {resp['encoded']}")
    info("")
    info("  Use it from the backend service as:")
    info(f"    Authorization: ApiKey {resp['encoded']}")
    info("")
    info("  Store it in the BACKEND's environment (e.g. ELASTIC_API_KEY).")
    info("  This value is shown once and cannot be retrieved again.")
    return 0


# ---------------------------------------------------------------------------
# query pack
# ---------------------------------------------------------------------------

def load_query_pack() -> list[dict]:
    path = QUERIES_DIR / "query-pack.json"
    if not path.exists():
        die(f"query pack not found at {path}")
    return json.loads(path.read_text(encoding="utf-8"))["queries"]


_PLACEHOLDER_RE = re.compile(
    r"\{\{ANCHOR([+-])(\d+)([smhd])\}\}|\{\{ANCHOR\}\}|\{\{CAPTURE:([A-Za-z_]+)\}\}")

_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def resolve_query(es: Elasticsearch, query: dict) -> tuple[str, dict]:
    """
    Turn a query-pack entry into a concrete (index, request body).

    `{{ANCHOR}}` / `{{ANCHOR-30m}}` / `{{ANCHOR+2h}}` are resolved against the
    timestamp of the newest document matching the entry's `anchor` block, and
    `{{CAPTURE:name}}` against a field of that same document. This keeps the
    pack valid whether or not SHIFT_TIMESTAMPS moved the corpus, and mirrors
    how the product builds a pivot relative to a specific event.
    """
    index = query.get("index", INDEX_PATTERN)
    body = json.loads(json.dumps(query["dsl"]))
    anchor_spec = query.get("anchor")
    if not anchor_spec:
        return index, body

    probe = {"size": 1, "sort": [{"@timestamp": "desc"}],
             "query": anchor_spec.get("query", {"match_all": {}})}
    hits = es.search(index, probe)["hits"]["hits"]
    if not hits:
        raise ElasticError(404, "GET", f"/{index}/_search",
                           f"anchor query for {query['id']} matched no documents")
    source = hits[0]["_source"]
    anchor_ts = datetime.fromisoformat(source["@timestamp"].replace("Z", "+00:00"))
    captures = {name: _dig(source, field)
                for name, field in (anchor_spec.get("capture") or {}).items()}

    def substitute(text: str) -> str:
        def repl(match):
            if match.group(4):
                value = captures.get(match.group(4))
                if value is None:
                    raise ElasticError(404, "GET", "/_search",
                                       f"capture '{match.group(4)}' is missing "
                                       f"from the anchor document")
                return str(value)
            if match.group(1) is None:
                return _isoformat(anchor_ts)
            delta = timedelta(seconds=int(match.group(2))
                              * _UNIT_SECONDS[match.group(3)])
            return _isoformat(anchor_ts + delta if match.group(1) == "+"
                              else anchor_ts - delta)
        return _PLACEHOLDER_RE.sub(repl, text)

    return index, json.loads(substitute(json.dumps(body)))


def _isoformat(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + \
        f"{dt.microsecond // 1000:03d}Z"


def cmd_queries(settings: Settings, args) -> int:
    es = settings.es()
    queries = load_query_pack()
    if args.id:
        queries = [q for q in queries if q["id"] in args.id]
        if not queries:
            die(f"no query in the pack matches {args.id}")

    failures = 0
    for q in queries:
        step(f"[{q['id']}] {q['title']}")
        info(f"  {q['description']}")
        if q.get("kql"):
            info(f"  KQL: {q['kql']}")
        try:
            index, body = resolve_query(es, q)
            body.setdefault("track_total_hits", True)
            resp = es.search(index, body)
        except ElasticError as exc:
            fail(str(exc))
            failures += 1
            continue
        total = resp["hits"]["total"]["value"]
        took = resp["took"]
        expected = q.get("min_hits", 0)
        status = "ok" if total >= expected else "FAIL"
        if total < expected:
            failures += 1
        print(f"  [{status:<4}] {total:,} hits in {took}ms (expected >= {expected:,})",
              flush=True)
        if args.show and resp["hits"]["hits"]:
            _print_hits(resp["hits"]["hits"][:args.show], q.get("show_fields", []))
        if resp.get("aggregations") and args.show:
            info("  aggregations: " +
                 json.dumps(resp["aggregations"], separators=(",", ":"))[:900])

    if failures:
        fail(f"\n{failures} of {len(queries)} queries did not meet expectations")
        return 1
    ok(f"\nall {len(queries)} queries returned results")
    return 0


def _print_hits(hits: list[dict], fields: list[str]):
    for hit in hits:
        src = hit["_source"]
        if fields:
            parts = []
            for field in fields:
                value = _dig(src, field)
                if value is not None:
                    parts.append(f"{field}={value}")
            info("    - " + "  ".join(parts))
        else:
            info("    - " + json.dumps(src, separators=(",", ":"))[:400])


def _dig(doc: dict, dotted: str):
    node = doc
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


# ---------------------------------------------------------------------------
# validate
# ---------------------------------------------------------------------------

class Validator:
    def __init__(self, settings: Settings, args):
        self.settings = settings
        self.args = args
        self.passed = 0
        self.failed = 0
        self.warned = 0

    def check(self, label: str, fn):
        try:
            detail = fn()
        except Exception as exc:  # noqa: BLE001 - a validator must never crash
            self.failed += 1
            fail(f"{label}: {type(exc).__name__}: {str(exc)[:400]}")
            return False
        if detail is None:
            self.passed += 1
            ok(label)
        elif isinstance(detail, str):
            self.passed += 1
            ok(f"{label} -- {detail}")
        else:
            self.failed += 1
            fail(f"{label} -- {detail[1]}")
            return False
        return True

    def soft(self, label: str, fn):
        try:
            detail = fn()
        except Exception as exc:  # noqa: BLE001
            self.warned += 1
            warn(f"{label}: {type(exc).__name__}: {str(exc)[:300]}")
            return
        if isinstance(detail, tuple):
            self.warned += 1
            warn(f"{label} -- {detail[1]}")
        else:
            self.passed += 1
            ok(f"{label}{' -- ' + detail if detail else ''}")


def cmd_validate(settings: Settings, args) -> int:
    v = Validator(settings, args)
    es = settings.es()

    step("1. Elasticsearch")
    v.check("cluster reachable and healthy", lambda: _v_cluster(es))
    v.check("version pinned and consistent", lambda: _v_version(es, settings))

    step("2. Authentication and authorisation")
    v.check("unauthenticated requests are rejected", lambda: _v_anonymous(settings))
    v.check("bad credentials are rejected", lambda: _v_bad_creds(settings))
    if settings.app_password:
        v.check("application user can read the corpus", lambda: _v_app_read(settings))
        v.check("application user cannot write (least privilege holds)",
                lambda: _v_app_write_denied(settings))
    else:
        v.soft("application user", lambda: ("warn", "SOC_APP_PASSWORD unset; skipped"))

    step("3. Index template and data")
    v.check("index template installed", lambda: _v_template(es))
    v.check("corpus present", lambda: _v_docs(es))
    v.check(f"alias '{INDEX_ALIAS}' resolves", lambda: _v_alias(es))
    v.check("ECS field mappings are in place", lambda: _v_mappings(es))

    step("4. Investigation scenario queries")
    for query in load_query_pack():
        if not query.get("validate"):
            continue
        v.check(f"[{query['id']}] {query['title']}",
                lambda q=query: _v_query(es, q))

    step("5. Programmatic API behaviour")
    v.check("pagination via search_after returns stable, distinct pages",
            lambda: _v_pagination(es))
    v.check("deep pagination via point-in-time + _shard_doc",
            lambda: _v_deep_pagination_pit(es))
    v.check("time-range filtering narrows the result set", lambda: _v_time_range(es))
    v.check("sorting is honoured (ascending vs descending differ)",
            lambda: _v_sorting(es))
    v.check("aggregations execute", lambda: _v_aggs(es))
    v.soft("ES|QL endpoint responds", lambda: _v_esql(es))

    step("6. Kibana")
    if args.skip_kibana:
        v.soft("kibana", lambda: ("warn", "skipped (--skip-kibana)"))
    else:
        v.soft("kibana reports status available", lambda: _v_kibana(settings))
        v.soft(f"kibana data view '{INDEX_PATTERN}' exists",
               lambda: _v_data_view(settings))

    print("", flush=True)
    print("=" * 68, flush=True)
    print(f"  passed: {v.passed}   failed: {v.failed}   warnings: {v.warned}",
          flush=True)
    print("=" * 68, flush=True)
    if v.failed:
        print("\nEnvironment is NOT functioning correctly. See [FAIL] lines above.",
              flush=True)
        return 1
    print("\nEnvironment is functioning correctly.", flush=True)
    return 0


# -- individual checks -------------------------------------------------------

def _v_cluster(es):
    health = es.get("/_cluster/health")
    if health["status"] not in ("green", "yellow"):
        return ("fail", f"cluster status is {health['status']}")
    return f"status={health['status']}, nodes={health['number_of_nodes']}"


def _v_version(es, settings):
    version = es.ping()["version"]["number"]
    if version.startswith("9."):
        return f"Elasticsearch {version}"
    return ("fail", f"unexpected major version {version}")


def _v_anonymous(settings):
    from es_client import HttpClient
    anon = HttpClient(settings.es_url, "", "", settings.verify_tls)
    try:
        anon.get("/_cluster/health")
    except ElasticError as exc:
        if exc.status == 401:
            return "HTTP 401 as expected"
        return ("fail", f"expected 401, got {exc.status}")
    return ("fail", "unauthenticated request SUCCEEDED -- security is not enforced")


def _v_bad_creds(settings):
    from es_client import HttpClient
    bad = HttpClient(settings.es_url, settings.username,
                     settings.password + "-wrong", settings.verify_tls)
    try:
        bad.get("/_cluster/health")
    except ElasticError as exc:
        if exc.status == 401:
            return "HTTP 401 as expected"
        return ("fail", f"expected 401, got {exc.status}")
    return ("fail", "a wrong password was ACCEPTED")


def _v_app_read(settings):
    app = Elasticsearch(settings.es_url, settings.app_username,
                        settings.app_password, settings.verify_tls)
    resp = app.search(INDEX_PATTERN, {"size": 1, "track_total_hits": True})
    total = resp["hits"]["total"]["value"]
    if total <= 0:
        return ("fail", "application user sees zero documents")
    return f"{settings.app_username} sees {total:,} documents"


def _v_app_write_denied(settings):
    app = Elasticsearch(settings.es_url, settings.app_username,
                        settings.app_password, settings.verify_tls)
    try:
        app.post(f"/{BASELINE_INDEX}/_doc", {"@timestamp": "2020-05-02T00:00:00Z"})
    except ElasticError as exc:
        if exc.status in (403, 401):
            return f"write rejected with HTTP {exc.status}"
        return ("fail", f"expected 403, got {exc.status}")
    return ("fail", "the read-only application user was able to WRITE")


def _v_template(es):
    resp = es.get(f"/_index_template/{TEMPLATE_NAME}")
    patterns = resp["index_templates"][0]["index_template"]["index_patterns"]
    if INDEX_PATTERN not in patterns:
        return ("fail", f"template patterns are {patterns}")
    return f"patterns={patterns}"


def _v_docs(es):
    resp = es.search(INDEX_PATTERN, {"size": 0, "track_total_hits": True})
    total = resp["hits"]["total"]["value"]
    if total < 1000:
        return ("fail", f"only {total} documents found; run `load`")
    return f"{total:,} documents"


def _v_alias(es):
    resp = es.search(INDEX_ALIAS, {"size": 0, "track_total_hits": True})
    total = resp["hits"]["total"]["value"]
    if total < 1:
        return ("fail", f"alias '{INDEX_ALIAS}' resolves to zero documents")
    return f"{total:,} documents via the alias"


def _v_mappings(es):
    required = ["@timestamp", "event.category", "event.action", "user.name",
                "host.name", "host.id", "source.ip", "destination.ip",
                "process.name", "process.command_line", "process.parent.name",
                "process.hash.sha256", "dns.question.name", "related.user",
                "related.ip", "related.hash", "event.original"]
    resp = es.get(f"/{INDEX_PATTERN}/_field_caps?fields=" + ",".join(required))
    present = set(resp.get("fields", {}))
    missing = [f for f in required if f not in present]
    if missing:
        return ("fail", f"missing mapped fields: {missing}")
    return f"all {len(required)} key ECS fields mapped"


def _v_query(es, query):
    index, body = resolve_query(es, query)
    body.setdefault("track_total_hits", True)
    resp = es.search(index, body)
    total = resp["hits"]["total"]["value"]
    minimum = query.get("min_hits", 1)
    if total < minimum:
        return ("fail", f"{total} hits, expected >= {minimum}")
    return f"{total:,} hits in {resp['took']}ms"


def _v_pagination(es):
    """Two pages via search_after must be disjoint and correctly ordered."""
    body = {
        "size": 25,
        "track_total_hits": False,
        # event.id is the deterministic per-document hash, so it is a valid
        # tiebreaker without needing a point-in-time.
        "sort": [{"@timestamp": "desc"}, {"event.id": "asc"}],
        "query": {"match_all": {}},
    }
    page1 = es.search(INDEX_PATTERN, body)["hits"]["hits"]
    if len(page1) != 25:
        return ("fail", f"first page returned {len(page1)} of 25 documents")
    body["search_after"] = page1[-1]["sort"]
    page2 = es.search(INDEX_PATTERN, body)["hits"]["hits"]
    if len(page2) != 25:
        return ("fail", f"second page returned {len(page2)} of 25 documents")
    ids1 = {h["_id"] for h in page1}
    ids2 = {h["_id"] for h in page2}
    if ids1 & ids2:
        return ("fail", f"{len(ids1 & ids2)} documents repeated across pages")
    if page2[0]["_source"]["@timestamp"] > page1[-1]["_source"]["@timestamp"]:
        return ("fail", "page 2 is not ordered after page 1")
    return "2 x 25 documents, disjoint and ordered"


def _v_deep_pagination_pit(es):
    """
    The production pattern for a large result set: open a point-in-time, page
    with search_after + _shard_doc, close the PIT. A PIT freezes the view so
    concurrent indexing cannot shift documents between pages, and _shard_doc is
    only available inside one.
    """
    pit = es.post("/_pit", params={"index": INDEX_PATTERN, "keep_alive": "2m"})
    pit_id = pit["id"]
    try:
        seen, pages, search_after = set(), 0, None
        while pages < 4:
            body = {
                "size": 500,
                "track_total_hits": False,
                "pit": {"id": pit_id, "keep_alive": "2m"},
                "sort": [{"@timestamp": "desc"}, {"_shard_doc": "asc"}],
            }
            if search_after:
                body["search_after"] = search_after
            resp = es.post("/_search", body)
            hits = resp["hits"]["hits"]
            if not hits:
                break
            pit_id = resp.get("pit_id", pit_id)
            for hit in hits:
                seen.add(hit["_id"])
            search_after = hits[-1]["sort"]
            pages += 1
        expected = pages * 500
        if len(seen) != expected:
            return ("fail", f"{expected} documents paged but only {len(seen)} "
                            f"were unique")
        return f"{pages} pages x 500 documents via PIT, all unique"
    finally:
        try:
            es.delete("/_pit", body={"id": pit_id})
        except ElasticError:
            pass


def _v_time_range(es):
    everything = es.search(INDEX_PATTERN, {"size": 0, "track_total_hits": True})
    span = es.search(INDEX_PATTERN, {
        "size": 0, "aggs": {"span": {"stats": {"field": "@timestamp"}}}})
    stats = span["aggregations"]["span"]
    if not stats.get("min_as_string"):
        return ("fail", "no @timestamp values found")
    midpoint = (stats["min"] + stats["max"]) / 2
    narrowed = es.search(INDEX_PATTERN, {
        "size": 0, "track_total_hits": True,
        "query": {"range": {"@timestamp": {"gte": int(midpoint), "format": "epoch_millis"}}}})
    total, part = everything["hits"]["total"]["value"], narrowed["hits"]["total"]["value"]
    if not 0 < part < total:
        return ("fail", f"range filter returned {part} of {total} -- filter has no effect")
    return f"{part:,} of {total:,} documents in the later half of the window"


def _v_sorting(es):
    asc = es.search(INDEX_PATTERN, {"size": 1, "sort": [{"@timestamp": "asc"}]})
    desc = es.search(INDEX_PATTERN, {"size": 1, "sort": [{"@timestamp": "desc"}]})
    first = asc["hits"]["hits"][0]["_source"]["@timestamp"]
    last = desc["hits"]["hits"][0]["_source"]["@timestamp"]
    if first >= last:
        return ("fail", f"ascending ({first}) is not before descending ({last})")
    return f"{first} .. {last}"


def _v_aggs(es):
    resp = es.search(INDEX_PATTERN, {
        "size": 0,
        "aggs": {"per_user": {"terms": {"field": "user.name", "size": 5}}},
    })
    buckets = resp["aggregations"]["per_user"]["buckets"]
    if not buckets:
        return ("fail", "terms aggregation on user.name returned no buckets")
    return f"{len(buckets)} user buckets, top={buckets[0]['key']}"


def _v_esql(es):
    resp = es.post("/_query", {
        "query": f'FROM {INDEX_PATTERN} | STATS n = COUNT(*) BY event.category '
                 f'| SORT n DESC | LIMIT 5'
    })
    rows = resp.get("values", [])
    if not rows:
        return ("warn", "ES|QL returned no rows")
    return f"{len(rows)} category rows via ES|QL"


def _v_kibana(settings):
    kb = settings.kibana()
    status = kb.get("/api/status")
    level = status.get("status", {}).get("overall", {}).get("level")
    if level != "available":
        return ("warn", f"kibana level is '{level}'")
    return f"version {status.get('version', {}).get('number')}"


def _v_data_view(settings):
    kb = settings.kibana()
    views = kb.get("/api/data_views")
    titles = {dv.get("title") for dv in views.get("data_view", [])}
    if INDEX_PATTERN not in titles:
        return ("warn", f"not found; existing views: {sorted(titles)}")
    return None


# ---------------------------------------------------------------------------
# wait / setup
# ---------------------------------------------------------------------------

def cmd_wait(settings: Settings, args) -> int:
    es = settings.es()
    step("Waiting for Elasticsearch")
    if not es.wait_for_cluster(timeout_s=args.timeout):
        return 1
    ok(f"Elasticsearch {es.ping()['version']['number']} is ready")
    if not args.skip_kibana:
        step("Waiting for Kibana")
        if not settings.kibana().wait_for_available(timeout_s=args.timeout):
            return 1
        ok("Kibana is ready")
    return 0


def cmd_setup(settings: Settings, args) -> int:
    for fn in (cmd_download, cmd_bootstrap, cmd_load):
        code = fn(settings, args)
        if code:
            return code
    step("Setup complete")
    info(f"  Kibana:        {settings.kibana_url}")
    info(f"  Elasticsearch: {settings.es_url}")
    info("  Next:          validate")
    return 0


# ---------------------------------------------------------------------------
# entrypoint
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="soc_elastic.py", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--timeout", type=int, default=420,
                        help="seconds to wait for a service to become ready")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("wait", help="block until the stack is ready")
    p.add_argument("--skip-kibana", action="store_true")
    p.set_defaults(func=cmd_wait)

    p = sub.add_parser("download", help="fetch and verify the dataset archives")
    p.add_argument("--datasets", nargs="*", choices=sorted(DATASETS))
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("bootstrap", help="index template, roles, Kibana data view")
    p.set_defaults(func=cmd_bootstrap)

    p = sub.add_parser("load", help="transform and index the datasets (idempotent)")
    p.add_argument("--datasets", nargs="*", choices=sorted(DATASETS))
    p.set_defaults(func=cmd_load)

    p = sub.add_parser("setup", help="download + bootstrap + load")
    p.add_argument("--datasets", nargs="*", choices=sorted(DATASETS))
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("stats", help="document counts and corpus summary")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("queries", help="run the example query pack")
    p.add_argument("--id", nargs="*", help="run only these query ids")
    p.add_argument("--show", type=int, default=0,
                   help="print this many example hits per query")
    p.set_defaults(func=cmd_queries)

    p = sub.add_parser("validate", help="verify the environment end to end")
    p.add_argument("--skip-kibana", action="store_true")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("reset", help="delete the soc-events-* indices")
    p.add_argument("--yes", action="store_true", help="confirm deletion")
    p.set_defaults(func=cmd_reset)

    p = sub.add_parser("apikey", help="mint a read-only API key for the backend")
    p.add_argument("--name", default="soc-tool-backend")
    p.add_argument("--expiration", default="90d")
    p.set_defaults(func=cmd_apikey)

    args = parser.parse_args(argv)
    for attr, default in (("datasets", None), ("skip_kibana", False),
                          ("yes", False), ("id", None), ("show", 0)):
        if not hasattr(args, attr):
            setattr(args, attr, default)

    settings = Settings()
    try:
        return args.func(settings, args)
    except ElasticError as exc:
        die(f"Elasticsearch request failed: {exc}")
    except KeyboardInterrupt:
        die("interrupted", 130)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
