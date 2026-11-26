"""
Elastic query adapter (Part 12 / 13).

The ONLY module that knows Elasticsearch Query DSL. Translates logical intents
into bounded DSL, executes them over HTTP with the backend-held credential, and
normalizes ECS hits into canonical events.

Execution bounds applied to every query (they cannot be omitted):
  * a mandatory @timestamp range (from the intent's time window)
  * size capped at max_results, paged via search_after with a tiebreaker
  * timeout + track_total_hits ceiling
  * event.original excluded from the search _source? -- NO: we need it as the
    verbatim raw content for provenance, so it is fetched and stored per record.
"""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from ...config import settings
from ...schemas.intents import QueryIntent, TranslatedQuery
from ..normalizer import normalize_es_hit
from .base import (AdapterError, AdapterExecutionResult, AdapterResultRecord,
                   QueryAdapter, register_platform)


def _iso(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _prefer_ipv4(url: str) -> str:
    """'localhost' resolves to ::1 first on Windows; Elasticsearch in Docker
    listens on IPv4 only, so every request paid a ~2s IPv6 connect timeout
    before falling back. Talk to 127.0.0.1 directly."""
    parts = urllib.parse.urlsplit(url)
    if parts.hostname == "localhost":
        netloc = parts.netloc.replace("localhost", "127.0.0.1", 1)
        return urllib.parse.urlunsplit(parts._replace(netloc=netloc))
    return url


# Facet fields: contract key -> ECS field. Counted by the SIEM over ALL hits,
# so the analyst sees the true distribution even when rows are truncated.
_FACET_FIELDS = {
    "host": "host.name", "user": "user.name", "process": "process.name",
    "parent_process": "process.parent.name", "event_action": "event.action",
    "destination_ip": "destination.ip", "source_ip": "source.ip",
    "dns_question": "dns.question.name", "registry_path": "registry.path",
}
_FACET_SIZE = 10


def _facets(aggs: dict | None) -> dict | None:
    if not aggs:
        return None
    out = {}
    for key, agg in aggs.items():
        buckets = (agg or {}).get("buckets") or []
        out[key] = [{"value": str(b.get("key_as_string", b.get("key"))),
                     "count": int(b.get("doc_count", 0))} for b in buckets]
    return out


@register_platform
class ElasticAdapter(QueryAdapter):
    platform = "elastic"
    display_name = "Elasticsearch"
    verified = True

    def __init__(self, config: dict | None = None, secret: dict | None = None):
        super().__init__(config, secret)
        c, s = self.config, self.secret
        self.base_url = _prefer_ipv4(
            (c.get("url") or settings.elastic_url).rstrip("/"))
        self.index = c.get("index_pattern") or settings.elastic_index_pattern
        api_key = s.get("api_key") or settings.elastic_api_key
        if api_key:
            self._auth_header = f"ApiKey {api_key}"
        else:
            user = s.get("username") or settings.elastic_username
            pw = s.get("password") or settings.elastic_password
            token = base64.b64encode(f"{user}:{pw}".encode()).decode()
            self._auth_header = f"Basic {token}"
        verify = c.get("verify_tls", settings.elastic_verify_tls)
        self._ssl_ctx = ssl.create_default_context()
        if not verify:
            self._ssl_ctx.check_hostname = False
            self._ssl_ctx.verify_mode = ssl.CERT_NONE

    @property
    def supported_intents(self) -> frozenset[str]:
        return SUPPORTED_INTENTS

    # ------------------------------------------------------------------
    # translation: intent -> DSL
    # ------------------------------------------------------------------

    def translate(self, intent: QueryIntent) -> TranslatedQuery:
        builder = _INTENT_BUILDERS.get(intent.intent_key)
        if builder is None:
            raise AdapterError(
                f"The Elastic adapter does not support intent "
                f"'{intent.intent_key}'.")
        clause = builder(dict(intent.params))
        if clause is None:
            raise AdapterError(
                f"Intent '{intent.intent_key}' is missing required parameters: "
                f"{intent.params}")

        body = {
            "size": min(intent.limit, settings.max_results_per_execution),
            "timeout": f"{settings.query_timeout_seconds}s",
            "track_total_hits": settings.track_total_hits,
            "sort": [{"@timestamp": "asc"}, {"event.id": "asc"}],
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {
                            "gte": _iso(intent.time_range.gte),
                            "lte": _iso(intent.time_range.lte),
                        }}},
                        *clause.get("filter", []),
                    ],
                    **({"must_not": clause["must_not"]}
                       if clause.get("must_not") else {}),
                    **({"should": clause["should"],
                        "minimum_should_match": 1}
                       if clause.get("should") else {}),
                }
            },
        }
        return TranslatedQuery(
            data_source=self.platform,
            query_language="Elasticsearch Query DSL",
            index=self.index,
            body=body,
        )

    # ------------------------------------------------------------------
    # execution
    # ------------------------------------------------------------------

    def execute(self, translated: TranslatedQuery, *, max_results: int,
                anchor=None) -> AdapterExecutionResult:
        """Run the query, bounded. When there are more hits than can be
        stored and an anchor time is given, the stored rows are the ones
        NEAREST the anchor (half before, half after) instead of the oldest --
        otherwise on a busy host the event being investigated is never
        fetched. Facet counts over all hits come back with the first page."""
        started = time.time()
        state = {"partial": False, "warnings": [], "total": 0, "exact": True}

        base = json.loads(json.dumps(translated.body))   # defensive copy
        base["size"] = min(500, max_results)    # first page doubles as page 1
        first_body = dict(base)
        first_body["aggs"] = {k: {"terms": {"field": f, "size": _FACET_SIZE}}
                              for k, f in _FACET_FIELDS.items()}
        try:
            first = self._page(translated.index, first_body, state, record_total=True)
        except AdapterError:
            # an index without one of the facet fields mapped as keyword
            first = self._page(translated.index, base, state, record_total=True)
        facets = _facets(first.get("aggregations"))

        if anchor is not None and state["total"] > max_results:
            records = self._anchored(translated.index, base, anchor,
                                     max_results, state)
            strategy = "anchored"
        else:
            records = self._collect(translated.index, base, "asc", max_results,
                                    state, first_resp=first)
            strategy = "oldest-first" if state["total"] > max_results else "all"

        took_ms = int((time.time() - started) * 1000)
        return AdapterExecutionResult(
            records=records,
            total_hits=state["total"],
            total_is_exact=state["exact"],
            took_ms=took_ms,
            partial=state["partial"],
            warnings=state["warnings"],
            facets=facets,
            strategy=strategy,
        )

    def _page(self, index: str, body: dict, state: dict, *,
              record_total: bool = False) -> dict:
        resp = self._request(
            "POST", f"/{urllib.parse.quote(index, safe='*,-_')}/_search", body)
        if resp.get("timed_out"):
            state["partial"] = True
            state["warnings"].append("Query timed out on the backend; results "
                                     "are partial.")
        shards = resp.get("_shards", {})
        if shards.get("failed"):
            state["partial"] = True
            state["warnings"].append(f"{shards['failed']} shard(s) failed; "
                                     f"results are partial.")
        if record_total:
            total = resp.get("hits", {}).get("total", {})
            state["total"] = int(total.get("value", 0))
            state["exact"] = total.get("relation", "eq") == "eq"
        return resp

    def _collect(self, index: str, base: dict, direction: str, limit: int,
                 state: dict, *, extra_filter: dict | None = None,
                 first_resp: dict | None = None) -> list[AdapterResultRecord]:
        """Page through hits in one sort direction until `limit` records."""
        records: list[AdapterResultRecord] = []
        if limit <= 0:
            return records
        page_size = min(500, limit)
        body = json.loads(json.dumps(base))
        body["size"] = page_size
        body["sort"] = [{"@timestamp": direction}, {"event.id": direction}]
        if extra_filter:
            body["query"]["bool"]["filter"].append(extra_filter)
        resp = first_resp if (first_resp is not None and direction == "asc"
                              and not extra_filter
                              and base.get("size") == page_size) else None
        search_after = None
        while len(records) < limit:
            if resp is None:
                if search_after is not None:
                    body["search_after"] = search_after
                resp = self._page(index, body, state)
            hits = resp.get("hits", {}).get("hits", [])
            if not hits:
                break
            for hit in hits:
                if len(records) >= limit:
                    break
                event = normalize_es_hit(hit)
                records.append(AdapterResultRecord(
                    source_ref=f"{hit.get('_index', '')}/{hit.get('_id', '')}",
                    raw_content=event.raw_content,
                    event=event,
                ))
            if len(hits) < page_size:
                break
            search_after = hits[-1].get("sort")
            resp = None
            if search_after is None:
                break
        return records

    def _anchored(self, index: str, base: dict, anchor, limit: int,
                  state: dict) -> list[AdapterResultRecord]:
        at = _iso(anchor)
        half = limit // 2
        before = self._collect(index, base, "desc", half, state,
                               extra_filter={"range": {"@timestamp": {"lte": at}}})
        after = self._collect(index, base, "asc", limit - len(before), state,
                              extra_filter={"range": {"@timestamp": {"gt": at}}})
        if len(before) + len(after) < limit and len(before) == half:
            # little after the anchor: spend the rest of the budget before it
            before = self._collect(index, base, "desc", limit - len(after), state,
                                   extra_filter={"range": {"@timestamp": {"lte": at}}})
        return list(reversed(before)) + after

    def health(self) -> dict:
        try:
            resp = self._request("GET", "/_cluster/health")
            return {"ok": resp.get("status") in ("green", "yellow"),
                    "detail": f"cluster status {resp.get('status')}"}
        except AdapterError as exc:
            return {"ok": False, "detail": str(exc)}

    # ------------------------------------------------------------------

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": self._auth_header,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method=method,
        )
        try:
            with urllib.request.urlopen(
                    req, timeout=settings.query_timeout_seconds + 10,
                    context=self._ssl_ctx) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            if exc.code == 401:
                raise AdapterError(
                    "Elasticsearch rejected the backend credentials (401). "
                    "Check ELASTIC_USERNAME/ELASTIC_PASSWORD or "
                    "ELASTIC_API_KEY.") from None
            if exc.code == 403:
                raise AdapterError(
                    "The backend credential lacks permission for this query "
                    "(403).") from None
            raise AdapterError(
                f"Elasticsearch returned HTTP {exc.code}: {detail}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AdapterError(
                f"Cannot reach Elasticsearch at {self.base_url}: {exc}"
            ) from None


# ---------------------------------------------------------------------------
# intent -> bool-clause builders
# Each returns {"filter": [...], "must_not": [...], "should": [...]} or None
# when required params are missing.
# ---------------------------------------------------------------------------

_PRIVATE_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                   "127.0.0.0/8", "::1", "fe80::/10", "169.254.0.0/16"]

_PS_DATASETS = ["windows.powershell", "windows.powershell_operational"]


def _auth_logins_by_user(p):
    if not p.get("user"):
        return None
    return {"filter": [
        {"term": {"event.category": "authentication"}},
        {"term": {"related.user": p["user"]}},
    ]}


def _auth_failed_logins_user(p):
    if not p.get("user"):
        return None
    return {"filter": [
        {"term": {"event.category": "authentication"}},
        {"term": {"related.user": p["user"]}},
        {"term": {"event.outcome": "failure"}},
    ]}


def _auth_logins_from_source_ip(p):
    if not p.get("ip"):
        return None
    return {"filter": [
        {"term": {"event.category": "authentication"}},
        {"term": {"source.ip": p["ip"]}},
    ]}


def _auth_session_activity(p):
    if not p.get("user"):
        return None
    return {"filter": [{"term": {"related.user": p["user"]}}]}


def _auth_similar_pattern_other_users(p):
    return {"filter": [
        {"term": {"event.category": "authentication"}},
        {"term": {"event.outcome": "failure"}},
        {"exists": {"field": "source.ip"}},
    ], "must_not": [{"term": {"source.ip": r}} for r in _PRIVATE_RANGES]}


def _host_activity_window(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}]}


def _ps_by_user(p):
    if not p.get("user"):
        return None
    return {"filter": [{"term": {"related.user": p["user"]}}],
            "should": [
                {"terms": {"event.dataset": _PS_DATASETS}},
                {"term": {"process.name": "powershell.exe"}},
            ]}


def _ps_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}],
            "should": [
                {"terms": {"event.dataset": _PS_DATASETS}},
                {"term": {"process.name": "powershell.exe"}},
            ]}


def _children_of_process(p):
    if p.get("entity_id"):
        return {"filter": [
            {"term": {"event.category": "process"}},
            {"term": {"event.type": "start"}},
            {"term": {"process.parent.entity_id": p["entity_id"]}},
        ]}
    if p.get("process"):
        return {"filter": [
            {"term": {"event.category": "process"}},
            {"term": {"event.type": "start"}},
            {"term": {"process.parent.name": p["process"]}},
        ]}
    return None


def _parent_tree(p):
    ids = [v for v in (p.get("entity_id"), p.get("parent_entity_id")) if v]
    if not ids:
        return None
    should = []
    for pid in ids:
        should.append({"term": {"process.entity_id": pid}})
        should.append({"term": {"process.parent.entity_id": pid}})
    return {"filter": [], "should": should}


def _same_executable(p):
    if not p.get("process"):
        return None
    return {"filter": [
        {"term": {"event.category": "process"}},
        {"term": {"event.type": "start"}},
        {"term": {"process.name": p["process"]}},
    ]}


def _same_hash(p):
    if not p.get("hash"):
        return None
    return {"filter": [{"term": {"related.hash": str(p["hash"]).lower()}}]}


def _same_command_line_pattern(p):
    if not p.get("pattern"):
        return None
    pattern = f"*{str(p['pattern']).lower()}*"
    return {"filter": [], "should": [
        {"wildcard": {"process.command_line": {
            "value": pattern, "case_insensitive": True}}},
        {"wildcard": {"powershell.file.script_block_text": {
            "value": pattern, "case_insensitive": True}}},
    ]}


def _network_by_process(p):
    clause = {"filter": [{"term": {"event.category": "network"}}]}
    if p.get("entity_id"):
        clause["filter"].append({"term": {"process.entity_id": p["entity_id"]}})
        return clause
    if p.get("process"):
        clause["filter"].append({"term": {"process.name": p["process"]}})
        return clause
    return None


def _executions_by_user(p):
    if not p.get("user"):
        return None
    return {"filter": [
        {"term": {"event.category": "process"}},
        {"term": {"event.type": "start"}},
        {"term": {"related.user": p["user"]}},
    ]}


def _events_involving_ip(p):
    if not p.get("ip"):
        return None
    return {"filter": [{"term": {"related.ip": p["ip"]}}]}


def _dns_lookups_domain(p):
    if not p.get("domain"):
        return None
    return {"filter": [{"term": {"dns.question.name": p["domain"]}}]}


# ---- lateral movement & credential access (Wave 1) ----
# The transform normalizes Windows telemetry into an activity taxonomy on
# event.action / winlog.logon.type; builders target those normalized values.

_SHARE_ACCESS_ACTIONS = ["network-share-accessed", "network-share-object-checked"]
_INJECTION_ACTIONS = ["create-remote-thread", "process-accessed"]
_IPC_ACTIONS = ["pipe-created", "pipe-connected"]
_REMOTE_MGMT_PORTS = [135, 445, 5985, 5986]
_REMOTE_TERMINAL_PORT = 3389


def _accounts_authenticated_to_host(p):
    if not p.get("host"):
        return None
    return {"filter": [
        {"term": {"event.category": "authentication"}},
        {"term": {"host.name": p["host"]}},
    ]}


def _remote_terminal_sessions(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}],
            "should": [
                {"term": {"winlog.logon.type": "RemoteInteractive"}},
                {"bool": {"filter": [
                    {"term": {"event.category": "network"}},
                    {"term": {"destination.port": _REMOTE_TERMINAL_PORT}},
                ]}},
            ]}


def _remote_admin_activity(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}],
            "should": [
                {"terms": {"event.action": _SHARE_ACCESS_ACTIONS}},
                {"bool": {"filter": [
                    {"term": {"event.category": "network"}},
                    {"terms": {"destination.port": _REMOTE_MGMT_PORTS}},
                ]}},
            ]}


def _shared_resources_by_user(p):
    if not p.get("user"):
        return None
    return {"filter": [
        {"terms": {"event.action": _SHARE_ACCESS_ACTIONS}},
        {"term": {"related.user": p["user"]}},
    ]}


def _ipc_channels(p):
    if not p.get("host"):
        return None
    return {"filter": [
        {"term": {"host.name": p["host"]}},
        {"terms": {"event.action": _IPC_ACTIONS}},
    ]}


def _credential_store_access(p):
    if not p.get("host"):
        return None
    return {"filter": [
        {"term": {"host.name": p["host"]}},
        {"terms": {"event.action": _INJECTION_ACTIONS}},
        {"wildcard": {"winlog.event_data.TargetImage": {
            "value": "*lsass.exe", "case_insensitive": True}}},
    ]}


def _code_injection_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [
        {"term": {"host.name": p["host"]}},
        {"terms": {"event.action": _INJECTION_ACTIONS}},
    ]}


def _injection_by_process(p):
    clause = {"filter": [{"terms": {"event.action": _INJECTION_ACTIONS}}]}
    if p.get("entity_id"):
        clause["filter"].append({"term": {"process.entity_id": p["entity_id"]}})
        return clause
    if p.get("process"):
        clause["filter"].append({"term": {"process.name": p["process"]}})
        return clause
    return None


# File-creation signal across ECS variants: event.type "creation" (ECS) or an
# action string containing "creat" (e.g. Sysmon 11 "File created (rule: FileCreate)").
_FILE_CREATED_SHOULD = [
    {"term": {"event.type": "creation"}},
    {"wildcard": {"event.action": {"value": "*creat*", "case_insensitive": True}}},
]


def _file_created_by_process(p):
    base = [{"term": {"event.category": "file"}}]
    if p.get("entity_id"):
        base.append({"term": {"process.entity_id": p["entity_id"]}})
    elif p.get("process"):
        base.append({"term": {"process.name": p["process"]}})
    else:
        return None
    return {"filter": base, "should": _FILE_CREATED_SHOULD}


def _file_created_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [
        {"term": {"event.category": "file"}},
        {"term": {"host.name": p["host"]}},
    ], "should": _FILE_CREATED_SHOULD}


def _file_created_by_user(p):
    if not p.get("user"):
        return None
    return {"filter": [
        {"term": {"event.category": "file"}},
        {"term": {"related.user": p["user"]}},
    ], "should": _FILE_CREATED_SHOULD}


# ---- session linkage + persistence ----

def _session_by_logon_id(p):
    if not (p.get("host") and p.get("logon_id")):
        return None
    return {"filter": [
        {"term": {"host.name": p["host"]}},
        {"term": {"winlog.logon.id": str(p["logon_id"]).lower()}},
    ]}


def _ci(field: str, pattern: str) -> dict:
    """Case-insensitive wildcard. Backslash is the wildcard escape character,
    so literal path separators in the pattern are doubled here."""
    return {"wildcard": {field: {"value": pattern.replace("\\", "\\\\"),
                                 "case_insensitive": True}}}


def _services_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}],
            "should": [
                {"term": {"event.action": "service-installed"}},
                {"bool": {"filter": [
                    {"term": {"event.dataset": "windows.system"}},
                    {"term": {"event.code": "7045"}}]}},
                _ci("registry.path", "*\\services\\*\\imagepath"),
                {"term": {"process.name": "sc.exe"}},
            ]}


def _scheduled_tasks_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}],
            "should": [
                {"terms": {"event.action": ["scheduled-task-created",
                                            "scheduled-task-updated"]}},
                {"term": {"process.name": "schtasks.exe"}},
                _ci("file.path", "*\\system32\\tasks\\*"),
                _ci("registry.path", "*\\schedule\\taskcache\\tree\\*"),
            ]}


_AUTORUN_PATTERNS = [
    "*\\currentversion\\run*", "*\\currentversion\\winlogon\\*",
    "*\\image file execution options\\*", "*\\explorer\\shell folders*",
    "*\\currentversion\\policies\\explorer\\run*",
    "*\\environment\\userinitmprlogonscript",
]


def _autorun_registry_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}],
            "should": [_ci("registry.path", pat) for pat in _AUTORUN_PATTERNS] + [
                _ci("file.path", "*\\start menu\\programs\\startup\\*"),
            ],
            "must_not": [{"term": {"event.action": "registry-key-created-or-deleted"}}]}


def _wmi_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}}],
            "should": [
                {"terms": {"event.action": ["wmi-filter-registered",
                                            "wmi-consumer-registered",
                                            "wmi-binding-registered"]}},
                {"bool": {"filter": [
                    {"term": {"event.dataset": "windows.wmi_activity"}},
                    {"terms": {"event.code": ["5860", "5861"]}}]}},
                {"term": {"process.name": "scrcons.exe"}},
            ]}


_ACCOUNT_ACTIONS = ["user-account-created", "user-account-enabled",
                    "password-reset-attempted", "user-added-to-local-group",
                    "user-added-to-global-group"]


def _accounts_created_on_host(p):
    if not p.get("host"):
        return None
    return {"filter": [{"term": {"host.name": p["host"]}},
                       {"terms": {"event.action": _ACCOUNT_ACTIONS}}]}


def _custom_query_string(p):
    """Analyst-authored plaintext query (Lucene query string syntax).
    The mandatory time bound and result caps from translate() still apply."""
    if not str(p.get("query") or "").strip():
        return None
    return {"filter": [{"query_string": {
        "query": str(p["query"]),
        "default_operator": "AND",
        "lenient": True,
    }}]}


_INTENT_BUILDERS = {
    "auth.logins_by_user": _auth_logins_by_user,
    "auth.logins_user_in_commandline": _auth_logins_by_user,
    "auth.accounts_authenticated_to_host": _accounts_authenticated_to_host,
    "access.remote_terminal_sessions": _remote_terminal_sessions,
    "access.shared_resources_by_user": _shared_resources_by_user,
    "lateral.remote_admin_activity": _remote_admin_activity,
    "host.ipc_channels": _ipc_channels,
    "credential.store_access_on_host": _credential_store_access,
    "process.code_injection_on_host": _code_injection_on_host,
    "process.injection_by_process": _injection_by_process,
    "file.created_by_process": _file_created_by_process,
    "file.created_on_host": _file_created_on_host,
    "file.created_by_user": _file_created_by_user,
    "auth.failed_logins_user": _auth_failed_logins_user,
    "auth.logins_from_source_ip": _auth_logins_from_source_ip,
    "auth.session_activity": _auth_session_activity,
    "auth.similar_pattern_other_users": _auth_similar_pattern_other_users,
    "host.activity_window": _host_activity_window,
    "process.powershell_by_user": _ps_by_user,
    "process.powershell_on_host": _ps_on_host,
    "process.children_of_process": _children_of_process,
    "process.parent_tree": _parent_tree,
    "process.same_executable": _same_executable,
    "process.same_hash": _same_hash,
    "process.same_command_line_pattern": _same_command_line_pattern,
    "process.network_by_process": _network_by_process,
    "process.executions_by_user": _executions_by_user,
    "network.events_involving_ip": _events_involving_ip,
    "network.dns_lookups_domain": _dns_lookups_domain,
    "auth.session_by_logon_id": _session_by_logon_id,
    "persistence.services_on_host": _services_on_host,
    "persistence.scheduled_tasks_on_host": _scheduled_tasks_on_host,
    "persistence.autorun_registry_on_host": _autorun_registry_on_host,
    "persistence.wmi_on_host": _wmi_on_host,
    "persistence.accounts_created_on_host": _accounts_created_on_host,
    "custom.query_string": _custom_query_string,
}

SUPPORTED_INTENTS = frozenset(_INTENT_BUILDERS)
