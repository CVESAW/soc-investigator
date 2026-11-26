"""
Wazuh adapter.

Wazuh's data lives in the Wazuh Indexer (an OpenSearch fork), so the transport
and query DSL mirror Elastic -- the difference is the field schema (Wazuh's
Windows decoders emit `data.win.eventdata.*`, `agent.*`) and therefore the field
map and normalizer.

UNVERIFIED against a live Wazuh instance: the field map targets documented
Wazuh 4.x Windows fields but should be validated before production use. Coverage
is intentionally the subset of intents expressible with the fields below;
category/action/outcome-driven intents need a value-mapping pass against a real
deployment.
"""

from __future__ import annotations

import json
import time
import urllib.parse
from datetime import datetime, timezone

from ...config import settings
from ...schemas.canonical import CanonicalEvent, FileHashes, NetworkInfo
from ...schemas.intents import QueryIntent, TranslatedQuery
from ..normalizer import build_activity_line
from ..predicates import predicate_for, supported_intents
from . import _http
from .base import (AdapterError, AdapterExecutionResult, AdapterResultRecord,
                   QueryAdapter, register_platform)
from .compilers import to_es_dsl

# canonical field -> Wazuh indexer field
_FIELDS = {
    "host": "agent.name",
    "user": "data.win.eventdata.targetUserName",
    "source_ip": "data.win.eventdata.ipAddress",
    "dest_ip": "data.win.eventdata.destinationIp",
    "dest_port": "data.win.eventdata.destinationPort",
    "process": "data.win.eventdata.image",
    "process_entity_id": "data.win.eventdata.processGuid",
    "parent_entity_id": "data.win.eventdata.parentProcessGuid",
    "file_name": "data.win.eventdata.targetFilename",
    "file_path": "data.win.eventdata.targetFilename",
    "file_hash": "data.win.eventdata.hashes",
    "domain": "data.win.eventdata.queryName",
    "target_process": "data.win.eventdata.targetImage",
    "command_line": "data.win.eventdata.commandLine",
    "script_text": "data.win.eventdata.scriptBlockText",
}
_VALUES: dict = {}


def _iso(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@register_platform
class WazuhAdapter(QueryAdapter):
    platform = "wazuh"
    display_name = "Wazuh"
    verified = False

    def __init__(self, config=None, secret=None):
        super().__init__(config, secret)
        self.base_url = (self.config.get("url") or "https://localhost:9200").rstrip("/")
        self.index = self.config.get("index_pattern") or "wazuh-alerts-*"
        self._ssl = _http.make_ssl_context(self.config.get("verify_tls", True))
        user = self.secret.get("username", "")
        pw = self.secret.get("password", "")
        import base64
        self._auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

    @property
    def supported_intents(self):
        return supported_intents(_FIELDS.keys())

    def translate(self, intent: QueryIntent) -> TranslatedQuery:
        pred = predicate_for(intent.intent_key, dict(intent.params))
        if pred is None:
            raise AdapterError(f"Wazuh does not support intent '{intent.intent_key}'.")
        body = {
            "size": min(intent.limit, settings.max_results_per_execution),
            "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": _iso(intent.time_range.gte),
                                          "lte": _iso(intent.time_range.lte)}}},
                to_es_dsl(pred, _FIELDS, _VALUES),
            ]}},
        }
        return TranslatedQuery(data_source=self.platform,
                               query_language="Wazuh Indexer Query DSL",
                               index=self.index, body=body)

    def execute(self, translated, *, max_results, anchor=None):
        started = time.time()
        body = json.loads(json.dumps(translated.body))
        body["size"] = min(500, max_results)
        records, total, exact, after = [], 0, True, None
        path = f"/{urllib.parse.quote(translated.index, safe='*,-_')}/_search"
        while len(records) < max_results:
            if after:
                body["search_after"] = after
            resp = _http.request("POST", self.base_url + path,
                                 headers={"Authorization": self._auth},
                                 body=body, ssl_ctx=self._ssl,
                                 timeout=settings.query_timeout_seconds + 10)
            total = int(resp.get("hits", {}).get("total", {}).get("value", 0))
            hits = resp.get("hits", {}).get("hits", [])
            if not hits:
                break
            for hit in hits:
                if len(records) >= max_results:
                    break
                ev = _normalize(hit)
                records.append(AdapterResultRecord(
                    source_ref=f"{hit.get('_index','')}/{hit.get('_id','')}",
                    raw_content=ev.raw_content, event=ev))
            if len(hits) < body["size"]:
                break
            after = hits[-1].get("sort")
            if not after:
                break
        return AdapterExecutionResult(records=records, total_hits=total,
                                      total_is_exact=exact,
                                      took_ms=int((time.time() - started) * 1000))

    def health(self):
        try:
            resp = _http.request("GET", self.base_url + "/_cluster/health",
                                 headers={"Authorization": self._auth},
                                 ssl_ctx=self._ssl, timeout=10)
            status = resp.get("status") if isinstance(resp, dict) else None
            return {"ok": status in ("green", "yellow"),
                    "detail": f"indexer status {status}"}
        except AdapterError as exc:
            return {"ok": False, "detail": str(exc)}


def _dig(doc: dict, dotted: str):
    node = doc
    for part in dotted.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node if node not in ("", "-") else None


def _normalize(hit: dict) -> CanonicalEvent:
    src = hit.get("_source", {})
    raw = json.dumps(src, ensure_ascii=False)
    ts = _dig(src, "@timestamp")
    try:
        when = datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else None
    except ValueError:
        when = None
    inferred = when is None
    ed = src.get("data", {}).get("win", {}).get("eventdata", {}) if isinstance(
        src.get("data"), dict) else {}
    image = ed.get("image")
    ev = CanonicalEvent(
        timestamp=when or datetime.now(timezone.utc),
        timestamp_inferred=inferred,
        host=_dig(src, "agent.name"),
        user=(ed.get("targetUserName") or ed.get("subjectUserName") or "").lower() or None,
        process=(image.split("\\")[-1] if image else None),
        process_executable=image,
        process_command_line=ed.get("commandLine"),
        process_entity_id=ed.get("processGuid"),
        parent_process=(ed.get("parentImage", "").split("\\")[-1] or None) if ed.get("parentImage") else None,
        source_ip=ed.get("ipAddress") or ed.get("sourceIp"),
        destination_ip=ed.get("destinationIp"),
        destination_port=_int(ed.get("destinationPort")),
        file_name=(ed.get("targetFilename", "").split("\\")[-1] or None) if ed.get("targetFilename") else None,
        file_path=ed.get("targetFilename"),
        source_system="wazuh",
        raw_content=raw, raw_content_format="json",
    )
    if ed.get("queryName"):
        ev.network = NetworkInfo(dns_question=str(ed["queryName"]).lower())
    ev.activity = build_activity_line(ev)
    return ev


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
