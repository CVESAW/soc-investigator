"""
Splunk adapter.

Targets the Splunk REST API with SPL generated from the shared predicates and
Common Information Model (CIM) field names. Uses a oneshot search job so a
bounded hunt returns synchronously.

UNVERIFIED against a live Splunk instance. CIM field coverage assumes the
relevant data models (Authentication, Endpoint, Network_*) are installed and
accelerated; validate the field map before production use.
"""

from __future__ import annotations

import urllib.parse
from datetime import datetime, timezone

from ...config import settings
from ...schemas.canonical import CanonicalEvent, NetworkInfo
from ...schemas.intents import QueryIntent, TranslatedQuery
from ..normalizer import build_activity_line
from ..predicates import predicate_for, supported_intents
from . import _http
from .base import (AdapterError, AdapterExecutionResult, AdapterResultRecord,
                   QueryAdapter, register_platform)
from .compilers import to_spl

# canonical field -> Splunk CIM field
_FIELDS = {
    "host": "host", "user": "user",
    "source_ip": "src_ip", "dest_ip": "dest_ip", "dest_port": "dest_port",
    "process": "process_name", "command_line": "process",
    "process_entity_id": "process_guid", "parent_entity_id": "parent_process_guid",
    "file_name": "file_name", "file_path": "file_path", "file_hash": "file_hash",
    "domain": "query", "event_category": "tag", "event_outcome": "action",
}
_VALUES = {
    "event_category": {"authentication": "authentication", "process": "process",
                       "network": "network", "file": "endpoint",
                       "registry": "registry"},
    "event_outcome": {"success": "success", "failure": "failure"},
}


class SplunkAdapter(QueryAdapter):
    platform = "splunk"
    display_name = "Splunk"
    verified = False

    def __init__(self, config=None, secret=None):
        super().__init__(config, secret)
        self.base_url = (self.config.get("url") or "https://localhost:8089").rstrip("/")
        self.index = self.config.get("index") or "main"
        self._ssl = _http.make_ssl_context(self.config.get("verify_tls", True))
        token = self.secret.get("token")
        if token:
            self._auth = f"Bearer {token}"
        else:
            import base64
            u, p = self.secret.get("username", ""), self.secret.get("password", "")
            self._auth = "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()

    @property
    def supported_intents(self):
        return supported_intents(_FIELDS.keys())

    def translate(self, intent: QueryIntent) -> TranslatedQuery:
        pred = predicate_for(intent.intent_key, dict(intent.params))
        if pred is None:
            raise AdapterError(f"Splunk does not support intent '{intent.intent_key}'.")
        frag = to_spl(pred, _FIELDS, _VALUES)
        limit = min(intent.limit, settings.max_results_per_execution)
        spl = (f'search index={self.index} {frag} '
               f'earliest={int(intent.time_range.gte.timestamp())} '
               f'latest={int(intent.time_range.lte.timestamp())} | head {limit}')
        return TranslatedQuery(data_source=self.platform,
                               query_language="SPL", index=self.index,
                               body={"search": spl})

    def execute(self, translated, *, max_results, anchor=None):
        form = urllib.parse.urlencode({
            "search": translated.body["search"],
            "exec_mode": "oneshot", "output_mode": "json",
            "count": max_results})
        resp = _http.request(
            "POST", self.base_url + "/services/search/jobs",
            headers={"Authorization": self._auth}, body=form, form=True,
            ssl_ctx=self._ssl, timeout=settings.query_timeout_seconds + 20)
        rows = resp.get("results", []) if isinstance(resp, dict) else []
        records = []
        for r in rows[:max_results]:
            ev = _normalize(r)
            records.append(AdapterResultRecord(
                source_ref=r.get("_bkt"), raw_content=r.get("_raw") or "", event=ev))
        return AdapterExecutionResult(records=records, total_hits=len(records),
                                      total_is_exact=len(records) < max_results,
                                      took_ms=0)

    def health(self):
        try:
            _http.request("GET",
                          self.base_url + "/services/server/info?output_mode=json",
                          headers={"Authorization": self._auth},
                          ssl_ctx=self._ssl, timeout=10)
            return {"ok": True, "detail": "REST API reachable"}
        except AdapterError as exc:
            return {"ok": False, "detail": str(exc)}


register_platform(SplunkAdapter)


def _normalize(r: dict) -> CanonicalEvent:
    import json as _json
    ts = r.get("_time")
    try:
        when = datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else None
    except ValueError:
        when = None
    ev = CanonicalEvent(
        timestamp=when or datetime.now(timezone.utc),
        timestamp_inferred=when is None,
        host=r.get("host") or r.get("dest"),
        user=(r.get("user") or "").lower() or None,
        process=r.get("process_name"),
        process_command_line=r.get("process"),
        source_ip=r.get("src_ip") or r.get("src"),
        destination_ip=r.get("dest_ip"),
        destination_port=_int(r.get("dest_port")),
        file_name=r.get("file_name"), file_path=r.get("file_path"),
        event_action=r.get("action"),
        source_system="splunk",
        raw_content=r.get("_raw") or _json.dumps(r, ensure_ascii=False),
        raw_content_format="json",
    )
    if r.get("query"):
        ev.network = NetworkInfo(dns_question=str(r["query"]).lower())
    ev.activity = build_activity_line(ev)
    return ev


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
