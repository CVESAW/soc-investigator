"""
SentinelOne adapter.

Runs Deep Visibility hunts via the SentinelOne REST API: init a query, poll for
completion, then fetch events. The Deep Visibility query is generated from the
shared predicates and SentinelOne's DV field names.

UNVERIFIED against a live SentinelOne console. DV field names and the query
dialect have evolved across versions; validate before production use. (Only the
Deep Visibility dialect is implemented; PowerQuery is intentionally not exposed.)
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from ...config import settings
from ...schemas.canonical import CanonicalEvent, NetworkInfo
from ...schemas.intents import QueryIntent, TranslatedQuery
from ..normalizer import build_activity_line
from ..predicates import predicate_for, supported_intents
from . import _http
from .base import (AdapterError, AdapterExecutionResult, AdapterResultRecord,
                   QueryAdapter, register_platform)
from .compilers import to_dv

# canonical field -> Deep Visibility field
_FIELDS = {
    "host": "EndpointName", "user": "UserName",
    "source_ip": "SrcIP", "dest_ip": "DstIP", "dest_port": "DstPort",
    "process": "ProcessName", "command_line": "SrcProcCmdLine",
    "process_entity_id": "SrcProcUid", "parent_entity_id": "SrcProcParentUid",
    "file_path": "FileFullName", "file_hash": "FileSHA256",
    "domain": "DnsRequest", "target_process": "TgtProcName",
    "event_action": "EventType",
}
_VALUES = {
    "event_action": {
        "process-created": "Process Creation",
        "network-connection": "IP Connect",
        "dns-query": "DNS Resolved",
        "file-created": "File Creation",
        "pipe-created": "Named Pipe Creation",
        "pipe-connected": "Named Pipe Connection",
    },
}


class SentinelOneAdapter(QueryAdapter):
    platform = "sentinelone"
    display_name = "SentinelOne"
    verified = False

    def __init__(self, config=None, secret=None):
        super().__init__(config, secret)
        self.base_url = (self.config.get("url") or "https://usea1.sentinelone.net").rstrip("/")
        self.site_ids = self.config.get("site_ids") or ""
        self._ssl = _http.make_ssl_context(self.config.get("verify_tls", True))
        self._auth = f"ApiToken {self.secret.get('api_token', '')}"

    @property
    def supported_intents(self):
        return supported_intents(_FIELDS.keys())

    def translate(self, intent: QueryIntent) -> TranslatedQuery:
        pred = predicate_for(intent.intent_key, dict(intent.params))
        if pred is None:
            raise AdapterError(
                f"SentinelOne does not support intent '{intent.intent_key}'.")
        return TranslatedQuery(data_source=self.platform,
                               query_language="Deep Visibility",
                               index="deep-visibility",
                               body={"query": to_dv(pred, _FIELDS, _VALUES),
                                     "fromDate": intent.time_range.gte.isoformat(),
                                     "toDate": intent.time_range.lte.isoformat()})

    def _api(self, method, path, body=None):
        return _http.request(method, self.base_url + path,
                             headers={"Authorization": self._auth}, body=body,
                             ssl_ctx=self._ssl,
                             timeout=settings.query_timeout_seconds + 20)

    def execute(self, translated, *, max_results, anchor=None):
        started = time.time()
        b = translated.body
        init = {"query": b["query"], "fromDate": b["fromDate"], "toDate": b["toDate"],
                "limit": max_results}
        if self.site_ids:
            init["siteIds"] = [s.strip() for s in self.site_ids.split(",") if s.strip()]
        resp = self._api("POST", "/web/api/v2.1/dv/init-query", {"data": init})
        query_id = (resp.get("data") or {}).get("queryId") if isinstance(resp, dict) else None
        if not query_id:
            raise AdapterError("SentinelOne init-query returned no queryId.")
        # poll for completion (bounded)
        deadline = time.time() + settings.query_timeout_seconds
        while time.time() < deadline:
            st = self._api("GET", f"/web/api/v2.1/dv/query-status?queryId={query_id}")
            state = ((st.get("data") or {}).get("responseState")
                     if isinstance(st, dict) else None)
            if state in ("FINISHED", "COMPLETED"):
                break
            if state in ("FAILED", "CANCELED"):
                raise AdapterError(f"SentinelOne query {state.lower()}.")
            time.sleep(1.5)
        ev_resp = self._api("GET",
                            f"/web/api/v2.1/dv/events?queryId={query_id}&limit={max_results}")
        rows = ev_resp.get("data", []) if isinstance(ev_resp, dict) else []
        records = []
        for r in rows[:max_results]:
            ev = _normalize(r)
            records.append(AdapterResultRecord(
                source_ref=r.get("id"), raw_content=_dumps(r), event=ev))
        return AdapterExecutionResult(records=records, total_hits=len(records),
                                      total_is_exact=len(records) < max_results,
                                      took_ms=int((time.time() - started) * 1000))

    def health(self):
        try:
            self._api("GET", "/web/api/v2.1/system/status")
            return {"ok": True, "detail": "console reachable"}
        except AdapterError as exc:
            return {"ok": False, "detail": str(exc)}


register_platform(SentinelOneAdapter)


def _normalize(r: dict) -> CanonicalEvent:
    ts = r.get("createdAt") or r.get("processStartTime")
    when = None
    if ts:
        try:
            when = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError:
            when = None
    ev = CanonicalEvent(
        timestamp=when or datetime.now(timezone.utc),
        timestamp_inferred=when is None,
        host=r.get("endpointName") or r.get("agentName"),
        user=(r.get("userName") or "").lower() or None,
        process=r.get("processName") or r.get("srcProcName"),
        process_command_line=r.get("srcProcCmdLine") or r.get("processCmd"),
        process_entity_id=r.get("srcProcUid"),
        source_ip=r.get("srcIp"), destination_ip=r.get("dstIp"),
        destination_port=_int(r.get("dstPort")),
        file_path=r.get("fileFullName"),
        event_action=r.get("eventType"),
        source_system="sentinelone",
        raw_content=_dumps(r), raw_content_format="json",
    )
    if r.get("dnsRequest"):
        ev.network = NetworkInfo(dns_question=str(r["dnsRequest"]).lower())
    ev.activity = build_activity_line(ev)
    return ev


def _dumps(r):
    import json
    try:
        return json.dumps(r, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(r)


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
