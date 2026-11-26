"""
CrowdStrike Falcon adapter.

Authenticates with OAuth2 client credentials and runs telemetry hunts against
Falcon LogScale (CQL) generated from the shared predicates. Falcon's raw
telemetry uses event_simpleName-style schemas, mapped below.

UNVERIFIED against a live Falcon tenant. The LogScale repository/endpoint and
the event field names vary by tenant configuration; validate before production
use.
"""

from __future__ import annotations

import time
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
from .compilers import to_cql

# canonical field -> Falcon telemetry field
_FIELDS = {
    "host": "ComputerName", "user": "UserName",
    "dest_ip": "RemoteAddressIP4", "dest_port": "RemotePort",
    "source_ip": "LocalAddressIP4",
    "process": "ImageFileName", "command_line": "CommandLine",
    "file_path": "TargetFileName", "domain": "DomainName",
    "event_action": "event_simpleName",
}
_VALUES = {
    "event_action": {
        "process-created": "ProcessRollup2",
        "network-connection": "NetworkConnectIP4",
        "dns-query": "DnsRequest",
        "file-created": "NewExecutableWritten",
        "create-remote-thread": "CreateRemoteThread",
    },
}


class CrowdStrikeAdapter(QueryAdapter):
    platform = "crowdstrike"
    display_name = "CrowdStrike Falcon"
    verified = False

    def __init__(self, config=None, secret=None):
        super().__init__(config, secret)
        self.base_url = (self.config.get("base_url")
                         or "https://api.crowdstrike.com").rstrip("/")
        self.repo = self.config.get("repository") or "all"
        self._ssl = _http.make_ssl_context(self.config.get("verify_tls", True))
        self._token = None

    @property
    def supported_intents(self):
        return supported_intents(_FIELDS.keys())

    def _bearer(self) -> str:
        if self._token:
            return self._token
        form = urllib.parse.urlencode({
            "client_id": self.secret.get("client_id", ""),
            "client_secret": self.secret.get("client_secret", "")})
        resp = _http.request("POST", self.base_url + "/oauth2/token",
                             headers={}, body=form, form=True,
                             ssl_ctx=self._ssl, timeout=15)
        tok = resp.get("access_token") if isinstance(resp, dict) else None
        if not tok:
            raise AdapterError("CrowdStrike OAuth2 returned no access token.")
        self._token = f"Bearer {tok}"
        return self._token

    def translate(self, intent: QueryIntent) -> TranslatedQuery:
        pred = predicate_for(intent.intent_key, dict(intent.params))
        if pred is None:
            raise AdapterError(
                f"CrowdStrike does not support intent '{intent.intent_key}'.")
        cql = to_cql(pred, _FIELDS, _VALUES)
        return TranslatedQuery(data_source=self.platform,
                               query_language="Falcon LogScale (CQL)",
                               index=self.repo, body={"query": cql})

    def execute(self, translated, *, max_results, anchor=None):
        started = time.time()
        auth = self._bearer()
        payload = {
            "queryString": translated.body["query"] + f" | tail({max_results})",
            "start": "24h", "isLive": False}
        resp = _http.request(
            "POST",
            f"{self.base_url}/humio/api/v1/repositories/{urllib.parse.quote(self.repo)}/query",
            headers={"Authorization": auth}, body=payload, ssl_ctx=self._ssl,
            timeout=settings.query_timeout_seconds + 20)
        rows = resp if isinstance(resp, list) else resp.get("events", []) if isinstance(resp, dict) else []
        records = []
        for r in rows[:max_results]:
            ev = _normalize(r)
            records.append(AdapterResultRecord(
                source_ref=r.get("_eventid") if isinstance(r, dict) else None,
                raw_content=_dumps(r), event=ev))
        return AdapterExecutionResult(records=records, total_hits=len(records),
                                      total_is_exact=len(records) < max_results,
                                      took_ms=int((time.time() - started) * 1000))

    def health(self):
        try:
            self._bearer()
            return {"ok": True, "detail": "OAuth2 token acquired"}
        except AdapterError as exc:
            return {"ok": False, "detail": str(exc)}


register_platform(CrowdStrikeAdapter)


def _normalize(r: dict) -> CanonicalEvent:
    if not isinstance(r, dict):
        r = {"value": r}
    ts = r.get("timestamp") or r.get("@timestamp")
    when = None
    if ts:
        try:
            when = datetime.fromtimestamp(int(ts) / 1000, tz=timezone.utc) \
                if str(ts).isdigit() else datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except (ValueError, OSError):
            when = None
    image = r.get("ImageFileName")
    ev = CanonicalEvent(
        timestamp=when or datetime.now(timezone.utc),
        timestamp_inferred=when is None,
        host=r.get("ComputerName"),
        user=(r.get("UserName") or "").lower() or None,
        process=(image.split("\\")[-1] if image else None),
        process_executable=image,
        process_command_line=r.get("CommandLine"),
        source_ip=r.get("LocalAddressIP4"),
        destination_ip=r.get("RemoteAddressIP4"),
        destination_port=_int(r.get("RemotePort")),
        file_path=r.get("TargetFileName"),
        event_action=r.get("event_simpleName"),
        source_system="crowdstrike",
        raw_content=_dumps(r), raw_content_format="json",
    )
    if r.get("DomainName"):
        ev.network = NetworkInfo(dns_question=str(r["DomainName"]).lower())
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
