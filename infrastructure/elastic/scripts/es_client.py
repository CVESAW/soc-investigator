"""
Minimal Elasticsearch / Kibana HTTP client built on the Python standard library.

Deliberately dependency-free: these scripts have to run inside a bare
`python:3.12-slim` container and on a developer's host Python with no
`pip install` step. Nothing here needs the official elasticsearch-py client.

The production backend service should use the official client
(`elasticsearch-py`, `@elastic/elasticsearch`, etc.) -- this module exists only
to bootstrap and validate the environment.
"""

from __future__ import annotations

import base64
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 120


class ElasticError(RuntimeError):
    """An Elasticsearch/Kibana request returned a non-2xx status."""

    def __init__(self, status: int, method: str, path: str, body: str):
        self.status = status
        self.method = method
        self.path = path
        self.body = body
        super().__init__(f"{method} {path} -> HTTP {status}: {body[:2000]}")


class HttpClient:
    """Tiny JSON-over-HTTP client with basic auth and retries."""

    def __init__(self, base_url: str, username: str, password: str,
                 verify_tls: bool = True, extra_headers: dict | None = None):
        self.base_url = base_url.rstrip("/")
        self._auth = base64.b64encode(f"{username}:{password}".encode()).decode()
        self.extra_headers = extra_headers or {}
        if verify_tls:
            self._ssl_ctx = ssl.create_default_context()
        else:
            self._ssl_ctx = ssl.create_default_context()
            self._ssl_ctx.check_hostname = False
            self._ssl_ctx.verify_mode = ssl.CERT_NONE

    # -- core ---------------------------------------------------------------

    def request(self, method: str, path: str, body=None, *,
                raw_body: bytes | None = None,
                content_type: str = "application/json",
                timeout: int = DEFAULT_TIMEOUT,
                ok_statuses: tuple[int, ...] = (),
                params: dict | None = None):
        """
        Perform one request. Returns the decoded JSON body (or raw text if the
        response is not JSON). Raises ElasticError on unexpected status codes.

        `ok_statuses` lists additional non-2xx statuses to treat as success --
        used for idempotent "already exists" / "not found" paths.
        """
        url = self.base_url + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)

        if raw_body is not None:
            payload = raw_body
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
        else:
            payload = None

        headers = {
            "Authorization": f"Basic {self._auth}",
            "Accept": "application/json",
            **self.extra_headers,
        }
        if payload is not None:
            headers["Content-Type"] = content_type

        req = urllib.request.Request(url, data=payload, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self._ssl_ctx) as resp:
                return _decode(resp.read(), resp.headers.get("Content-Type", ""))
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            if exc.code in ok_statuses:
                return _decode(raw, exc.headers.get("Content-Type", ""))
            raise ElasticError(exc.code, method, path, _as_text(raw)) from None

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body, **kw)

    def put(self, path, body=None, **kw):
        return self.request("PUT", path, body, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    # -- helpers ------------------------------------------------------------

    def wait_until_ready(self, probe_path: str, predicate, *,
                         timeout_s: int = 300, interval_s: float = 3.0,
                         label: str = "service") -> bool:
        """Poll `probe_path` until `predicate(response)` is true or we time out."""
        deadline = time.time() + timeout_s
        last = ""
        while time.time() < deadline:
            try:
                resp = self.get(probe_path, timeout=10)
                if predicate(resp):
                    return True
                last = json.dumps(resp)[:200]
            except (ElasticError, urllib.error.URLError, OSError, TimeoutError) as exc:
                last = str(exc)[:200]
            print(f"  waiting for {label}... ({last})", flush=True)
            time.sleep(interval_s)
        print(f"ERROR: timed out after {timeout_s}s waiting for {label}. Last: {last}",
              file=sys.stderr)
        return False


class Elasticsearch(HttpClient):
    """Elasticsearch-specific conveniences."""

    def ping(self) -> dict:
        return self.get("/")

    def wait_for_cluster(self, timeout_s: int = 300) -> bool:
        return self.wait_until_ready(
            "/_cluster/health?wait_for_status=yellow&timeout=5s",
            lambda r: isinstance(r, dict) and r.get("status") in ("green", "yellow"),
            timeout_s=timeout_s,
            label="elasticsearch cluster health",
        )

    def bulk(self, ndjson: str, *, refresh: str = "false") -> dict:
        """Send one _bulk request. `ndjson` must already end with a newline."""
        return self.request(
            "POST", f"/_bulk?refresh={refresh}",
            raw_body=ndjson.encode("utf-8"),
            content_type="application/x-ndjson",
        )

    def count(self, index: str, query: dict | None = None) -> int:
        body = {"query": query} if query else None
        resp = self.post(f"/{urllib.parse.quote(index, safe='*,-_')}/_count",
                         body, ok_statuses=(404,))
        if not isinstance(resp, dict) or "count" not in resp:
            return 0
        return int(resp["count"])

    def search(self, index: str, body: dict, params: dict | None = None) -> dict:
        return self.post(f"/{urllib.parse.quote(index, safe='*,-_')}/_search",
                         body, params=params)

    def indices_exist(self, pattern: str) -> bool:
        try:
            resp = self.get(f"/_cat/indices/{urllib.parse.quote(pattern, safe='*,-_')}"
                            "?format=json", ok_statuses=(404,))
        except ElasticError:
            return False
        return bool(resp) and isinstance(resp, list)


class Kibana(HttpClient):
    """Kibana-specific conveniences. All Kibana APIs require the kbn-xsrf header."""

    def __init__(self, base_url, username, password, verify_tls=True):
        super().__init__(base_url, username, password, verify_tls, extra_headers={
            "kbn-xsrf": "soc-tool",
            "elastic-api-version": "2023-10-31",
            # Required by Kibana 8.7+ for any /internal/* route.
            "x-elastic-internal-origin": "soc-tool",
        })

    def wait_for_available(self, timeout_s: int = 420) -> bool:
        return self.wait_until_ready(
            "/api/status",
            lambda r: isinstance(r, dict)
            and r.get("status", {}).get("overall", {}).get("level") == "available",
            timeout_s=timeout_s,
            label="kibana",
        )


# --------------------------------------------------------------------------


def _as_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8", "replace")
    except Exception:  # pragma: no cover - defensive
        return repr(raw)


def _decode(raw: bytes, content_type: str):
    text = _as_text(raw)
    if not text:
        return {}
    if "json" in content_type or text.lstrip()[:1] in "{[":
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    return text
