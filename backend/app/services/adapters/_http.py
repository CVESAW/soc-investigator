"""Small JSON-over-HTTP helper shared by the connector adapters (stdlib only,
so no new runtime dependency). Each adapter wraps this with its own auth."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request

from .base import AdapterError


def make_ssl_context(verify_tls: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def request(method: str, url: str, *, headers: dict, body=None,
            ssl_ctx=None, timeout: int = 40, form: bool = False):
    """Return parsed JSON (or raw text if the response is not JSON). `body` is
    JSON-encoded unless form=True (then it is a urlencoded string already)."""
    data = None
    hdrs = dict(headers)
    if body is not None:
        if form:
            data = body.encode() if isinstance(body, str) else body
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        if exc.code in (401, 403):
            raise AdapterError(
                f"Authentication/authorization failed (HTTP {exc.code}). "
                f"Check the connector's credentials.") from None
        raise AdapterError(f"Backend returned HTTP {exc.code}: {detail}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AdapterError(f"Cannot reach backend at {url}: {exc}") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text
