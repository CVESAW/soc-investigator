"""
MiniES: a tiny in-memory evaluator for the subset of Elasticsearch Query DSL that
backend/app/services/adapters/elastic.py emits (bool filter/should/must_not,
term, terms, range on @timestamp, wildcard w/ case_insensitive, exists).
Mapping semantics follow infrastructure/elastic/config/index-template.json:
keyword everywhere (exact, case-sensitive, ignore_above 1024), `wildcard` type for
process.command_line / powershell.file.script_block_text, `ip` type for *.ip.
Sort: @timestamp + event.id, asc or desc; supports size, search_after,
track_total_hits and `terms` aggregations (used for facets).
Used by the offline replay evaluation (evals/replay_apt29.py), never by the app.
"""
from __future__ import annotations

import bisect
import ipaddress
import re
from datetime import datetime, timezone

IP_FIELDS = {"source.ip", "destination.ip", "related.ip", "host.ip", "dns.resolved_ip"}
WILDCARD_TYPE = {"process.command_line", "powershell.file.script_block_text",
                 "process.parent.command_line"}
NUMERIC_FIELDS = {"destination.port", "source.port", "process.pid"}


def parse_ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def get_values(doc: dict, dotted: str) -> list:
    vals = [doc]
    for part in dotted.split("."):
        nxt = []
        for v in vals:
            if isinstance(v, dict):
                if part in v:
                    nxt.append(v[part])
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, dict) and part in item:
                        nxt.append(item[part])
        vals = nxt
    out = []
    for v in vals:
        if isinstance(v, list):
            out.extend(x for x in v if x is not None and not isinstance(x, dict))
        elif v is not None and not isinstance(v, dict):
            out.append(v)
    return out


_wc_cache: dict = {}


def _wildcard_re(pattern: str, ci: bool):
    key = (pattern, ci)
    r = _wc_cache.get(key)
    if r is None:
        parts = []
        chars = iter(pattern)
        for ch in chars:
            if ch == "\\":                 # escape: next char is literal
                parts.append(re.escape(next(chars, "")))
            elif ch == "*":
                parts.append(".*")
            elif ch == "?":
                parts.append(".")
            else:
                parts.append(re.escape(ch))
        r = re.compile("^" + "".join(parts) + "$", re.DOTALL | (re.IGNORECASE if ci else 0))
        _wc_cache[key] = r
    return r


def _term_match(field: str, values: list, q) -> bool:
    if field in IP_FIELDS:
        qs = str(q)
        if "/" in qs:
            try:
                net = ipaddress.ip_network(qs, strict=False)
            except ValueError:
                return False
            for v in values:
                try:
                    if ipaddress.ip_address(str(v)) in net:
                        return True
                except ValueError:
                    continue
            return False
        try:
            qa = ipaddress.ip_address(qs)
        except ValueError:
            # ES would reject a non-IP term on an ip field with a 400; model as no-match
            raise BadRequest(f"'{qs}' is not an IP string literal for field [{field}]")
        for v in values:
            try:
                if ipaddress.ip_address(str(v)) == qa:
                    return True
            except ValueError:
                continue
        return False
    if field in NUMERIC_FIELDS:
        try:
            qn = float(q)
        except (TypeError, ValueError):
            return False
        for v in values:
            try:
                if float(v) == qn:
                    return True
            except (TypeError, ValueError):
                continue
        return False
    for v in values:
        sv = v if isinstance(v, str) else (str(v).lower() if isinstance(v, bool) else str(v))
        if field not in WILDCARD_TYPE and isinstance(v, str) and len(v) > 1024:
            continue  # ignore_above
        if sv == (q if isinstance(q, str) else str(q)):
            return True
    return False


class BadRequest(Exception):
    pass


def match(doc: dict, q: dict) -> bool:
    (kind, spec), = q.items()
    if kind == "bool":
        for clause in spec.get("filter", []) + spec.get("must", []):
            if not match(doc, clause):
                return False
        for clause in spec.get("must_not", []):
            if match(doc, clause):
                return False
        should = spec.get("should", [])
        if should:
            msm = spec.get("minimum_should_match", 1 if not (spec.get("filter") or spec.get("must")) else 0)
            if msm:
                n = sum(1 for c in should if match(doc, c))
                if n < msm:
                    return False
        return True
    if kind == "term":
        (field, val), = spec.items()
        if isinstance(val, dict):
            val = val.get("value")
        return _term_match(field, get_values(doc, field), val)
    if kind == "terms":
        (field, vals), = spec.items()
        values = get_values(doc, field)
        return any(_term_match(field, values, v) for v in vals)
    if kind == "range":
        (field, rng), = spec.items()
        values = get_values(doc, field)
        for v in values:
            t = parse_ts(v) if field == "@timestamp" else float(v)
            ok = True
            if "gte" in rng:
                ok &= t >= (parse_ts(rng["gte"]) if field == "@timestamp" else float(rng["gte"]))
            if "lte" in rng:
                ok &= t <= (parse_ts(rng["lte"]) if field == "@timestamp" else float(rng["lte"]))
            if "gt" in rng:
                ok &= t > (parse_ts(rng["gt"]) if field == "@timestamp" else float(rng["gt"]))
            if "lt" in rng:
                ok &= t < (parse_ts(rng["lt"]) if field == "@timestamp" else float(rng["lt"]))
            if ok:
                return True
        return False
    if kind == "wildcard":
        (field, spec2), = spec.items()
        if isinstance(spec2, str):
            pattern, ci = spec2, False
        else:
            pattern, ci = spec2.get("value", ""), bool(spec2.get("case_insensitive"))
        r = _wildcard_re(pattern, ci)
        for v in get_values(doc, field):
            if not isinstance(v, str):
                v = str(v)
            if field not in WILDCARD_TYPE and len(v) > 1024:
                continue
            if r.match(v):
                return True
        return False
    if kind == "exists":
        return bool(get_values(doc, spec["field"]))
    if kind == "match_all":
        return True
    if kind == "query_string":
        raise BadRequest("query_string not supported by MiniES")
    raise BadRequest(f"unsupported query kind {kind}")


class MiniES:
    def __init__(self):
        self.rows: list[tuple] = []   # (ts, event_id, index, doc)
        self.keys: list[tuple] = []
        self.searches = 0

    def add(self, index: str, doc_id: str, doc: dict):
        self.rows.append((parse_ts(doc["@timestamp"]), doc_id, index, doc))

    def finalize(self):
        self.rows.sort(key=lambda r: (r[0], r[1]))
        self.keys = [(r[0], r[1]) for r in self.rows]

    def _time_bounds(self, query):
        # every adapter query carries a mandatory @timestamp range filter
        for c in query.get("bool", {}).get("filter", []):
            if "range" in c and "@timestamp" in c["range"]:
                r = c["range"]["@timestamp"]
                return parse_ts(r["gte"]), parse_ts(r["lte"])
        return None, None

    def search(self, body: dict) -> dict:
        self.searches += 1
        query = body.get("query", {"match_all": {}})
        size = int(body.get("size", 10))
        tth = body.get("track_total_hits", 10000)
        sa = body.get("search_after")
        sort = body.get("sort") or [{"@timestamp": "asc"}]
        desc = list(sort[0].values())[0] == "desc"
        aggs = body.get("aggs") or {}
        agg_counts = {k: {} for k in aggs}
        lo, hi = self._time_bounds(query)
        i0 = bisect.bisect_left(self.keys, (lo, "")) if lo is not None else 0
        i1 = bisect.bisect_right(self.keys, (hi, "￿")) if hi is not None else len(self.rows)
        total = 0
        hits = []
        window = self.rows[i0:i1]
        for ts, did, idx, doc in (reversed(window) if desc else window):
            try:
                ok = match(doc, query)
            except BadRequest:
                # ES rejects e.g. a non-IP term on an ip field per shard; the real
                # DB shows this surfaced as partial=1 with 0 hits (not an error).
                return {"timed_out": False, "_shards": {"failed": 1},
                        "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}
            if not ok:
                continue
            total += 1
            for name, spec in aggs.items():
                field = spec["terms"]["field"]
                for v in set(map(str, get_values(doc, field))):
                    agg_counts[name][v] = agg_counts[name].get(v, 0) + 1
            if sa is not None:
                key, after = (ts * 1000.0, did), (float(sa[0]), sa[1])
                if (key >= after) if desc else (key <= after):
                    continue
            if len(hits) < size:
                hits.append({"_index": idx, "_id": did, "_source": doc,
                             "sort": [ts * 1000.0, did]})
        if isinstance(tth, bool):
            rel, val = "eq", total
        elif total > int(tth):
            rel, val = "gte", int(tth)
        else:
            rel, val = "eq", total
        resp = {"timed_out": False, "_shards": {"failed": 0},
                "hits": {"total": {"value": val, "relation": rel}, "hits": hits}}
        if aggs:
            resp["aggregations"] = {
                name: {"buckets": [{"key": k, "doc_count": n} for k, n in sorted(
                    agg_counts[name].items(), key=lambda kv: -kv[1])[
                        :aggs[name]["terms"].get("size", 10)]]}
                for name in aggs}
        return resp
