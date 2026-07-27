"""
Predicate compilers for the non-Elastic connectors.

Each function turns a platform-agnostic predicate (services.predicates) into one
backend's syntax, using a per-adapter field map (canonical field -> native
field) and value map (canonical value -> native value for enumerated fields).

These target documented field/value vocabularies for each product but are
BEST-EFFORT and unverified against live instances -- every non-Elastic adapter
declares verified=False, and the settings page surfaces that. The Elastic
adapter does not use these (it keeps its own tested builders).
"""

from __future__ import annotations

from ..predicates import (All_, Any_, ExternalIp, Exists, Not_, Term, Terms,
                          Wildcard)
from .base import AdapterError

_PRIVATE_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]


def _native(fieldmap: dict, field: str) -> str:
    native = fieldmap.get(field)
    if not native:
        raise AdapterError(f"field '{field}' is not mapped for this platform")
    return native


def _val(valuemap: dict, field: str, value):
    return valuemap.get(field, {}).get(value, value)


# ---------------------------------------------------------------------------
# Elasticsearch/OpenSearch bool DSL  (Wazuh)
# ---------------------------------------------------------------------------

def to_es_dsl(pred, fieldmap: dict, valuemap: dict) -> dict:
    if isinstance(pred, Term):
        return {"term": {_native(fieldmap, pred.field):
                         _val(valuemap, pred.field, pred.value)}}
    if isinstance(pred, Terms):
        return {"terms": {_native(fieldmap, pred.field):
                          [_val(valuemap, pred.field, v) for v in pred.values]}}
    if isinstance(pred, Exists):
        return {"exists": {"field": _native(fieldmap, pred.field)}}
    if isinstance(pred, Wildcard):
        return {"wildcard": {_native(fieldmap, pred.field):
                             {"value": pred.pattern, "case_insensitive": True}}}
    if isinstance(pred, ExternalIp):
        f = _native(fieldmap, pred.field)
        return {"bool": {"filter": [{"exists": {"field": f}}],
                         "must_not": [{"term": {f: c}} for c in _PRIVATE_CIDRS]}}
    if isinstance(pred, All_):
        return {"bool": {"filter": [to_es_dsl(p, fieldmap, valuemap)
                                    for p in pred.preds]}}
    if isinstance(pred, Any_):
        return {"bool": {"should": [to_es_dsl(p, fieldmap, valuemap)
                                    for p in pred.preds],
                         "minimum_should_match": 1}}
    if isinstance(pred, Not_):
        return {"bool": {"must_not": [to_es_dsl(p, fieldmap, valuemap)
                                      for p in pred.preds]}}
    raise AdapterError("unsupported predicate node")


# ---------------------------------------------------------------------------
# Splunk SPL  (search fragment, ANDed with the base search)
# ---------------------------------------------------------------------------

def _spl_quote(v) -> str:
    return str(v) if isinstance(v, int) else '"' + str(v).replace('"', '\\"') + '"'


def to_spl(pred, fieldmap: dict, valuemap: dict) -> str:
    if isinstance(pred, Term):
        return f"{_native(fieldmap, pred.field)}={_spl_quote(_val(valuemap, pred.field, pred.value))}"
    if isinstance(pred, Terms):
        f = _native(fieldmap, pred.field)
        opts = " OR ".join(f"{f}={_spl_quote(_val(valuemap, pred.field, v))}"
                           for v in pred.values)
        return f"({opts})"
    if isinstance(pred, Exists):
        return f"{_native(fieldmap, pred.field)}=*"
    if isinstance(pred, Wildcard):
        return f'{_native(fieldmap, pred.field)}={_spl_quote(pred.pattern)}'
    if isinstance(pred, ExternalIp):
        f = _native(fieldmap, pred.field)
        cidrs = " OR ".join(f'{f}="{c}"' for c in _PRIVATE_CIDRS)
        return f"{f}=* NOT ({cidrs})"
    if isinstance(pred, All_):
        return " ".join(to_spl(p, fieldmap, valuemap) for p in pred.preds)
    if isinstance(pred, Any_):
        return "(" + " OR ".join(to_spl(p, fieldmap, valuemap) for p in pred.preds) + ")"
    if isinstance(pred, Not_):
        return "NOT (" + " ".join(to_spl(p, fieldmap, valuemap) for p in pred.preds) + ")"
    raise AdapterError("unsupported predicate node")


# ---------------------------------------------------------------------------
# SentinelOne Deep Visibility query
# ---------------------------------------------------------------------------

def _dv_quote(v) -> str:
    return str(v) if isinstance(v, int) else '"' + str(v).replace('"', '\\"') + '"'


def to_dv(pred, fieldmap: dict, valuemap: dict) -> str:
    if isinstance(pred, Term):
        return f"{_native(fieldmap, pred.field)} = {_dv_quote(_val(valuemap, pred.field, pred.value))}"
    if isinstance(pred, Terms):
        f = _native(fieldmap, pred.field)
        vals = ", ".join(_dv_quote(_val(valuemap, pred.field, v)) for v in pred.values)
        return f"{f} in ({vals})"
    if isinstance(pred, Exists):
        return f'{_native(fieldmap, pred.field)} IS NOT NULL'
    if isinstance(pred, Wildcard):
        needle = pred.pattern.strip("*")
        return f'{_native(fieldmap, pred.field)} ContainsCIS {_dv_quote(needle)}'
    if isinstance(pred, ExternalIp):
        f = _native(fieldmap, pred.field)
        return f'{f} IS NOT NULL AND NOT ({f} ContainsCIS "10." OR {f} ContainsCIS "192.168." OR {f} ContainsCIS "172.")'
    if isinstance(pred, All_):
        return " AND ".join(to_dv(p, fieldmap, valuemap) for p in pred.preds)
    if isinstance(pred, Any_):
        return "(" + " OR ".join(to_dv(p, fieldmap, valuemap) for p in pred.preds) + ")"
    if isinstance(pred, Not_):
        return "NOT (" + " AND ".join(to_dv(p, fieldmap, valuemap) for p in pred.preds) + ")"
    raise AdapterError("unsupported predicate node")


# ---------------------------------------------------------------------------
# CrowdStrike Falcon LogScale (CQL) filter expression
# ---------------------------------------------------------------------------

def _cql_quote(v) -> str:
    return str(v) if isinstance(v, int) else '"' + str(v).replace('"', '\\"') + '"'


def to_cql(pred, fieldmap: dict, valuemap: dict) -> str:
    if isinstance(pred, Term):
        return f"{_native(fieldmap, pred.field)}={_cql_quote(_val(valuemap, pred.field, pred.value))}"
    if isinstance(pred, Terms):
        f = _native(fieldmap, pred.field)
        vals = ", ".join(_cql_quote(_val(valuemap, pred.field, v)) for v in pred.values)
        return f"in({f}, values=[{vals}])"
    if isinstance(pred, Exists):
        return f"{_native(fieldmap, pred.field)}=*"
    if isinstance(pred, Wildcard):
        return f'{_native(fieldmap, pred.field)}={_cql_quote(pred.pattern)}'
    if isinstance(pred, ExternalIp):
        f = _native(fieldmap, pred.field)
        return f'{f}=* and not cidr({f}, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"])'
    if isinstance(pred, All_):
        return " ".join(f"({to_cql(p, fieldmap, valuemap)})" for p in pred.preds)
    if isinstance(pred, Any_):
        return "(" + " or ".join(to_cql(p, fieldmap, valuemap) for p in pred.preds) + ")"
    if isinstance(pred, Not_):
        return "not (" + " ".join(to_cql(p, fieldmap, valuemap) for p in pred.preds) + ")"
    raise AdapterError("unsupported predicate node")
