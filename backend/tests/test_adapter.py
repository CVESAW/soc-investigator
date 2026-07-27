"""Tests 4, 8, 9: intent translation, DSL bounds, adapter query shapes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.schemas.intents import QueryIntent, TimeWindow
from app.services.adapters import AdapterError, build_adapter


def get_adapter(platform):
    """Build a default adapter instance (config/secret fall back to env)."""
    return build_adapter(platform, {}, {})


def _intent(key, params, hours=24):
    now = datetime(2020, 5, 2, 3, 0, 0, tzinfo=timezone.utc)
    return QueryIntent(intent_key=key, params=params,
                       time_range=TimeWindow(gte=now - timedelta(hours=hours),
                                             lte=now + timedelta(hours=hours)))


def test_translate_logins_by_user():
    adapter = get_adapter("elastic")
    t = adapter.translate(_intent("auth.logins_by_user", {"user": "pbeesly"}))
    assert t.query_language == "Elasticsearch Query DSL"
    filters = t.body["query"]["bool"]["filter"]
    # mandatory time range is always present
    assert any("range" in f and "@timestamp" in f["range"] for f in filters)
    assert {"term": {"related.user": "pbeesly"}} in filters


def test_translate_bounds_are_enforced():
    adapter = get_adapter("elastic")
    t = adapter.translate(_intent("host.activity_window", {"host": "x"}))
    assert t.body["size"] <= 1000
    assert "timeout" in t.body
    assert "track_total_hits" in t.body
    # sort has a tiebreaker for stable pagination
    assert t.body["sort"] == [{"@timestamp": "asc"}, {"event.id": "asc"}]


def test_translate_powershell_uses_should():
    adapter = get_adapter("elastic")
    t = adapter.translate(_intent("process.powershell_by_user", {"user": "pbeesly"}))
    bool_q = t.body["query"]["bool"]
    assert "should" in bool_q
    assert bool_q["minimum_should_match"] == 1


def test_translate_process_tree_matches_both_positions():
    adapter = get_adapter("elastic")
    t = adapter.translate(_intent("process.parent_tree",
                                  {"entity_id": "{guid}"}))
    should = t.body["query"]["bool"]["should"]
    fields = {list(s["term"].keys())[0] for s in should}
    assert "process.entity_id" in fields
    assert "process.parent.entity_id" in fields


def test_translate_spray_excludes_private_ranges():
    adapter = get_adapter("elastic")
    t = adapter.translate(_intent("auth.similar_pattern_other_users", {}))
    must_not = t.body["query"]["bool"]["must_not"]
    ips = {list(m["term"].values())[0] for m in must_not}
    assert "10.0.0.0/8" in ips
    assert "192.168.0.0/16" in ips


def test_unsupported_intent_raises():
    adapter = get_adapter("elastic")
    with pytest.raises(AdapterError):
        adapter.translate(_intent("does.not.exist", {"x": "y"}))


def test_missing_params_raises():
    adapter = get_adapter("elastic")
    with pytest.raises(AdapterError):
        adapter.translate(_intent("auth.logins_by_user", {}))


def test_advertised_catalog_params_all_translate():
    """The parameter names the intent catalog advertises to an LLM must be the
    ones the adapter actually reads. If a template's params drift from its
    builder, every AI-generated query for that intent is silently discarded --
    so assert the catalog is honest for all 17 intents."""
    from app.services.templates import PARAM_NAMES, TEMPLATES

    adapter = get_adapter("elastic")
    for template in TEMPLATES:
        names = PARAM_NAMES[template.key]
        params = {n: "probe-value" for n in names}
        translated = adapter.translate(_intent(template.key, params))
        assert translated.body["query"]["bool"]["filter"], template.key


def test_catalog_lines_name_every_intent_and_its_params():
    from app.services.templates import TEMPLATES, catalog_lines

    lines = catalog_lines()
    assert len(lines) == len(TEMPLATES)
    joined = "\n".join(lines)
    for template in TEMPLATES:
        assert template.key in joined
    assert "(params: entity_id, parent_entity_id, process)" in joined
    assert "(params: no params)" in joined     # auth.similar_pattern_other_users
