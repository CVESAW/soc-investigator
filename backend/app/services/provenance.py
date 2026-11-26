"""
Provenance recording (Part 9).

Records the directed edges of the investigation graph so any node can be traced
back to its cause:
  event --generated--> query
  query --executed--> execution
  execution --evaluated--> evaluation
  evaluation --suggested--> pivot
  pivot --accepted--> query
  execution --selected--> event   (a result promoted to the timeline)
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar

from sqlalchemy.orm import Session

from ..models import ProvenanceLink

# Who is acting: "analyst" for request-driven actions, "automation" inside an
# automation pass. Recorded on every provenance edge so the report can say
# which steps a person took and which the pipeline took on its own.
_actor: ContextVar[str] = ContextVar("provenance_actor", default="analyst")


@contextmanager
def acting_as(actor: str):
    token = _actor.set(actor)
    try:
        yield
    finally:
        _actor.reset(token)


def current_actor() -> str:
    return _actor.get()


def record(db: Session, investigation_id: str, from_type: str, from_id: str,
           relation: str, to_type: str, to_id: str) -> None:
    db.add(ProvenanceLink(
        investigation_id=investigation_id,
        from_type=from_type, from_id=from_id,
        relation=relation, to_type=to_type, to_id=to_id,
        actor=_actor.get(),
    ))


def chain_for_event(db: Session, event_id: str) -> list[dict]:
    """Walk backwards from a timeline event to its originating query/pivot."""
    links = (db.query(ProvenanceLink)
             .filter(ProvenanceLink.to_id == event_id,
                     ProvenanceLink.to_type == "event")
             .all())
    return [_link_dict(l) for l in links]


def links_for_investigation(db: Session, investigation_id: str) -> list[dict]:
    links = (db.query(ProvenanceLink)
             .filter(ProvenanceLink.investigation_id == investigation_id)
             .order_by(ProvenanceLink.id)
             .all())
    return [_link_dict(l) for l in links]


def _link_dict(l: ProvenanceLink) -> dict:
    return {
        "from_type": l.from_type, "from_id": l.from_id,
        "relation": l.relation,
        "to_type": l.to_type, "to_id": l.to_id,
        "actor": l.actor or "analyst",
        "created_at": l.created_at.isoformat() if l.created_at else None,
    }
