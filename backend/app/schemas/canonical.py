"""
Canonical normalized event schema (Part 7).

Principle: normalize what we can, preserve what we cannot, never discard
original evidence. Every field except timestamp and raw_content is optional --
the schema must support sparse events (a login has no process; a process start
has no destination IP).
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class FileHashes(BaseModel):
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None


class NetworkInfo(BaseModel):
    transport: str | None = None          # tcp | udp
    protocol: str | None = None           # dns | http | ...
    direction: str | None = None          # egress | ingress
    source_port: int | None = None
    destination_port: int | None = None
    dns_question: str | None = None
    dns_resolved_ips: list[str] = Field(default_factory=list)


class CanonicalEvent(BaseModel):
    """The normalized form of one security event."""
    model_config = ConfigDict(extra="forbid")

    # --- when ---
    timestamp: datetime
    timestamp_end: datetime | None = None
    timestamp_inferred: bool = False      # true when no timestamp in the source

    # --- where / who ---
    host: str | None = None
    host_id: str | None = None
    user: str | None = None
    user_domain: str | None = None

    # --- what ---
    activity: str | None = None           # one-line human summary
    event_type: str | None = None         # normalized category (authentication, process, ...)
    event_action: str | None = None       # normalized action (logged-in, process-created)
    event_id: str | None = None           # source event code (4624, 1, ...)
    outcome: str | None = None            # success | failure

    # --- process ---
    process: str | None = None
    process_executable: str | None = None
    process_command_line: str | None = None
    process_entity_id: str | None = None
    parent_process: str | None = None
    parent_process_entity_id: str | None = None

    # --- network ---
    source_ip: str | None = None
    destination_ip: str | None = None
    source_domain: str | None = None
    destination_domain: str | None = None
    destination_port: int | None = None
    network: NetworkInfo | None = None

    # --- file ---
    file_name: str | None = None
    file_path: str | None = None
    file_hash: FileHashes | None = None

    # --- typed Windows artifacts (session linkage, persistence, injection) ---
    logon_type: str | None = None         # Interactive | Network | RemoteInteractive ...
    logon_id: str | None = None           # session key: joins processes to their logon
    target_process: str | None = None     # process accessed / injected into
    granted_access: str | None = None     # access mask on process access
    registry_path: str | None = None
    registry_value: str | None = None     # data written (Details / data.strings)
    service_name: str | None = None
    task_name: str | None = None
    script_block_text: str | None = None  # PowerShell 4104 / 4103 payload
    pipe_name: str | None = None

    # --- source / provenance ---
    source_system: str | None = None      # e.g. windows.sysmon_operational
    original_event_reference: str | None = None   # e.g. "soc-events-apt29-day1/_id"

    # --- ground truth ---
    raw_content: str                      # complete original event, verbatim
    raw_content_format: Literal["json", "text"] = "json"

    # --- normalized leftovers that fit no canonical field ---
    extra: dict = Field(default_factory=dict)


class ExtractedEntity(BaseModel):
    kind: Literal["user", "host", "ip", "hash", "process", "domain",
                  "registry", "service", "file"]
    value: str
