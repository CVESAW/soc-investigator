"""
Event normalization (Part 1 step 3, Part 7).

Detects the format of a pasted/retrieved security event and maps it onto the
canonical schema. Three formats are recognised:

  * "ecs"          -- Elastic Common Schema documents (what our Elastic corpus
                      returns, and what many modern pipelines emit).
  * "windows_flat" -- flat Windows event-log JSON as produced by NXLog /
                      winlogbeat's event_data flattening (Channel/EventID/...).
  * "generic"      -- anything else: best-effort field discovery.

Deterministic by design: normalization is evidence handling, not inference, so
no AI is involved. The complete original input is always preserved verbatim in
raw_content; unmapped fields land in `extra` rather than being dropped.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from ..schemas.canonical import (CanonicalEvent, ExtractedEntity, FileHashes,
                                 NetworkInfo)


class NormalizationError(ValueError):
    pass


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_TS_KEYS_GENERIC = ("@timestamp", "timestamp", "time", "_time", "eventTime",
                    "event_time", "EventTime", "TimeCreated", "TimeGenerated",
                    "UtcTime", "createdAt", "created_at", "date", "datetime",
                    "ts", "occurred_at")

_MACHINE_ACCOUNT = re.compile(r"\$$")


def _clean(value):
    if value is None:
        return None
    if isinstance(value, str):
        v = value.strip()
        return v if v not in ("", "-", "N/A", "NULL", "null") else None
    return value


def _lower(value):
    v = _clean(value)
    return v.lower() if isinstance(v, str) else v


def _parse_ts(value) -> datetime | None:
    v = _clean(value)
    if v is None:
        return None
    if isinstance(v, (int, float)):
        # epoch seconds or milliseconds
        try:
            if v > 1e12:
                v = v / 1000.0
            return datetime.fromtimestamp(float(v), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(v, str):
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                "%m/%d/%Y %I:%M:%S %p"):
        try:
            return datetime.strptime(v, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    try:
        parsed = datetime.fromisoformat(v.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _basename(path):
    p = _clean(path)
    if not p or not isinstance(p, str):
        return None
    return re.split(r"[\\/]", p)[-1] or None


def _dig(doc: dict, dotted: str):
    node = doc
    for part in dotted.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return _clean(node)


def _split_domain_user(value):
    v = _clean(value)
    if not v or not isinstance(v, str):
        return None, None
    if "\\" in v:
        d, _, u = v.partition("\\")
        return _lower(d), _lower(u)
    if "@" in v:
        u, _, d = v.partition("@")
        return _lower(d), _lower(u)
    return None, _lower(v)


def _parse_hashes_string(raw) -> FileHashes | None:
    """'SHA1=AAA,MD5=BBB,...' -> FileHashes."""
    v = _clean(raw)
    if not v or not isinstance(v, str) or "=" not in v:
        return None
    out = {}
    for part in v.split(","):
        k, _, val = part.partition("=")
        val = val.strip().lower()
        if val:
            out[k.strip().lower()] = val
    fh = FileHashes(md5=out.get("md5"), sha1=out.get("sha1"),
                    sha256=out.get("sha256"))
    return fh if (fh.md5 or fh.sha1 or fh.sha256) else None


# ---------------------------------------------------------------------------
# format detection
# ---------------------------------------------------------------------------

# Meta keys Kibana / Elasticsearch wrap around a document; not part of the event.
_ES_META = {"_index", "_id", "_score", "_type", "_ignored", "_routing", "sort",
            "highlight", "_version", "_seq_no", "_primary_term", "_shard",
            "_node", "_explanation", "fields"}


def detect_format(doc: dict) -> str:
    # A full ES/Kibana hit pasted from the "JSON" tab.
    if isinstance(doc.get("_source"), dict):
        return "es_hit"
    # A Kibana Discover "flattened fields" copy: dotted keys, array values.
    if _is_kibana_fields(doc):
        return "kibana_fields"
    if "@timestamp" in doc and any(
            isinstance(doc.get(k), dict) for k in ("event", "host", "user",
                                                   "process", "winlog", "source")):
        return "ecs"
    if ("EventID" in doc or "event_id" in doc) and \
            ("Channel" in doc or "Hostname" in doc or "Computer" in doc):
        return "windows_flat"
    return "generic"


def _is_kibana_fields(doc: dict) -> bool:
    """A Kibana flattened-fields object: several dotted top-level keys whose
    values are arrays (e.g. {"event.action": ["process-created"], ...})."""
    dotted = [k for k in doc
              if "." in k and k not in _ES_META and not k.startswith("@")]
    if len(dotted) < 3:
        return False
    list_vals = sum(1 for v in doc.values() if isinstance(v, list))
    return list_vals >= max(3, len(doc) // 2)


def _unflatten_es_fields(flat: dict) -> dict:
    """
    Turn Kibana flattened fields back into a nested ECS document.
      {"event.action": ["x"], "related.hash": ["a","b"]}
        -> {"event": {"action": "x"}, "related": {"hash": ["a","b"]}}
    Single-element arrays are unwrapped to scalars; multi-value arrays are kept.
    `.text` multi-fields (ES keyword-vs-text duplicates) are dropped.
    """
    out: dict = {}
    for key, value in flat.items():
        if key in _ES_META or key.endswith(".text"):
            continue
        v = value[0] if isinstance(value, list) and len(value) == 1 else value
        parts = key.split(".")
        node = out
        ok = True
        for part in parts[:-1]:
            nxt = node.get(part)
            if nxt is None:
                nxt = {}
                node[part] = nxt
            elif not isinstance(nxt, dict):
                ok = False    # a scalar already occupies this path — skip
                break
            node = nxt
        if ok and not isinstance(node.get(parts[-1]), dict):
            node[parts[-1]] = v
    return out


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def normalize_raw(raw_text: str) -> tuple[CanonicalEvent, str]:
    """
    Normalize a pasted raw event. Returns (canonical_event, detected_format).
    Raises NormalizationError when the input is not a single JSON object.
    """
    text = raw_text.strip()
    if not text:
        raise NormalizationError("Empty input.")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise NormalizationError(f"Input is not valid JSON: {exc}") from None
    if isinstance(doc, list):
        raise NormalizationError(
            "Input is a JSON array. Paste one event at a time.")
    if not isinstance(doc, dict):
        raise NormalizationError("Input must be a JSON object.")

    fmt = detect_format(doc)
    if fmt == "es_hit":
        # A full hit pasted from Kibana's JSON tab: normalize like a query result
        # (uses event.original as the ground-truth raw content when present).
        event = normalize_es_hit(doc)
    elif fmt == "kibana_fields":
        # Flattened Discover copy: rebuild the nested source, then treat as a hit.
        source = _unflatten_es_fields(doc)
        event = normalize_es_hit({"_index": doc.get("_index", ""),
                                  "_id": doc.get("_id", ""),
                                  "_source": source})
    elif fmt == "ecs":
        event = _normalize_ecs(doc, raw_text=text)
    elif fmt == "windows_flat":
        event = _normalize_windows_flat(doc, raw_text=text)
    else:
        event = _normalize_generic(doc, raw_text=text)
    return event, fmt


def normalize_es_hit(hit: dict) -> CanonicalEvent:
    """
    Normalize one Elasticsearch hit from our adapter. The _source is ECS.
    raw_content is event.original when present (the true original event),
    otherwise the _source document itself.
    """
    source = hit.get("_source", {})
    original = source.get("event", {}).get("original") if isinstance(
        source.get("event"), dict) else None
    raw = original if isinstance(original, str) and original.strip() else \
        json.dumps(source, ensure_ascii=False)
    event = _normalize_ecs(source, raw_text=raw)
    index = hit.get("_index", "")
    es_id = hit.get("_id", "")
    if index and es_id:
        event.original_event_reference = f"{index}/{es_id}"
    return event


# ---------------------------------------------------------------------------
# ECS
# ---------------------------------------------------------------------------

def _normalize_ecs(doc: dict, raw_text: str) -> CanonicalEvent:
    ts = _parse_ts(doc.get("@timestamp"))
    inferred = ts is None
    if inferred:
        ts = datetime.now(timezone.utc)

    categories = _dig(doc, "event.category")
    if isinstance(categories, list):
        event_type = categories[0] if categories else None
    else:
        event_type = categories

    hashes = FileHashes(
        md5=_lower(_dig(doc, "process.hash.md5")) or _lower(_dig(doc, "file.hash.md5")),
        sha1=_lower(_dig(doc, "process.hash.sha1")) or _lower(_dig(doc, "file.hash.sha1")),
        sha256=_lower(_dig(doc, "process.hash.sha256")) or _lower(_dig(doc, "file.hash.sha256")),
    )
    dns_resolved = _dig(doc, "dns.resolved_ip")
    if isinstance(dns_resolved, str):
        dns_resolved = [dns_resolved]
    network = NetworkInfo(
        transport=_dig(doc, "network.transport"),
        protocol=_dig(doc, "network.protocol"),
        direction=_dig(doc, "network.direction"),
        source_port=_int(_dig(doc, "source.port")),
        destination_port=_int(_dig(doc, "destination.port")),
        dns_question=_dig(doc, "dns.question.name"),
        dns_resolved_ips=dns_resolved or [],
    )
    has_network = any([network.transport, network.protocol, network.dns_question,
                       network.dns_resolved_ips, network.destination_port])

    event = CanonicalEvent(
        timestamp=ts,
        timestamp_inferred=inferred,
        host=_lower(_dig(doc, "host.name")),
        host_id=_dig(doc, "host.id"),
        user=_lower(_dig(doc, "user.name")),
        user_domain=_lower(_dig(doc, "user.domain")),
        event_type=event_type,
        event_action=_dig(doc, "event.action"),
        event_id=str(_dig(doc, "event.code") or _dig(doc, "winlog.event_id") or "") or None,
        outcome=_dig(doc, "event.outcome"),
        process=_dig(doc, "process.name"),
        process_executable=_dig(doc, "process.executable"),
        process_command_line=_dig(doc, "process.command_line"),
        process_entity_id=_dig(doc, "process.entity_id"),
        parent_process=_dig(doc, "process.parent.name"),
        parent_process_entity_id=_dig(doc, "process.parent.entity_id"),
        source_ip=_dig(doc, "source.ip"),
        destination_ip=_dig(doc, "destination.ip"),
        source_domain=_lower(_dig(doc, "source.domain")),
        destination_domain=_lower(_dig(doc, "destination.domain")),
        destination_port=_int(_dig(doc, "destination.port")),
        network=network if has_network else None,
        file_name=_dig(doc, "file.name"),
        file_path=_dig(doc, "file.path"),
        file_hash=hashes if (hashes.md5 or hashes.sha1 or hashes.sha256) else None,
        source_system=_dig(doc, "event.dataset") or _dig(doc, "event.module"),
        raw_content=raw_text,
        raw_content_format="json",
    )
    _ecs_artifacts(event, doc)
    event.activity = build_activity_line(event)
    return event


def _first(value):
    if isinstance(value, list):
        return _clean(value[0]) if value else None
    return _clean(value)


def _ecs_artifacts(event: CanonicalEvent, doc: dict) -> None:
    """Typed Windows artifacts from an ECS document. The Elastic transform keeps
    every unpromoted source field under winlog.event_data, so the persistence,
    injection and session fields are read from there when ECS has no slot."""
    ed = _dig(doc, "winlog.event_data")
    ed = ed if isinstance(ed, dict) else {}
    code = event.event_id or ""
    dataset = (event.source_system or "").lower()

    logon_type = _dig(doc, "winlog.logon.type") or _clean(ed.get("LogonType"))
    event.logon_type = _LOGON_TYPE_NAMES.get(str(logon_type), logon_type) \
        if logon_type is not None else None
    event.logon_id = _lower(_dig(doc, "winlog.logon.id") or ed.get("TargetLogonId")
                            or ed.get("LogonId") or ed.get("SubjectLogonId"))

    target_image = _clean(ed.get("TargetImage"))
    if target_image:
        event.target_process = _basename(target_image)
    event.granted_access = _clean(ed.get("GrantedAccess"))

    event.registry_path = _dig(doc, "registry.path") or _clean(ed.get("TargetObject"))
    event.registry_value = _first(_dig(doc, "registry.data.strings")) or \
        _clean(ed.get("Details"))

    event.service_name = _dig(doc, "service.name") or _clean(ed.get("ServiceName"))
    service_file = _clean(ed.get("ServiceFileName")) or _clean(ed.get("ImagePath"))
    if event.service_name and service_file and not event.file_path:
        event.file_path = service_file
        event.file_name = _basename(service_file.strip('"').split(" ")[0])
    event.task_name = _clean(ed.get("TaskName"))

    script = _dig(doc, "powershell.file.script_block_text") or \
        _dig(doc, "powershell.command.value") or _clean(ed.get("ScriptBlockText"))
    if isinstance(script, str):
        event.script_block_text = script[:_SCRIPT_MAX]

    pipe = _clean(ed.get("PipeName"))
    if pipe or (event.event_action or "").startswith("pipe-"):
        event.pipe_name = pipe or event.file_name
        event.file_name = event.file_path = None     # a pipe is not a file IoC

    # Collector-generic actions ("system-7045") for events the taxonomy did
    # not name: fill in the real action so pivots and summaries can use it.
    fix = _ACTION_FIXUPS.get((dataset, code))
    if fix and (not event.event_action or event.event_action.startswith(
            ("system-", "microsoft-windows-"))):
        event.event_type, event.event_action = fix


# ---------------------------------------------------------------------------
# Windows flat (NXLog / raw event log JSON)
# ---------------------------------------------------------------------------

_WIN_CHANNEL_DATASET = {
    "security": "windows.security",
    "microsoft-windows-sysmon/operational": "windows.sysmon_operational",
    "microsoft-windows-powershell/operational": "windows.powershell_operational",
    "windows powershell": "windows.powershell",
    "system": "windows.system",
}

# (channel-ish, event id) -> (event_type, event_action). Mirrors the Elastic
# transform's taxonomy so a pasted raw record and the same record retrieved
# from the SIEM normalize to the same category and action.
_WIN_TAXONOMY = {
    # Sysmon
    ("sysmon", "1"): ("process", "process-created"),
    ("sysmon", "2"): ("file", "file-creation-time-changed"),
    ("sysmon", "3"): ("network", "network-connection"),
    ("sysmon", "5"): ("process", "process-terminated"),
    ("sysmon", "6"): ("driver", "driver-loaded"),
    ("sysmon", "7"): ("library", "image-loaded"),
    ("sysmon", "8"): ("process", "create-remote-thread"),
    ("sysmon", "9"): ("process", "raw-access-read"),
    ("sysmon", "10"): ("process", "process-accessed"),
    ("sysmon", "11"): ("file", "file-created"),
    ("sysmon", "12"): ("registry", "registry-key-created-or-deleted"),
    ("sysmon", "13"): ("registry", "registry-value-set"),
    ("sysmon", "14"): ("registry", "registry-key-or-value-renamed"),
    ("sysmon", "15"): ("file", "file-stream-created"),
    ("sysmon", "17"): ("file", "pipe-created"),
    ("sysmon", "18"): ("file", "pipe-connected"),
    ("sysmon", "19"): ("process", "wmi-filter-registered"),
    ("sysmon", "20"): ("process", "wmi-consumer-registered"),
    ("sysmon", "21"): ("process", "wmi-binding-registered"),
    ("sysmon", "22"): ("network", "dns-query"),
    ("sysmon", "23"): ("file", "file-deleted"),
    ("sysmon", "25"): ("process", "process-tampering"),
    ("sysmon", "26"): ("file", "file-delete-detected"),
    # Security: authentication / session
    ("security", "4624"): ("authentication", "logged-in"),
    ("security", "4625"): ("authentication", "logon-failed"),
    ("security", "4634"): ("authentication", "logged-out"),
    ("security", "4647"): ("authentication", "logged-out"),
    ("security", "4648"): ("authentication", "logged-in-explicit"),
    ("security", "4672"): ("iam", "special-privileges-assigned"),
    ("security", "4768"): ("authentication", "kerberos-tgt-requested"),
    ("security", "4769"): ("authentication", "kerberos-service-ticket-requested"),
    ("security", "4771"): ("authentication", "kerberos-preauth-failed"),
    ("security", "4776"): ("authentication", "credential-validated"),
    # Security: process
    ("security", "4688"): ("process", "process-created"),
    ("security", "4689"): ("process", "process-terminated"),
    ("security", "4673"): ("process", "privileged-service-called"),
    ("security", "4690"): ("process", "object-handle-duplicated"),
    # Security: accounts / groups
    ("security", "4720"): ("iam", "user-account-created"),
    ("security", "4722"): ("iam", "user-account-enabled"),
    ("security", "4724"): ("iam", "password-reset-attempted"),
    ("security", "4728"): ("iam", "user-added-to-global-group"),
    ("security", "4732"): ("iam", "user-added-to-local-group"),
    ("security", "4798"): ("iam", "user-local-group-membership-enumerated"),
    ("security", "4799"): ("iam", "security-group-membership-enumerated"),
    # Security: objects / shares
    ("security", "4656"): ("file", "object-handle-requested"),
    ("security", "4658"): ("file", "object-handle-closed"),
    ("security", "4660"): ("file", "object-deleted"),
    ("security", "4663"): ("file", "object-accessed"),
    ("security", "5140"): ("file", "network-share-accessed"),
    ("security", "5145"): ("file", "network-share-object-checked"),
    ("security", "5156"): ("network", "wfp-connection-permitted"),
    ("security", "5157"): ("network", "wfp-connection-blocked"),
    ("security", "5158"): ("network", "wfp-bind-permitted"),
    # Security: services, tasks, policy, anti-forensics
    ("security", "4697"): ("configuration", "service-installed"),
    ("security", "4698"): ("configuration", "scheduled-task-created"),
    ("security", "4699"): ("configuration", "scheduled-task-deleted"),
    ("security", "4702"): ("configuration", "scheduled-task-updated"),
    ("security", "4657"): ("registry", "registry-value-modified"),
    ("security", "4719"): ("configuration", "audit-policy-changed"),
    ("security", "1102"): ("configuration", "audit-log-cleared"),
    # System
    ("system", "7045"): ("configuration", "service-installed"),
    ("system", "7040"): ("configuration", "service-start-type-changed"),
    ("system", "104"): ("configuration", "event-log-cleared"),
    # PowerShell
    ("powershell", "4103"): ("process", "powershell-pipeline-executed"),
    ("powershell", "4104"): ("process", "powershell-script-block-logged"),
    ("powershell", "800"): ("process", "powershell-pipeline-executed"),
    ("powershell", "400"): ("process", "powershell-engine-started"),
    ("powershell", "403"): ("process", "powershell-engine-stopped"),
    ("powershell", "40961"): ("process", "powershell-console-started"),
    ("powershell", "53504"): ("process", "powershell-named-pipe-ready"),
    # WMI activity
    ("wmi", "5857"): ("process", "wmi-provider-loaded"),
    ("wmi", "5858"): ("process", "wmi-operation-error"),
    ("wmi", "5860"): ("process", "wmi-temporary-subscription"),
    ("wmi", "5861"): ("process", "wmi-permanent-subscription"),
}

# ECS documents whose collector action is generic ("system-7045").
_ACTION_FIXUPS = {
    ("windows.system", "7045"): ("configuration", "service-installed"),
    ("windows.system", "7040"): ("configuration", "service-start-type-changed"),
    ("windows.system", "104"): ("configuration", "event-log-cleared"),
    ("windows.wmi_activity", "5861"): ("process", "wmi-permanent-subscription"),
    ("windows.wmi_activity", "5860"): ("process", "wmi-temporary-subscription"),
}

_LOGON_TYPE_NAMES = {
    "0": "System", "2": "Interactive", "3": "Network", "4": "Batch",
    "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
    "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive",
}

_SCRIPT_MAX = 16000


def _win_family(channel: str | None) -> str:
    ch = (channel or "").lower()
    if "sysmon" in ch:
        return "sysmon"
    if "powershell" in ch:
        return "powershell"
    if "wmi-activity" in ch:
        return "wmi"
    if ch in ("security", "system"):
        return ch
    return ch or "unknown"


def _normalize_windows_flat(doc: dict, raw_text: str) -> CanonicalEvent:
    ts = _parse_ts(doc.get("UtcTime")) or _parse_ts(doc.get("@timestamp")) or \
        _parse_ts(doc.get("EventTime")) or _parse_ts(doc.get("TimeCreated"))
    inferred = ts is None
    if inferred:
        ts = datetime.now(timezone.utc)

    channel = _clean(doc.get("Channel"))
    event_id = str(_clean(doc.get("EventID")) or _clean(doc.get("event_id")) or "") or None
    family = _win_family(channel)
    event_type, event_action = _WIN_TAXONOMY.get(
        (family, event_id or ""), (None, None))

    # -- principal. Mirrors the loader's rules: Sysmon 'User' is the process
    #    owner; logon events use the target account; else subject/account.
    user = user_domain = None
    if family == "sysmon":
        user_domain, user = _split_domain_user(doc.get("User"))
    elif event_id in ("4624", "4625", "4634", "4647", "4768", "4769", "4776"):
        user = _lower(doc.get("TargetUserName"))
        user_domain = _lower(doc.get("TargetDomainName"))
    if not user:
        user = _lower(doc.get("SubjectUserName")) or None
        user_domain = user_domain or _lower(doc.get("SubjectDomainName"))
    if not user:
        d, u = _split_domain_user(doc.get("User"))
        user, user_domain = u, user_domain or d
    if not user:
        user = _lower(doc.get("AccountName"))
    if user and family != "sysmon" and user in ("system", "local service",
                                                "network service"):
        pass  # keep -- still a real principal, just a service identity

    hostname = _lower(doc.get("Hostname") or doc.get("Computer") or
                      doc.get("ComputerName"))

    # Sysmon 8/10 name the actor SourceImage; the target is typed separately.
    exe = _clean(doc.get("Image")) or _clean(doc.get("SourceImage")) or \
        _clean(doc.get("NewProcessName")) or \
        _clean(doc.get("ProcessName")) or _clean(doc.get("Application"))
    parent_exe = _clean(doc.get("ParentImage")) or _clean(doc.get("ParentProcessName"))

    outcome = None
    etype = _clean(doc.get("EventType"))
    if etype == "AUDIT_SUCCESS":
        outcome = "success"
    elif etype == "AUDIT_FAILURE" or event_id == "4625":
        outcome = "failure"

    dns_q = _lower(doc.get("QueryName"))
    network = None
    src_ip = _clean(doc.get("SourceIp")) or _clean(doc.get("IpAddress")) or \
        _clean(doc.get("SourceAddress"))
    if isinstance(src_ip, str) and src_ip in ("::1", "127.0.0.1", "-", "::"):
        src_ip = None
    dst_ip = _clean(doc.get("DestinationIp")) or _clean(doc.get("DestAddress"))
    dst_port = _int(doc.get("DestinationPort")) or _int(doc.get("DestPort"))
    if src_ip or dst_ip or dns_q:
        network = NetworkInfo(
            transport=_lower(doc.get("Protocol")) if not str(
                _clean(doc.get("Protocol")) or "").isdigit() else None,
            source_port=_int(doc.get("SourcePort")) or _int(doc.get("IpPort")),
            destination_port=dst_port,
            dns_question=dns_q,
        )

    known_keys = {
        "UtcTime", "@timestamp", "EventTime", "TimeCreated", "Channel", "EventID",
        "event_id", "Hostname", "Computer", "ComputerName", "User", "AccountName",
        "SubjectUserName", "SubjectDomainName", "TargetUserName", "TargetDomainName",
        "Image", "NewProcessName", "ProcessName", "Application", "ParentImage",
        "ParentProcessName", "CommandLine", "ParentCommandLine", "ProcessGuid",
        "ParentProcessGuid", "ProcessId", "ParentProcessId", "Hashes", "EventType",
        "QueryName", "SourceIp", "IpAddress", "SourceAddress", "DestinationIp",
        "DestAddress", "DestinationPort", "DestPort", "SourcePort", "IpPort",
        "Protocol", "TargetFilename", "LogonType", "ScriptBlockText", "Message",
        "SourceImage", "TargetImage", "GrantedAccess", "TargetObject", "Details",
        "ServiceName", "ServiceFileName", "ImagePath", "TaskName", "PipeName",
        "TargetLogonId", "LogonId", "SubjectLogonId", "SourceProcessGUID",
        "SourceProcessGuid",
    }
    extra = {k: v for k, v in doc.items()
             if k not in known_keys and _clean(v) is not None and
             not isinstance(v, (dict, list))}

    event = CanonicalEvent(
        timestamp=ts,
        timestamp_inferred=inferred,
        host=hostname,
        user=user,
        user_domain=user_domain,
        event_type=event_type,
        event_action=event_action,
        event_id=event_id,
        outcome=outcome,
        process=_basename(exe),
        process_executable=exe,
        process_command_line=_clean(doc.get("CommandLine")),
        process_entity_id=_clean(doc.get("ProcessGuid")) or
        _clean(doc.get("SourceProcessGUID")) or _clean(doc.get("SourceProcessGuid")),
        parent_process=_basename(parent_exe),
        parent_process_entity_id=_clean(doc.get("ParentProcessGuid")),
        source_ip=src_ip,
        destination_ip=dst_ip,
        destination_port=dst_port,
        network=network,
        file_name=_basename(doc.get("TargetFilename")),
        file_path=_clean(doc.get("TargetFilename")),
        file_hash=_parse_hashes_string(doc.get("Hashes")),
        source_system=_WIN_CHANNEL_DATASET.get((channel or "").lower(),
                                               "windows." + family),
        raw_content=raw_text,
        raw_content_format="json",
        extra={k: str(v)[:500] for k, v in list(extra.items())[:40]},
    )
    _flat_artifacts(event, doc, event_id)
    event.activity = build_activity_line(event)
    return event


def _flat_artifacts(event: CanonicalEvent, doc: dict, event_id: str | None) -> None:
    lt = _clean(doc.get("LogonType"))
    if lt is not None:
        event.logon_type = _LOGON_TYPE_NAMES.get(str(lt), str(lt))
    # Logon events carry the new session in TargetLogonId; Sysmon process
    # events carry the owning session in LogonId; others name the subject's.
    logon_id = _clean(doc.get("TargetLogonId")) if event_id in (
        "4624", "4625", "4634", "4647") else None
    event.logon_id = _lower(logon_id or doc.get("LogonId") or doc.get("SubjectLogonId"))
    target = _clean(doc.get("TargetImage"))
    if target:
        event.target_process = _basename(target)
    event.granted_access = _clean(doc.get("GrantedAccess"))
    event.registry_path = _clean(doc.get("TargetObject"))
    event.registry_value = _clean(doc.get("Details"))
    event.service_name = _clean(doc.get("ServiceName"))
    service_file = _clean(doc.get("ServiceFileName")) or _clean(doc.get("ImagePath"))
    if event.service_name and service_file and not event.file_path:
        event.file_path = service_file
        event.file_name = _basename(str(service_file).strip('"').split(" ")[0])
    event.task_name = _clean(doc.get("TaskName"))
    script = _clean(doc.get("ScriptBlockText")) or _clean(doc.get("Payload"))
    if isinstance(script, str):
        event.script_block_text = script[:_SCRIPT_MAX]
    event.pipe_name = _clean(doc.get("PipeName"))


# ---------------------------------------------------------------------------
# generic
# ---------------------------------------------------------------------------

_GENERIC_FIELD_MAP = {
    "user": ("user", "username", "user_name", "userName", "account", "accountName"),
    "host": ("host", "hostname", "host_name", "device", "computer", "machine",
             "endpoint", "deviceName"),
    "source_ip": ("source_ip", "src_ip", "sourceAddress", "srcAddress", "clientIP",
                  "client_ip", "remote_ip", "ip", "ipAddress"),
    "destination_ip": ("destination_ip", "dst_ip", "dest_ip", "destinationAddress",
                       "serverIP"),
    "process": ("process", "process_name", "processName"),
    "process_command_line": ("command_line", "commandLine", "cmdline", "cmd"),
    "event_action": ("action", "event_action", "eventAction", "activity",
                     "event_type", "eventType", "type", "eventName"),
}


def _normalize_generic(doc: dict, raw_text: str) -> CanonicalEvent:
    ts = None
    for key in _TS_KEYS_GENERIC:
        if key in doc:
            ts = _parse_ts(doc[key])
            if ts:
                break
    inferred = ts is None
    if inferred:
        ts = datetime.now(timezone.utc)

    def pick(field: str):
        for key in _GENERIC_FIELD_MAP[field]:
            if key in doc and _clean(doc[key]) is not None:
                return _clean(doc[key])
        return None

    user_raw = pick("user")
    user_domain, user = _split_domain_user(user_raw) if user_raw else (None, None)

    extra = {k: (v if isinstance(v, (str, int, float, bool)) else
                 json.dumps(v, ensure_ascii=False)[:500])
             for k, v in list(doc.items())[:60]}

    event = CanonicalEvent(
        timestamp=ts,
        timestamp_inferred=inferred,
        host=_lower(pick("host")),
        user=user,
        user_domain=user_domain,
        event_action=str(pick("event_action")) if pick("event_action") else None,
        process=_basename(pick("process")) or _clean(pick("process")),
        process_command_line=_clean(pick("process_command_line")),
        source_ip=_clean(pick("source_ip")),
        destination_ip=_clean(pick("destination_ip")),
        source_system="unknown",
        raw_content=raw_text,
        raw_content_format="json",
        extra={k: str(v)[:500] for k, v in extra.items()},
    )
    event.activity = build_activity_line(event)
    return event


# ---------------------------------------------------------------------------
# activity line + entity extraction
# ---------------------------------------------------------------------------

def _short(text: str | None, n: int = 80) -> str:
    t = " ".join((text or "").split())
    return t if len(t) <= n else t[:n - 1] + "…"


def _registry_tail(path: str) -> str:
    parts = [p for p in re.split(r"\\", path) if p]
    return "\\".join(parts[-3:]) if len(parts) > 3 else path


def _artifact_line(e: CanonicalEvent) -> str | None:
    """Activity templates for events whose meaning lives in a typed artifact
    field. Returns None to fall back to the generic line."""
    action = e.event_action or ""
    host = f" on {e.host.split('.')[0]}" if e.host else ""
    actor = e.process or "?"
    if e.target_process and action in ("process-accessed", "create-remote-thread"):
        verb = "accessed" if action == "process-accessed" else "injected a thread into"
        access = f" ({e.granted_access})" if e.granted_access else ""
        return f"{actor} {verb} {e.target_process}{access}{host}"
    if e.registry_path and action.startswith("registry"):
        verb = "set" if "value" in action else "changed"
        data = f" = {_short(e.registry_value, 60)}" if e.registry_value else ""
        return f"{actor} {verb} {_registry_tail(e.registry_path)}{data}{host}"
    if e.service_name and "service" in action:
        path = f" ({_short(e.file_path, 60)})" if e.file_path else ""
        by = f" by {e.user}" if e.user else ""
        return f"service installed: {e.service_name}{path}{by}{host}"
    if e.task_name and "scheduled-task" in action:
        by = f" by {e.user}" if e.user else ""
        return f"{action.replace('-', ' ')}: {e.task_name}{by}{host}"
    if e.pipe_name and action.startswith("pipe-"):
        return f"{actor} {action.replace('pipe-', 'pipe ')} {e.pipe_name}{host}"
    if e.script_block_text and action.startswith("powershell"):
        by = f" by {e.user}" if e.user else ""
        return f"powershell: {_short(e.script_block_text)}{by}{host}"
    if e.logon_type and e.event_type == "authentication" and action.startswith("logged-in"):
        src = f" from {e.source_ip}" if e.source_ip else ""
        return (f"{action.replace('-', ' ')} ({e.logon_type}) "
                f"{e.user or '?'}{host}{src}")
    return None


def build_activity_line(e: CanonicalEvent) -> str:
    """One-line human summary for the timeline row."""
    special = _artifact_line(e)
    if special:
        return special[:500]
    action = e.event_action or e.event_type or "event"
    bits = [action.replace("-", " ")]
    if e.process and "process" not in action:
        bits.append(f"— {e.process}")
    elif e.process and e.process_command_line:
        bits.append(f"— {e.process}")
    if e.user:
        bits.append(f"by {e.user}")
    if e.host:
        bits.append(f"on {e.host.split('.')[0]}")
    if e.source_ip and (e.event_type == "authentication" or not e.process):
        bits.append(f"from {e.source_ip}")
    if e.network and e.network.dns_question:
        bits.append(f"→ {e.network.dns_question}")
    elif e.destination_ip:
        bits.append(f"→ {e.destination_ip}")
    if e.outcome == "failure":
        bits.append("(FAILED)")
    return " ".join(bits)[:500]


def extract_entities(e: CanonicalEvent) -> list[ExtractedEntity]:
    """Deterministic entity extraction from a canonical event."""
    seen: set[tuple[str, str]] = set()
    out: list[ExtractedEntity] = []

    def add(kind: str, value):
        v = _clean(value)
        if not v or not isinstance(v, str):
            return
        v = v.lower() if kind in ("user", "host", "domain", "hash") else v
        if kind == "user" and (_MACHINE_ACCOUNT.search(v) or v in (
                "system", "local service", "network service", "-")):
            return
        if kind == "ip" and v in ("127.0.0.1", "::1", "0.0.0.0", "::"):
            return
        key = (kind, v)
        if key in seen:
            return
        seen.add(key)
        out.append(ExtractedEntity(kind=kind, value=v))  # type: ignore[arg-type]

    add("user", e.user)
    add("host", e.host)
    add("ip", e.source_ip)
    add("ip", e.destination_ip)
    add("process", e.process)
    add("process", e.parent_process)
    add("domain", e.network.dns_question if e.network else None)
    add("domain", e.destination_domain)
    if e.file_hash:
        add("hash", e.file_hash.sha256 or e.file_hash.sha1 or e.file_hash.md5)
    if e.network:
        for ip in e.network.dns_resolved_ips:
            add("ip", ip)
    add("process", e.target_process)
    if e.registry_path and _is_persistence_key(e.registry_path):
        add("registry", e.registry_path)
    add("service", e.service_name)
    if e.file_path and e.event_type == "file" and not _is_noise_path(e.file_path):
        add("file", e.file_path)
    return out


_PERSISTENCE_KEY = re.compile(
    r"\\(Run|RunOnce|RunServices|Winlogon|Image File Execution Options|"
    r"Services\\[^\\]+\\ImagePath|Shell Folders|Startup|AppInit_DLLs|"
    r"Explorer\\Shell|Environment\\UserInitMprLogonScript)(\\|$)", re.IGNORECASE)


def _is_persistence_key(path: str) -> bool:
    return bool(_PERSISTENCE_KEY.search(path))


def _is_noise_path(path: str) -> bool:
    low = path.lower()
    return any(x in low for x in ("\\appdata\\local\\microsoft\\windows\\inetcache",
                                  "\\windows\\prefetch\\", "\\$recycle.bin",
                                  "\\windows\\servicing\\", "\\winsxs\\"))


def _int(value):
    v = _clean(value)
    if v is None:
        return None
    try:
        if isinstance(v, str) and v.lower().startswith("0x"):
            return int(v, 16)
        return int(v)
    except (TypeError, ValueError):
        return None
