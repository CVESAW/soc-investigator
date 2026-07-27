"""
Transform the OTRF Security-Datasets (Mordor) APT29 / ATT&CK Evaluations capture
into Elastic Common Schema (ECS) documents.

Source format
-------------
The published dataset is newline-delimited JSON produced by NXLog
(`im_msvistalog`) forwarding to a Windows Event Collector. Every record is a
FLAT object of raw Windows event-log field names -- `Channel`, `EventID`,
`Hostname`, `Image`, `CommandLine`, `TargetUserName`, ... It is NOT ECS and it
is NOT winlogbeat output, so a real mapping step is required.

What this module produces
-------------------------
For each source record, one ECS document with:
  * `@timestamp`, `event.*`, `host.*`, `user.*`         -- always
  * `process.*` / `process.parent.*`                    -- process + Sysmon events
  * `source.*` / `destination.*` / `network.*` / `dns.*` -- network events
  * `file.*`, `dll.*`, `registry.*`                      -- artifact events
  * `powershell.*`                                       -- PowerShell channels
  * `related.user` / `related.hosts` / `related.ip` / `related.hash` -- pivot keys
  * `winlog.*` incl. `winlog.event_data.*`               -- lossless raw fields
  * `event.original`                                     -- the untouched source
                                                            record as a JSON string

Normalisation decisions (documented in DATASET.md):
  * `host.name`, `host.hostname`, `host.domain`, `user.name`, `user.domain` are
    lowercased. The corpus mixes `SCRANTON$` / `scranton` / `SCRANTON.dmevals.local`;
    without normalisation an analyst pivot on a user or host silently misses rows.
    Original casing is preserved under `winlog.event_data.*` and `event.original`.
  * `host.id` is SYNTHESISED (UUIDv5 of the FQDN). The capture contains no native
    host GUID. It is stable across reloads and across day1/day2.
  * Sysmon events take `user.*` from the `User` field (the process owner), not
    from `AccountName` (which is the Sysmon service account, always SYSTEM).
  * Logon events (4624/4625/4634/...) take `user.*` from the TARGET account,
    matching Elastic's own winlogbeat security module.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

ECS_VERSION = "8.11.0"

# Namespace for synthesised host.id values. Fixed constant => stable IDs.
_HOST_NS = uuid.UUID("6f0b5f2e-3d5f-5c9e-9a1e-2c0f2a7b41d3")

# Fields whose values arrive HTML-entity-encoded from the Windows event XML.
_UNESCAPE_FIELDS = frozenset({
    "CommandLine", "ParentCommandLine", "ScriptBlockText", "Payload",
    "ContextInfo", "PipeName", "Details", "Message", "QueryResults",
})

# Raw fields already promoted into first-class ECS fields; kept out of
# winlog.event_data to avoid doubling index size for no benefit.
_ENVELOPE_FIELDS = frozenset({
    "@timestamp", "@version", "Channel", "EventID", "Hostname", "SourceName",
    "ProviderGuid", "RecordNumber", "Task", "Opcode", "OpcodeValue", "Severity",
    "SeverityValue", "Keywords", "Version", "ExecutionProcessID", "ThreadID",
    "EventTime", "EventReceivedTime", "UtcTime", "SourceModuleName",
    "SourceModuleType", "host", "port", "tags", "Message", "Category",
})

_SYSMON = "microsoft-windows-sysmon/operational"
_SECURITY = "security"
_PS_OPER = "microsoft-windows-powershell/operational"
_PS_CLASSIC = "windows powershell"

# Logon events where the interesting principal is the TARGET account.
_TARGET_PRINCIPAL_EVENTS = {4624, 4625, 4634, 4647, 4768, 4769, 4771, 4776, 4627}

_LOGON_TYPE_NAMES = {
    "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service",
    "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
    "10": "RemoteInteractive", "11": "CachedInteractive",
}

# IANA protocol numbers seen in Windows Filtering Platform events (5156/5157/5158).
_IP_PROTO = {"1": "icmp", "6": "tcp", "17": "udp", "58": "ipv6-icmp"}

# %%14592 / %%14593 are the WFP direction constants.
_WFP_DIRECTION = {"%%14592": "inbound", "%%14593": "outbound"}


# ---------------------------------------------------------------------------
# event.category / event.type / event.action taxonomy
# ---------------------------------------------------------------------------
# (channel, event_id) -> (categories, types, action)
_TAXONOMY: dict[tuple[str, int], tuple[list[str], list[str], str]] = {
    # --- Sysmon -----------------------------------------------------------
    (_SYSMON, 1):  (["process"], ["start"], "process-created"),
    (_SYSMON, 2):  (["file"], ["change"], "file-creation-time-changed"),
    (_SYSMON, 3):  (["network"], ["connection", "start"], "network-connection"),
    (_SYSMON, 4):  (["process"], ["change"], "sysmon-state-changed"),
    (_SYSMON, 5):  (["process"], ["end"], "process-terminated"),
    (_SYSMON, 6):  (["driver"], ["start"], "driver-loaded"),
    (_SYSMON, 7):  (["library"], ["start"], "image-loaded"),
    (_SYSMON, 8):  (["process"], ["change"], "create-remote-thread"),
    (_SYSMON, 9):  (["process"], ["access"], "raw-access-read"),
    (_SYSMON, 10): (["process"], ["access"], "process-accessed"),
    (_SYSMON, 11): (["file"], ["creation"], "file-created"),
    (_SYSMON, 12): (["registry"], ["change"], "registry-key-created-or-deleted"),
    (_SYSMON, 13): (["registry"], ["change"], "registry-value-set"),
    (_SYSMON, 14): (["registry"], ["change"], "registry-key-or-value-renamed"),
    (_SYSMON, 15): (["file"], ["creation"], "file-stream-created"),
    (_SYSMON, 16): (["configuration"], ["change"], "sysmon-config-changed"),
    (_SYSMON, 17): (["file"], ["creation"], "pipe-created"),
    (_SYSMON, 18): (["file"], ["access"], "pipe-connected"),
    (_SYSMON, 19): (["process"], ["info"], "wmi-filter-registered"),
    (_SYSMON, 20): (["process"], ["info"], "wmi-consumer-registered"),
    (_SYSMON, 21): (["process"], ["info"], "wmi-binding-registered"),
    (_SYSMON, 22): (["network"], ["protocol", "info"], "dns-query"),
    (_SYSMON, 23): (["file"], ["deletion"], "file-deleted"),
    (_SYSMON, 24): (["process"], ["info"], "clipboard-changed"),
    (_SYSMON, 25): (["process"], ["change"], "process-tampering"),
    (_SYSMON, 26): (["file"], ["deletion"], "file-delete-detected"),

    # --- Security: authentication ----------------------------------------
    (_SECURITY, 4624): (["authentication", "session"], ["start"], "logged-in"),
    (_SECURITY, 4625): (["authentication"], ["start"], "logon-failed"),
    (_SECURITY, 4627): (["iam"], ["info"], "group-membership-enumerated"),
    (_SECURITY, 4634): (["authentication", "session"], ["end"], "logged-out"),
    (_SECURITY, 4647): (["authentication", "session"], ["end"], "logged-out"),
    (_SECURITY, 4648): (["authentication"], ["start"], "logged-in-explicit"),
    (_SECURITY, 4672): (["iam"], ["admin"], "special-privileges-assigned"),
    (_SECURITY, 4768): (["authentication"], ["start"], "kerberos-tgt-requested"),
    (_SECURITY, 4769): (["authentication"], ["start"], "kerberos-service-ticket-requested"),
    (_SECURITY, 4771): (["authentication"], ["start"], "kerberos-preauth-failed"),
    (_SECURITY, 4776): (["authentication"], ["start"], "credential-validated"),

    # --- Security: process -----------------------------------------------
    (_SECURITY, 4688): (["process"], ["start"], "process-created"),
    (_SECURITY, 4689): (["process"], ["end"], "process-terminated"),
    (_SECURITY, 4673): (["process"], ["info"], "privileged-service-called"),

    # --- Security: account / group management ----------------------------
    (_SECURITY, 4720): (["iam"], ["user", "creation"], "user-account-created"),
    (_SECURITY, 4722): (["iam"], ["user", "change"], "user-account-enabled"),
    (_SECURITY, 4724): (["iam"], ["user", "change"], "password-reset-attempted"),
    (_SECURITY, 4728): (["iam"], ["group", "change"], "user-added-to-global-group"),
    (_SECURITY, 4732): (["iam"], ["group", "change"], "user-added-to-local-group"),
    (_SECURITY, 4798): (["iam"], ["user", "info"], "user-local-group-membership-enumerated"),
    (_SECURITY, 4799): (["iam"], ["group", "info"], "security-group-membership-enumerated"),
    (_SECURITY, 4662): (["iam"], ["access"], "directory-object-operation"),
    (_SECURITY, 4670): (["iam"], ["change"], "object-permissions-changed"),
    (_SECURITY, 4674): (["iam"], ["access"], "privileged-object-operation"),
    (_SECURITY, 4703): (["iam"], ["change"], "user-right-adjusted"),
    (_SECURITY, 5379): (["iam"], ["info"], "credential-manager-credentials-read"),

    # --- Security: object access / files ---------------------------------
    (_SECURITY, 4656): (["file"], ["access"], "object-handle-requested"),
    (_SECURITY, 4658): (["file"], ["end"], "object-handle-closed"),
    (_SECURITY, 4660): (["file"], ["deletion"], "object-deleted"),
    (_SECURITY, 4661): (["file"], ["access"], "object-handle-requested"),
    (_SECURITY, 4663): (["file"], ["access"], "object-accessed"),
    (_SECURITY, 4664): (["file"], ["creation"], "hard-link-created"),
    (_SECURITY, 4690): (["process"], ["info"], "object-handle-duplicated"),
    (_SECURITY, 5140): (["file"], ["access"], "network-share-accessed"),
    (_SECURITY, 5142): (["file"], ["creation"], "network-share-added"),
    (_SECURITY, 5145): (["file"], ["access"], "network-share-object-checked"),

    # --- Security: Windows Filtering Platform ----------------------------
    (_SECURITY, 5154): (["network"], ["allowed"], "wfp-listen-permitted"),
    (_SECURITY, 5156): (["network"], ["connection", "allowed"], "wfp-connection-permitted"),
    (_SECURITY, 5157): (["network"], ["connection", "denied"], "wfp-connection-blocked"),
    (_SECURITY, 5158): (["network"], ["allowed"], "wfp-bind-permitted"),

    # --- Security: services, tasks, audit policy -------------------------
    (_SECURITY, 4697): (["process", "configuration"], ["installation"], "service-installed"),
    (_SECURITY, 4698): (["configuration"], ["creation"], "scheduled-task-created"),
    (_SECURITY, 4699): (["configuration"], ["deletion"], "scheduled-task-deleted"),
    (_SECURITY, 4702): (["configuration"], ["change"], "scheduled-task-updated"),
    (_SECURITY, 4657): (["registry"], ["change"], "registry-value-modified"),
    (_SECURITY, 4719): (["configuration"], ["change"], "audit-policy-changed"),
    (_SECURITY, 1102): (["configuration"], ["deletion"], "audit-log-cleared"),
    (_SECURITY, 4608): (["host"], ["start"], "windows-starting-up"),
    (_SECURITY, 4609): (["host"], ["end"], "windows-shutting-down"),
    (_SECURITY, 4611): (["configuration"], ["info"], "trusted-logon-process-registered"),
    (_SECURITY, 4622): (["configuration"], ["info"], "security-package-loaded"),

    # --- Security: Windows Filtering Platform bookkeeping ----------------
    (_SECURITY, 5441): (["configuration"], ["info"], "wfp-filter-present-at-startup"),
    (_SECURITY, 5444): (["configuration"], ["info"], "wfp-provider-context-present-at-startup"),
    (_SECURITY, 5446): (["configuration"], ["change"], "wfp-callout-changed"),
    (_SECURITY, 5447): (["configuration"], ["change"], "wfp-filter-changed"),

    # --- PowerShell -------------------------------------------------------
    (_PS_OPER, 4103): (["process"], ["info"], "powershell-pipeline-executed"),
    (_PS_OPER, 4104): (["process"], ["info"], "powershell-script-block-logged"),
    (_PS_OPER, 4100): (["process"], ["error"], "powershell-error"),
    (_PS_OPER, 40961): (["process"], ["start"], "powershell-console-started"),
    (_PS_OPER, 40962): (["process"], ["start"], "powershell-console-ready"),
    (_PS_OPER, 53504): (["process"], ["info"], "powershell-named-pipe-ready"),
    (_PS_CLASSIC, 400): (["process"], ["start"], "powershell-engine-started"),
    (_PS_CLASSIC, 403): (["process"], ["end"], "powershell-engine-stopped"),
    (_PS_CLASSIC, 600): (["process"], ["info"], "powershell-provider-lifecycle"),
    (_PS_CLASSIC, 800): (["process"], ["info"], "powershell-pipeline-executed"),
}

_DATASET_BY_CHANNEL = {
    _SYSMON: "windows.sysmon_operational",
    _SECURITY: "windows.security",
    _PS_OPER: "windows.powershell_operational",
    _PS_CLASSIC: "windows.powershell",
    "system": "windows.system",
    "microsoft-windows-wmi-activity/operational": "windows.wmi_activity",
}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _clean(value):
    """Windows writes '-' for "not applicable". Treat it and '' as missing."""
    if value is None:
        return None
    if isinstance(value, str):
        v = value.strip()
        if v in ("", "-", "N/A", "NULL"):
            return None
        return v
    return value


def _lower(value):
    v = _clean(value)
    return v.lower() if isinstance(v, str) else v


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


def _basename(path):
    p = _clean(path)
    if not p:
        return None
    return re.split(r"[\\/]", p)[-1] or None


def _dirname(path):
    p = _clean(path)
    if not p:
        return None
    parts = re.split(r"([\\/])", p)
    if len(parts) < 3:
        return None
    return "".join(parts[:-2]) or None


def _extension(path):
    name = _basename(path)
    if not name or "." not in name[1:]:
        return None
    return name.rsplit(".", 1)[-1].lower() or None


def _parse_hashes(raw):
    """'SHA1=AAA,MD5=BBB,SHA256=CCC,IMPHASH=DDD' -> dict of lowercase hashes."""
    out = {}
    v = _clean(raw)
    if not v:
        return out
    for part in v.split(","):
        if "=" not in part:
            continue
        k, _, val = part.partition("=")
        val = val.strip().lower()
        if val and val != "-":
            out[k.strip().upper()] = val
    return out


def _split_domain_user(value):
    """'DMEVALS\\pbeesly' or 'pbeesly@DMEVALS.LOCAL' -> (domain, name)."""
    v = _clean(value)
    if not v:
        return None, None
    if "\\" in v:
        domain, _, name = v.partition("\\")
        return _lower(domain), _lower(name)
    if "@" in v:
        name, _, domain = v.partition("@")
        return _lower(domain), _lower(name)
    return None, _lower(v)


_IPV4_MAPPED = re.compile(r"^::ffff:(\d+\.\d+\.\d+\.\d+)$", re.I)


def _ip(value):
    """Normalise an IP. Returns None for placeholders Windows emits."""
    v = _clean(value)
    if not v:
        return None
    v = v.strip("[]")
    if v in ("::", "0.0.0.0", "*"):
        return None
    m = _IPV4_MAPPED.match(v)
    if m:
        return m.group(1)
    # Drop IPv6 zone identifiers (fe80::1%12) -- the `ip` field type rejects them.
    if "%" in v:
        v = v.split("%", 1)[0]
    return v


def _device_path_to_windows(path):
    r"""'\device\harddiskvolume4\windows\system32\dns.exe' -> 'harddiskvolume4\...'.

    WFP events report NT device paths. There is no reliable volume->drive-letter
    mapping in the capture, so the leading \device\ prefix is stripped and the
    result is documented as device-relative.
    """
    p = _clean(path)
    if not p:
        return None
    return re.sub(r"^\\device\\", "", p, flags=re.I)


def _set(doc: dict, dotted: str, value):
    """Set a dotted path, skipping None/empty. Never creates empty containers."""
    if value is None or value == "" or value == []:
        return
    parts = dotted.split(".")
    node = doc
    for part in parts[:-1]:
        node = node.setdefault(part, {})
        if not isinstance(node, dict):  # pragma: no cover - defensive
            return
    node[parts[-1]] = value


def _add_related(related: dict, kind: str, value):
    if value is None or value == "":
        return
    related.setdefault(kind, set()).add(value)


def host_id_for(fqdn: str) -> str:
    """Deterministic synthetic host.id. Stable across reloads and datasets."""
    return str(uuid.uuid5(_HOST_NS, fqdn.lower()))


def _parse_ts(value, fmt_has_frac=True):
    """Parse Sysmon 'UtcTime' ('2020-05-02 02:55:56.157') as UTC."""
    v = _clean(value)
    if not v:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(v, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _parse_iso(value):
    v = _clean(value)
    if not v:
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + \
        f"{dt.microsecond // 1000:03d}Z"


# ---------------------------------------------------------------------------
# PowerShell parsing
# ---------------------------------------------------------------------------

_PS_CONTEXT_RE = re.compile(r"^\s*([A-Za-z ]+?)\s*=\s*(.*)$")
_PS800_KV_RE = re.compile(r"^\t([A-Za-z]+)=(.*)$", re.M)
_PS_INVOCATION_RE = re.compile(r"^(CommandInvocation|ParameterBinding|NonTerminatingError)"
                               r"\(([^)]*)\):\s*(.*)$", re.M)


def _parse_ps_context_info(text):
    """Parse the 4103 `ContextInfo` block ('        Key = Value' per line)."""
    out = {}
    for line in (text or "").splitlines():
        m = _PS_CONTEXT_RE.match(line)
        if m:
            key, val = m.group(1).strip(), m.group(2).strip()
            if val:
                out[key] = val
    return out


def _parse_ps800_message(text):
    """Parse the classic-channel event 800 message body into a key/value dict."""
    out = {}
    for m in _PS800_KV_RE.finditer(text or ""):
        val = m.group(2).strip()
        if val:
            out[m.group(1)] = val
    cmd = re.search(r"Pipeline execution details for command line:\s*(.*?)\r?\n\r?\n",
                    text or "", re.S)
    if cmd:
        value = cmd.group(1).strip().rstrip(".").strip()
        if value:
            out["_CommandText"] = value
    return out


def _parse_ps_invocation_details(payload, limit=25):
    """Turn the 4103 `Payload` block into structured invocation details."""
    details = []
    for m in _PS_INVOCATION_RE.finditer(payload or ""):
        details.append({
            "type": m.group(1),
            "name": m.group(2).strip() or None,
            "value": m.group(3).strip()[:2048] or None,
        })
        if len(details) >= limit:
            break
    return [{k: v for k, v in d.items() if v} for d in details]


# ---------------------------------------------------------------------------
# main transform
# ---------------------------------------------------------------------------

class Apt29Transformer:
    """Stateless-per-record ECS transformer for the APT29 Mordor capture."""

    def __init__(self, dataset_name: str, source_file: str,
                 include_original: bool = True,
                 time_shift: timedelta | None = None):
        self.dataset_name = dataset_name
        self.source_file = source_file
        self.include_original = include_original
        self.time_shift = time_shift or timedelta(0)
        self.stats = {"in": 0, "out": 0, "skipped_unparseable": 0, "no_timestamp": 0}

    # -- entry point --------------------------------------------------------

    def transform_line(self, line: str):
        """str (one NDJSON record) -> (doc_id, ecs_doc) or None."""
        line = line.strip()
        if not line:
            return None
        self.stats["in"] += 1
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            self.stats["skipped_unparseable"] += 1
            return None
        if not isinstance(raw, dict):
            self.stats["skipped_unparseable"] += 1
            return None

        # Deterministic document id from the *untransformed* record. Re-running
        # the loader re-generates identical ids, so a second run overwrites in
        # place instead of duplicating. Exact duplicate records collapse; two
        # genuinely distinct events never collide.
        canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False)
        doc_id = hashlib.sha1(canonical.encode("utf-8")).hexdigest()

        doc = self._build(raw, doc_id, canonical)
        if doc is None:
            return None
        self.stats["out"] += 1
        return doc_id, doc

    # -- internals ----------------------------------------------------------

    def _build(self, raw: dict, doc_id: str, canonical: str):
        # Decode HTML entities in the text-bearing fields up front.
        rec = dict(raw)
        for key in _UNESCAPE_FIELDS:
            if isinstance(rec.get(key), str):
                rec[key] = html.unescape(rec[key])

        channel = (_clean(rec.get("Channel")) or "unknown").lower()
        event_id = _int(rec.get("EventID"))
        doc: dict = {}
        related: dict[str, set] = {}

        # ---------------- timestamps ----------------
        # Sysmon reports the true event time in UtcTime. Everything else only
        # has the collector's receipt time (@timestamp), which trails the real
        # event by 1-3 seconds.
        ts = _parse_ts(rec.get("UtcTime")) or _parse_iso(rec.get("@timestamp"))
        collected = _parse_iso(rec.get("@timestamp"))
        if ts is None:
            self.stats["no_timestamp"] += 1
            return None
        ts += self.time_shift
        _set(doc, "@timestamp", _iso(ts))
        if collected:
            _set(doc, "event.created", _iso(collected + self.time_shift))

        _set(doc, "ecs.version", ECS_VERSION)
        _set(doc, "event.id", doc_id)
        _set(doc, "event.kind", "event")
        _set(doc, "event.module", "windows")
        _set(doc, "event.dataset",
             _DATASET_BY_CHANNEL.get(channel, "windows." + re.sub(r"[^a-z0-9]+", "_", channel)))
        _set(doc, "event.code", str(event_id) if event_id is not None else None)
        _set(doc, "event.provider", _clean(rec.get("SourceName")))
        _set(doc, "event.sequence", _int(rec.get("RecordNumber")))
        _set(doc, "event.severity", _int(rec.get("SeverityValue")))
        _set(doc, "message", _clean(rec.get("Message")))
        _set(doc, "tags", ["apt29", "attack-evals", "mordor"])

        categories, types, action = _TAXONOMY.get(
            (channel, event_id), (["host"], ["info"], f"{channel}-{event_id}"))
        _set(doc, "event.category", list(categories))
        _set(doc, "event.type", list(types))
        _set(doc, "event.action", action)

        event_type_raw = _clean(rec.get("EventType"))
        if event_type_raw == "AUDIT_FAILURE" or event_id == 4625:
            _set(doc, "event.outcome", "failure")
        elif event_type_raw == "AUDIT_SUCCESS":
            _set(doc, "event.outcome", "success")

        # ---------------- host ----------------
        fqdn = _lower(rec.get("Hostname"))
        if fqdn:
            short, _, domain = fqdn.partition(".")
            _set(doc, "host.name", fqdn)
            _set(doc, "host.hostname", short)
            _set(doc, "host.domain", domain or None)
            _set(doc, "host.id", host_id_for(fqdn))
            _set(doc, "host.os.family", "windows")
            _set(doc, "host.os.platform", "windows")
            _set(doc, "host.os.type", "windows")
            _add_related(related, "hosts", fqdn)
            _add_related(related, "hosts", short)

        # ---------------- winlog envelope ----------------
        _set(doc, "winlog.channel", _clean(rec.get("Channel")))
        _set(doc, "winlog.event_id", str(event_id) if event_id is not None else None)
        _set(doc, "winlog.record_id", _int(rec.get("RecordNumber")))
        _set(doc, "winlog.provider_name", _clean(rec.get("SourceName")))
        _set(doc, "winlog.provider_guid", _clean(rec.get("ProviderGuid")))
        _set(doc, "winlog.computer_name", _clean(rec.get("Hostname")))
        _set(doc, "winlog.task", _clean(rec.get("Category")) or _clean(rec.get("Task")))
        _set(doc, "winlog.opcode", _clean(rec.get("Opcode")))
        _set(doc, "winlog.version", _int(rec.get("Version")))
        _set(doc, "winlog.activity_id", _clean(rec.get("ActivityID")))
        _set(doc, "winlog.process.pid", _int(rec.get("ExecutionProcessID")))
        _set(doc, "winlog.process.thread.id", _int(rec.get("ThreadID")))
        _set(doc, "winlog.user.identifier", _clean(rec.get("UserID")))
        _set(doc, "winlog.user.name", _clean(rec.get("AccountName")))
        _set(doc, "winlog.user.domain", _clean(rec.get("Domain")))
        _set(doc, "winlog.user.type", _clean(rec.get("AccountType")))

        event_data = {k: v for k, v in rec.items()
                      if k not in _ENVELOPE_FIELDS and v not in (None, "", "-")}
        if event_data:
            _set(doc, "winlog.event_data",
                 {k: (v if isinstance(v, str) else json.dumps(v)
                      if isinstance(v, (dict, list)) else str(v))[:2048]
                  for k, v in event_data.items()})

        # ---------------- principal ----------------
        self._apply_user(doc, rec, channel, event_id, related)

        # ---------------- per-family enrichment ----------------
        if channel == _SYSMON:
            self._sysmon(doc, rec, event_id, related)
        elif channel == _SECURITY:
            self._security(doc, rec, event_id, related)
        elif channel in (_PS_OPER, _PS_CLASSIC):
            self._powershell(doc, rec, channel, event_id, related)

        # ---------------- pivot keys ----------------
        for kind, values in related.items():
            cleaned = sorted({v for v in values if v})
            if cleaned:
                _set(doc, f"related.{kind}", cleaned)

        # ---------------- provenance ----------------
        _set(doc, "soc.dataset", self.dataset_name)
        _set(doc, "soc.dataset_kind", "real-capture")
        _set(doc, "soc.source_file", self.source_file)
        shift = int(self.time_shift.total_seconds())
        if shift:
            _set(doc, "soc.time_shift_seconds", shift)
        if self.include_original:
            _set(doc, "event.original", canonical)

        return doc

    # -- principal ----------------------------------------------------------

    def _apply_user(self, doc, rec, channel, event_id, related):
        name = domain = sid = None

        if channel == _SYSMON:
            # `User` is the process owner. `AccountName` is the Sysmon service
            # identity (always SYSTEM) and must not be used as the actor.
            domain, name = _split_domain_user(rec.get("User"))
        elif event_id in _TARGET_PRINCIPAL_EVENTS:
            name = _lower(rec.get("TargetUserName"))
            domain = _lower(rec.get("TargetDomainName"))
            sid = _clean(rec.get("TargetUserSid"))
            # 'user@REALM' arrives in the Kerberos events.
            if name and "@" in name:
                domain2, name = _split_domain_user(name)
                domain = domain or domain2
        else:
            name = _lower(rec.get("SubjectUserName"))
            domain = _lower(rec.get("SubjectDomainName"))
            sid = _clean(rec.get("SubjectUserSid"))
            if not name:
                domain, name = _split_domain_user(rec.get("User"))
            if not name:
                name = _lower(rec.get("AccountName"))
                domain = domain or _lower(rec.get("Domain"))
            if not sid:
                sid = _clean(rec.get("UserID"))

        _set(doc, "user.name", name)
        _set(doc, "user.domain", domain)
        _set(doc, "user.id", sid)
        _add_related(related, "user", name)

        # Secondary principals: keep both sides of the event addressable.
        if event_id in _TARGET_PRINCIPAL_EVENTS:
            # The subject of a logon event is the account that *requested* the
            # logon (usually a machine account or SYSTEM). ECS has no field that
            # means that -- `user.effective` means "privileges assumed", which
            # this is not -- so it stays in winlog.event_data.SubjectUserName
            # and is made pivotable through related.user only.
            subj = _lower(rec.get("SubjectUserName"))
            if subj and subj != name:
                _add_related(related, "user", subj)
        else:
            tgt = _lower(rec.get("TargetUserName"))
            if tgt and tgt != name:
                _set(doc, "user.target.name", tgt)
                _set(doc, "user.target.domain", _lower(rec.get("TargetDomainName")))
                _set(doc, "user.target.id", _clean(rec.get("TargetUserSid")))
                _add_related(related, "user", tgt)

    # -- Sysmon -------------------------------------------------------------

    def _sysmon(self, doc, rec, event_id, related):
        image = _clean(rec.get("Image"))
        if image:
            _set(doc, "process.executable", image)
            _set(doc, "process.name", _basename(image))
        _set(doc, "process.entity_id", _clean(rec.get("ProcessGuid")))
        _set(doc, "process.pid", _int(rec.get("ProcessId")))

        if event_id == 1:
            cmdline = _clean(rec.get("CommandLine"))
            _set(doc, "process.command_line", cmdline)
            _set(doc, "process.working_directory", _clean(rec.get("CurrentDirectory")))
            _set(doc, "process.start", doc.get("@timestamp"))
            _set(doc, "process.pe.original_file_name", _clean(rec.get("OriginalFileName")))
            _set(doc, "process.pe.company", _clean(rec.get("Company")))
            _set(doc, "process.pe.product", _clean(rec.get("Product")))
            _set(doc, "process.pe.description", _clean(rec.get("Description")))
            _set(doc, "process.pe.file_version", _clean(rec.get("FileVersion")))
            parent = _clean(rec.get("ParentImage"))
            _set(doc, "process.parent.executable", parent)
            _set(doc, "process.parent.name", _basename(parent))
            _set(doc, "process.parent.command_line", _clean(rec.get("ParentCommandLine")))
            _set(doc, "process.parent.pid", _int(rec.get("ParentProcessId")))
            _set(doc, "process.parent.entity_id", _clean(rec.get("ParentProcessGuid")))
            _set(doc, "winlog.logon.id", _clean(rec.get("LogonId")))
            self._hashes(doc, rec.get("Hashes"), "process", related)

        elif event_id == 5:
            _set(doc, "process.end", doc.get("@timestamp"))

        elif event_id == 3:
            initiated = str(rec.get("Initiated", "")).lower() == "true"
            _set(doc, "network.transport", _lower(rec.get("Protocol")))
            _set(doc, "network.direction", "egress" if initiated else "ingress")
            _set(doc, "network.type",
                 "ipv6" if str(rec.get("SourceIsIpv6", "")).lower() == "true" else "ipv4")
            src, dst = _ip(rec.get("SourceIp")), _ip(rec.get("DestinationIp"))
            _set(doc, "source.ip", src)
            _set(doc, "source.port", _int(rec.get("SourcePort")))
            _set(doc, "source.domain", _lower(rec.get("SourceHostname")))
            _set(doc, "destination.ip", dst)
            _set(doc, "destination.port", _int(rec.get("DestinationPort")))
            _set(doc, "destination.domain", _lower(rec.get("DestinationHostname")))
            _add_related(related, "ip", src)
            _add_related(related, "ip", dst)
            # The initiating host owns the source address of an outbound flow.
            if initiated and src:
                _set(doc, "host.ip", src)

        elif event_id == 22:
            qname = _lower(rec.get("QueryName"))
            _set(doc, "network.protocol", "dns")
            _set(doc, "dns.type", "answer")
            _set(doc, "dns.question.name", qname)
            _set(doc, "dns.response_code",
                 "NOERROR" if _clean(rec.get("QueryStatus")) == "0" else
                 f"STATUS_{_clean(rec.get('QueryStatus'))}")
            results = _clean(rec.get("QueryResults")) or ""
            answers, resolved = [], []
            for token in results.split(";"):
                token = token.strip()
                if not token or token == "-":
                    continue
                token = re.sub(r"^type:\s*\d+\s+", "", token, flags=re.I)
                ip = _ip(token)
                if ip and re.match(r"^[0-9a-f:.]+$", ip, re.I) and (":" in ip or "." in ip
                                                                    and ip.count(".") == 3):
                    resolved.append(ip)
                    answers.append({"data": ip, "type": "AAAA" if ":" in ip else "A"})
                else:
                    answers.append({"data": token, "type": "CNAME"})
            if answers:
                _set(doc, "dns.answers", answers)
            if resolved:
                _set(doc, "dns.resolved_ip", resolved)
                for ip in resolved:
                    _add_related(related, "ip", ip)
            _add_related(related, "hosts", qname)

        elif event_id in (11, 23, 26, 2, 15):
            target = _clean(rec.get("TargetFilename"))
            _set(doc, "file.path", target)
            _set(doc, "file.name", _basename(target))
            _set(doc, "file.directory", _dirname(target))
            _set(doc, "file.extension", _extension(target))
            created = _parse_ts(rec.get("CreationUtcTime"))
            if created:
                _set(doc, "file.created", _iso(created + self.time_shift))
            self._hashes(doc, rec.get("Hashes"), "file", related)

        elif event_id == 7:
            loaded = _clean(rec.get("ImageLoaded"))
            _set(doc, "dll.path", loaded)
            _set(doc, "dll.name", _basename(loaded))
            self._hashes(doc, rec.get("Hashes"), "dll", related)

        elif event_id in (12, 13, 14):
            target = _clean(rec.get("TargetObject"))
            _set(doc, "registry.path", target)
            if target:
                hive, _, rest = target.partition("\\")
                _set(doc, "registry.hive", hive)
                _set(doc, "registry.key", rest or None)
                if event_id == 13:
                    _set(doc, "registry.value", target.rsplit("\\", 1)[-1])
            details = _clean(rec.get("Details"))
            if details:
                _set(doc, "registry.data.strings", [details[:2048]])

        elif event_id in (17, 18):
            pipe = _clean(rec.get("PipeName"))
            _set(doc, "file.name", pipe)
            _set(doc, "file.path", pipe)

        elif event_id in (8, 10):
            # Source process is the actor; the target process stays addressable
            # via winlog.event_data.TargetImage / TargetProcessGUID.
            src_image = _clean(rec.get("SourceImage"))
            if src_image:
                _set(doc, "process.executable", src_image)
                _set(doc, "process.name", _basename(src_image))
            _set(doc, "process.entity_id",
                 _clean(rec.get("SourceProcessGUID")) or _clean(rec.get("SourceProcessGuid")))
            _set(doc, "process.pid", _int(rec.get("SourceProcessId")))

        elif event_id == 9:
            _set(doc, "file.path", _clean(rec.get("Device")))

    # -- Security channel ---------------------------------------------------

    def _security(self, doc, rec, event_id, related):
        if event_id in (4624, 4625, 4634, 4647, 4648, 4768, 4769, 4771, 4776):
            src_ip = _ip(rec.get("IpAddress"))
            _set(doc, "source.ip", src_ip)
            _set(doc, "source.port", _int(rec.get("IpPort")))
            _add_related(related, "ip", src_ip)
            workstation = _lower(rec.get("WorkstationName"))
            _set(doc, "source.domain", workstation)
            _add_related(related, "hosts", workstation)
            logon_type = _clean(rec.get("LogonType"))
            _set(doc, "winlog.logon.type", _LOGON_TYPE_NAMES.get(logon_type, logon_type))
            _set(doc, "winlog.logon.id",
                 _clean(rec.get("TargetLogonId")) or _clean(rec.get("SubjectLogonId")))
            _set(doc, "winlog.event_data.AuthenticationPackageName",
                 _clean(rec.get("AuthenticationPackageName")))
            _set(doc, "winlog.event_data.LogonProcessName",
                 _clean(rec.get("LogonProcessName")))
            if event_id == 4625:
                _set(doc, "winlog.logon.failure.status", _clean(rec.get("Status")))
                _set(doc, "winlog.logon.failure.sub_status", _clean(rec.get("SubStatus")))
            proc = _clean(rec.get("ProcessName"))
            if proc:
                _set(doc, "process.executable", proc)
                _set(doc, "process.name", _basename(proc))
            if event_id == 4648:
                _set(doc, "destination.domain", _lower(rec.get("TargetServerName")))

        elif event_id == 4688:
            new_proc = _clean(rec.get("NewProcessName"))
            _set(doc, "process.executable", new_proc)
            _set(doc, "process.name", _basename(new_proc))
            _set(doc, "process.command_line", _clean(rec.get("CommandLine")))
            _set(doc, "process.pid", _int(rec.get("NewProcessId")))
            _set(doc, "process.start", doc.get("@timestamp"))
            parent = _clean(rec.get("ParentProcessName"))
            _set(doc, "process.parent.executable", parent)
            _set(doc, "process.parent.name", _basename(parent))
            # In 4688 `ProcessId` is the *creator's* pid, not the new process's.
            _set(doc, "process.parent.pid", _int(rec.get("ProcessId")))
            _set(doc, "winlog.logon.id", _clean(rec.get("SubjectLogonId")))

        elif event_id in (4689, 4673):
            proc = _clean(rec.get("ProcessName"))
            _set(doc, "process.executable", proc)
            _set(doc, "process.name", _basename(proc))
            _set(doc, "process.pid", _int(rec.get("ProcessId")))
            if event_id == 4689:
                _set(doc, "process.end", doc.get("@timestamp"))
                _set(doc, "process.exit_code", _int(rec.get("Status")))

        elif event_id in (5154, 5156, 5157, 5158):
            app = _device_path_to_windows(rec.get("Application"))
            if app:
                _set(doc, "process.executable", app)
                _set(doc, "process.name", _basename(app))
            _set(doc, "process.pid", _int(rec.get("ProcessId")))
            src, dst = _ip(rec.get("SourceAddress")), _ip(rec.get("DestAddress"))
            _set(doc, "source.ip", src)
            _set(doc, "source.port", _int(rec.get("SourcePort")))
            _set(doc, "destination.ip", dst)
            _set(doc, "destination.port", _int(rec.get("DestPort")))
            _set(doc, "network.transport", _IP_PROTO.get(_clean(rec.get("Protocol"))))
            direction = _WFP_DIRECTION.get(_clean(rec.get("Direction")))
            if direction:
                _set(doc, "network.direction",
                     "ingress" if direction == "inbound" else "egress")
            _add_related(related, "ip", src)
            _add_related(related, "ip", dst)

        elif event_id in (4656, 4658, 4660, 4663, 5140, 5142, 5145):
            target = _clean(rec.get("ObjectName")) or _clean(rec.get("ShareLocalPath")) \
                or _clean(rec.get("RelativeTargetName"))
            if target:
                _set(doc, "file.path", target)
                _set(doc, "file.name", _basename(target))
                _set(doc, "file.directory", _dirname(target))
                _set(doc, "file.extension", _extension(target))
            proc = _clean(rec.get("ProcessName"))
            if proc:
                _set(doc, "process.executable", proc)
                _set(doc, "process.name", _basename(proc))
            _set(doc, "process.pid", _int(rec.get("ProcessId")))
            _add_related(related, "ip", _ip(rec.get("IpAddress")))

        elif event_id == 4697:
            svc = _clean(rec.get("ServiceName"))
            _set(doc, "service.name", svc)
            _set(doc, "service.type", _clean(rec.get("ServiceType")))
            image = _clean(rec.get("ServiceFileName"))
            if image:
                _set(doc, "process.executable", image)
                _set(doc, "process.command_line", image)
                _set(doc, "process.name", _basename(image))

    # -- PowerShell ---------------------------------------------------------

    def _powershell(self, doc, rec, channel, event_id, related):
        _set(doc, "process.name", "powershell.exe")
        _set(doc, "powershell.sequence", _int(rec.get("MessageNumber")))
        _set(doc, "powershell.total", _int(rec.get("MessageTotal")))
        _set(doc, "powershell.id", _clean(rec.get("ActivityID")))

        if event_id == 4104:
            script = _clean(rec.get("ScriptBlockText"))
            _set(doc, "powershell.file.script_block_text", script)
            _set(doc, "powershell.file.script_block_id", _clean(rec.get("ScriptBlockId")))
            path = _clean(rec.get("Path"))
            if path:
                _set(doc, "file.path", path)
                _set(doc, "file.name", _basename(path))
            if script and not doc.get("message"):
                _set(doc, "message", script[:8192])

        elif event_id == 4103:
            payload = _clean(rec.get("Payload"))
            ctx = _parse_ps_context_info(rec.get("ContextInfo"))
            _set(doc, "powershell.command.value", payload)
            details = _parse_ps_invocation_details(payload)
            if details:
                _set(doc, "powershell.command.invocation_details", details)
            _set(doc, "powershell.command.name", ctx.get("Command Name"))
            _set(doc, "powershell.command.type", ctx.get("Command Type"))
            _set(doc, "powershell.command.path", ctx.get("Command Path"))
            _set(doc, "powershell.engine.version", ctx.get("Engine Version"))
            _set(doc, "powershell.process.executable_version", ctx.get("Host Version"))
            _set(doc, "powershell.runspace_id", ctx.get("Runspace ID"))
            _set(doc, "powershell.pipeline_id", ctx.get("Pipeline ID"))
            _set(doc, "powershell.sequence", _int(ctx.get("Sequence Number"))
                 or _int(rec.get("MessageNumber")))
            host_app = ctx.get("Host Application")
            if host_app:
                _set(doc, "process.command_line", host_app)
            script_name = ctx.get("Script Name")
            if script_name:
                _set(doc, "file.path", script_name)
                _set(doc, "file.name", _basename(script_name))
            # ContextInfo carries the real principal for remoting sessions.
            ctx_domain, ctx_user = _split_domain_user(ctx.get("User"))
            if ctx_user and not doc.get("user", {}).get("name"):
                _set(doc, "user.name", ctx_user)
                _set(doc, "user.domain", ctx_domain)
            _add_related(related, "user", ctx_user)
            cdomain, cuser = _split_domain_user(ctx.get("Connected User"))
            if cuser:
                _set(doc, "powershell.connected_user.name", cuser)
                _set(doc, "powershell.connected_user.domain", cdomain)
                _add_related(related, "user", cuser)
            if payload and not doc.get("message"):
                _set(doc, "message", payload[:8192])

        elif channel == _PS_CLASSIC:
            # The classic channel puts everything in the rendered message body.
            kv = _parse_ps800_message(rec.get("Message"))
            _set(doc, "powershell.engine.version", kv.get("EngineVersion"))
            _set(doc, "powershell.process.executable_version", kv.get("HostVersion"))
            _set(doc, "powershell.runspace_id", kv.get("RunspaceId"))
            _set(doc, "powershell.pipeline_id", kv.get("PipelineId"))
            _set(doc, "powershell.sequence", _int(kv.get("SequenceNumber")))
            command = kv.get("CommandLine") or kv.get("_CommandText")
            _set(doc, "powershell.command.value", command)
            host_app = kv.get("HostApplication")
            if host_app:
                _set(doc, "process.command_line", host_app)
            script_name = kv.get("ScriptName")
            if script_name:
                _set(doc, "file.path", script_name)
                _set(doc, "file.name", _basename(script_name))
            kdomain, kuser = _split_domain_user(kv.get("UserId"))
            if kuser:
                _set(doc, "user.name", kuser)
                _set(doc, "user.domain", kdomain)
                _add_related(related, "user", kuser)

        exe = doc.get("process", {}).get("executable")
        if not exe:
            _set(doc, "process.executable",
                 r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")

    # -- shared -------------------------------------------------------------

    @staticmethod
    def _hashes(doc, raw, prefix, related):
        parsed = _parse_hashes(raw)
        for algo, field in (("MD5", "md5"), ("SHA1", "sha1"), ("SHA256", "sha256")):
            value = parsed.get(algo)
            if value:
                _set(doc, f"{prefix}.hash.{field}", value)
                _add_related(related, "hash", value)
        if parsed.get("IMPHASH"):
            _set(doc, f"{prefix}.pe.imphash", parsed["IMPHASH"])
            _add_related(related, "hash", parsed["IMPHASH"])
