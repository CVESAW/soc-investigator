"""
Investigative intent templates -- the seed of the playbook/query library
(Part 10 / 11).

Each template describes one investigative angle: when it applies to an event,
what entities it needs, what question it asks, and why. Templates are
SIEM-agnostic; they produce QueryIntent objects that adapters translate.

Coverage tracking (Part 2) is defined in terms of these templates: an event's
applicable templates are computed from its populated fields, and a template
that has produced a query for that event is "covered".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable

from ..schemas.canonical import CanonicalEvent, FileHashes, NetworkInfo
from ..schemas.intents import QueryIntent, TimeWindow


@dataclass(frozen=True)
class IntentTemplate:
    key: str
    title: str                     # format string over params
    objective: str                 # format string over params
    reason: str                    # format string over params -- WHY this angle
    applies: Callable[[CanonicalEvent], bool]
    params: Callable[[CanonicalEvent], dict | None]   # None -> not applicable
    window: timedelta = timedelta(hours=24)           # +/- around the event
    entity_kinds: tuple[str, ...] = ()
    limit: int = 100


def _fmt(template: str, params: dict) -> str:
    return template.format(**{k: (v if v is not None else "?")
                              for k, v in params.items()})


# ---------------------------------------------------------------------------
# predicates
# ---------------------------------------------------------------------------

def _has_real_user(e: CanonicalEvent) -> bool:
    return bool(e.user) and not e.user.endswith("$") and e.user not in (
        "system", "local service", "network service")


def _is_auth(e: CanonicalEvent) -> bool:
    return e.event_type == "authentication"


def _is_process(e: CanonicalEvent) -> bool:
    return e.event_type == "process" or bool(e.process_command_line)


def _is_powershell(e: CanonicalEvent) -> bool:
    proc = (e.process or "").lower()
    return "powershell" in proc or "pwsh" in proc or \
        (e.event_action or "").startswith("powershell")


def _is_network(e: CanonicalEvent) -> bool:
    return e.event_type == "network" or bool(e.destination_ip)


# Well-known Windows logon sessions (SYSTEM, LOCAL/NETWORK SERVICE, none):
# every service process shares them, so they link nothing.
_SYSTEM_LOGON_IDS = {"0x0", "0x3e7", "0x3e4", "0x3e5", "0"}


def _session_key(e: CanonicalEvent) -> bool:
    return bool(e.host and e.logon_id and e.logon_id.lower() not in _SYSTEM_LOGON_IDS)


def _attack_relevant(e: CanonicalEvent) -> bool:
    """Events worth asking host-level persistence questions about: execution,
    logons, and the persistence artefacts themselves (not every image load)."""
    return bool(e.host) and (
        _is_process(e) or _is_auth(e) or bool(e.service_name or e.task_name
                                               or e.registry_path))


# Account names referenced inside command lines (runas /user:, net user,
# --username, schtasks /ru, ...). An account named in tooling arguments is
# implicated even if it never authenticated in collected evidence.
_CMDLINE_USER_PATTERNS = [
    re.compile(r"/user:\s*([^\s\"']+)", re.IGNORECASE),
    re.compile(r"/ru\s+([^\s\"']+)", re.IGNORECASE),
    re.compile(r"\bnet\s+user\s+(?:/add\s+)?([A-Za-z][\w.-]{2,})", re.IGNORECASE),
    re.compile(r"-{1,2}user(?:name)?[ =:]+([^\s\"']+)", re.IGNORECASE),
]
_CMDLINE_USER_NOISE = {"add", "delete", "list", "domain", "system"}


def users_in_commandline(cmd: str | None, *, exclude: str | None = None
                         ) -> list[str]:
    """Distinct account names referenced in a command line, sans domain prefix."""
    if not cmd:
        return []
    found: list[str] = []
    for pattern in _CMDLINE_USER_PATTERNS:
        for match in pattern.findall(cmd):
            name = match.split("\\")[-1].split("@")[0].strip("\"'").lower()
            if (name and name not in _CMDLINE_USER_NOISE and name != (exclude or "").lower()
                    and not name.endswith("$") and name not in found):
                found.append(name)
    return found


def _first_cmdline_user(e: CanonicalEvent) -> str | None:
    users = users_in_commandline(e.process_command_line, exclude=e.user)
    return users[0] if users else None


# ---------------------------------------------------------------------------
# the library
# ---------------------------------------------------------------------------

TEMPLATES: list[IntentTemplate] = [

    # ---------------- authentication (Scenario 1 / 4) ----------------
    IntentTemplate(
        key="auth.logins_by_user",
        title="Authentications by {user} across all locations",
        objective="Find all authentication events for user {user}, on every "
                  "host and from every source address, to establish their "
                  "logon pattern and spot anomalies.",
        reason="The seed event implicates {user}. Their logons across other "
               "hosts and locations reveal whether this activity is routine or "
               "anomalous (new hosts, new source addresses, unusual hours) and "
               "whether the account moved laterally.",
        applies=lambda e: _has_real_user(e),
        params=lambda e: {"user": e.user} if _has_real_user(e) else None,
        entity_kinds=("user",),
    ),
    IntentTemplate(
        key="auth.logins_user_in_commandline",
        title="Authentications by {user} (account referenced in a command line)",
        objective="Find logons by {user}, an account referenced in the seed "
                  "event's command line, across all hosts and locations.",
        reason="An account named in tooling arguments (/user:, net user, "
               "--username) is implicated even if it has not authenticated in "
               "the collected evidence yet. Its logons show where it was used.",
        applies=lambda e: bool(_first_cmdline_user(e)),
        params=lambda e: ({"user": u} if (u := _first_cmdline_user(e)) else None),
        entity_kinds=("user",),
    ),
    IntentTemplate(
        key="auth.failed_logins_user",
        title="Failed logon attempts targeting {user}",
        objective="Find failed authentication attempts against {user}.",
        reason="Failures before a successful logon indicate password guessing or "
               "spraying; failures after may indicate lockout or continued attack.",
        applies=lambda e: _is_auth(e) and _has_real_user(e),
        params=lambda e: {"user": e.user} if _has_real_user(e) else None,
        entity_kinds=("user",),
    ),
    IntentTemplate(
        key="auth.logins_from_source_ip",
        title="Authentication activity from {ip}",
        objective="Find every authentication event originating from {ip}, across "
                  "all accounts, to see whether this address touched other users.",
        reason="The logon came from {ip}. If the same address attempted other "
               "accounts, this is credential stuffing or a spray, not an isolated "
               "event.",
        applies=lambda e: _is_auth(e) and bool(e.source_ip),
        params=lambda e: {"ip": e.source_ip} if e.source_ip else None,
        entity_kinds=("ip",),
    ),
    IntentTemplate(
        key="auth.session_activity",
        title="Activity by {user} around the logon window",
        objective="Reconstruct what {user} did on any host in the hours around "
                  "this logon: processes, network connections, file activity.",
        reason="A suspicious logon matters because of what happens next. Session "
               "activity shows whether the account was used for anything beyond "
               "the logon itself.",
        applies=lambda e: _is_auth(e) and _has_real_user(e),
        params=lambda e: {"user": e.user} if _has_real_user(e) else None,
        window=timedelta(hours=2),
        entity_kinds=("user",),
        limit=200,
    ),
    IntentTemplate(
        key="auth.similar_pattern_other_users",
        title="Similar authentication failures across other accounts",
        objective="Find failed logons from non-private source addresses across "
                  "all users, to detect the same technique against other accounts.",
        reason="If this logon is part of a campaign, other accounts will show "
               "the same pattern. Searching by pattern rather than indicator "
               "finds the rest of it.",
        applies=lambda e: _is_auth(e),
        params=lambda e: {},
        entity_kinds=(),
    ),

    # ---------------- host pivots (any event with a host) ----------------
    IntentTemplate(
        key="host.activity_window",
        title="Activity on {host} around the event",
        objective="Find all events recorded on {host} in the window around the "
                  "seed event, across every category.",
        reason="The event occurred on {host}. Surrounding activity on the same "
               "device shows what led up to it and what followed.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        window=timedelta(hours=1),
        entity_kinds=("host",),
        limit=200,
    ),

    # ---------------- process (Scenario 2 / 3) ----------------
    IntentTemplate(
        key="process.powershell_by_user",
        title="Other PowerShell activity by {user}",
        objective="Find PowerShell executions and script blocks attributable to "
                  "{user} on any host.",
        reason="This user executed PowerShell during the suspicious activity. "
               "Additional executions within the window may identify persistence "
               "or lateral movement.",
        applies=lambda e: _is_powershell(e) and _has_real_user(e),
        params=lambda e: {"user": e.user} if _has_real_user(e) else None,
        entity_kinds=("user",),
    ),
    IntentTemplate(
        key="process.powershell_on_host",
        title="PowerShell activity on {host}",
        objective="Find PowerShell executions on {host} regardless of user.",
        reason="PowerShell ran on this host as part of the suspicious activity. "
               "Other executions on the same device may show earlier stages or "
               "other compromised accounts.",
        applies=lambda e: _is_powershell(e) and bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="process.children_of_process",
        title="Processes launched by {process}",
        objective="Find child processes spawned by this specific process "
                  "instance (or by name where no process GUID exists).",
        reason="What a suspicious process launches is the clearest signal of its "
               "purpose -- droppers spawn payloads, shells spawn tools.",
        applies=lambda e: _is_process(e) and bool(e.process),
        params=lambda e: {"entity_id": e.process_entity_id,
                          "process": e.process} if e.process else None,
        entity_kinds=("process",),
    ),
    IntentTemplate(
        key="process.parent_tree",
        title="Process tree around {process}",
        objective="Reconstruct the parent/child process tree around this process "
                  "instance.",
        reason="The ancestry shows how the process came to run -- user action, "
               "office macro, service, or another compromise artefact.",
        applies=lambda e: _is_process(e) and bool(e.process_entity_id or
                                                  e.parent_process_entity_id),
        params=lambda e: {"entity_id": e.process_entity_id,
                          "parent_entity_id": e.parent_process_entity_id,
                          "process": e.process}
        if (e.process_entity_id or e.parent_process_entity_id) else None,
        window=timedelta(hours=2),
        entity_kinds=("process",),
    ),
    IntentTemplate(
        key="process.same_executable",
        title="Other executions of {process}",
        objective="Find other executions of the same executable ({process}) on "
                  "any host, by any user.",
        reason="If the executable is malicious, every execution is a compromise. "
               "Spread across hosts and users defines the blast radius.",
        applies=lambda e: _is_process(e) and bool(e.process) and
        not _is_powershell(e),
        params=lambda e: {"process": e.process} if e.process else None,
        entity_kinds=("process",),
    ),
    IntentTemplate(
        key="process.same_hash",
        title="Events referencing hash {hash_short}",
        objective="Find every event referencing this file hash, across process "
                  "creation, file writes and image loads.",
        reason="A hash match is exact: any other reference to it is the same "
               "binary, wherever and whatever it was renamed to.",
        applies=lambda e: bool(e.file_hash and (e.file_hash.sha256 or
                                                e.file_hash.sha1 or e.file_hash.md5)),
        params=lambda e: {
            "hash": (e.file_hash.sha256 or e.file_hash.sha1 or e.file_hash.md5),
            "hash_short": (e.file_hash.sha256 or e.file_hash.sha1 or
                           e.file_hash.md5 or "")[:12] + "…",
        } if e.file_hash else None,
        window=timedelta(days=7),
        entity_kinds=("hash",),
    ),
    IntentTemplate(
        key="process.same_command_line_pattern",
        title="Similar command lines across other users and hosts",
        objective="Find process executions with a command line similar to the "
                  "seed event's, on any host and by any user.",
        reason="Attackers reuse tooling. The same command-line pattern under "
               "other accounts finds the same tradecraft even when the file "
               "name or hash changed.",
        applies=lambda e: bool(e.process_command_line) and
        len(e.process_command_line or "") >= 12,
        # deferred: _cmdline_pattern_params is defined below the table
        params=lambda e: _cmdline_pattern_params(e),
        entity_kinds=(),
    ),
    IntentTemplate(
        key="process.network_by_process",
        title="Network activity of {process}",
        objective="Find network connections and DNS queries made by this process "
                  "instance.",
        reason="If the process is malicious, its network behaviour (C2, "
               "exfiltration, download) is where the impact is.",
        applies=lambda e: _is_process(e) and bool(e.process_entity_id or e.process),
        params=lambda e: {"entity_id": e.process_entity_id, "process": e.process}
        if (e.process_entity_id or e.process) else None,
        window=timedelta(hours=2),
        entity_kinds=("process",),
    ),
    IntentTemplate(
        key="process.executions_by_user",
        title="Processes started by {user}",
        objective="Find process creations attributed to {user} in the window.",
        reason="The user's other process activity puts the suspicious execution "
               "in context and may surface further attacker tooling.",
        applies=lambda e: _is_process(e) and _has_real_user(e),
        params=lambda e: {"user": e.user} if _has_real_user(e) else None,
        entity_kinds=("user",),
    ),

    # ---------------- lateral movement & credential access (Wave 1) ------
    # Activity-phrased; product artifacts live in the adapter (Part 12).
    IntentTemplate(
        key="auth.accounts_authenticated_to_host",
        title="Accounts that authenticated to {host}",
        objective="Find every account that authenticated to {host}, to scope "
                  "which credentials may be compromised on this device.",
        reason="Any account that logged onto a suspect device may have had its "
               "credentials captured there. Enumerating them defines the "
               "credential-compromise scope of the device.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
        limit=200,
    ),
    IntentTemplate(
        key="access.remote_terminal_sessions",
        title="Remote terminal sessions involving {host}",
        objective="Find interactive remote terminal sessions (remote desktop "
                  "style access) to or from {host}.",
        reason="Interactive remote sessions are how operators drive a "
               "compromised device by hand. Sessions involving this device "
               "reveal hands-on-keyboard activity and where it came from.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="lateral.remote_admin_activity",
        title="Remote administration activity involving {host}",
        objective="Find remote administration activity involving {host}: "
                  "administrative resource sharing, remote management "
                  "protocols, and remote execution channels.",
        reason="Lateral movement rides administrative channels. Remote admin "
               "activity around this device shows where movement came from "
               "and where it went next.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
        limit=200,
    ),
    IntentTemplate(
        key="access.shared_resources_by_user",
        title="Shared resources accessed by {user}",
        objective="Find shared/remote resources (file shares, remote volumes) "
                  "accessed by {user}.",
        reason="Attackers use shared resources for staging, collection and "
               "lateral movement. The account's resource access shows what "
               "data and which devices it reached.",
        applies=lambda e: _has_real_user(e),
        params=lambda e: {"user": e.user} if _has_real_user(e) else None,
        entity_kinds=("user",),
    ),
    IntentTemplate(
        key="host.ipc_channels",
        title="Inter-process communication channels on {host}",
        objective="Find IPC channels created or connected on {host}, and the "
                  "processes involved.",
        reason="Implants and post-exploitation frameworks coordinate through "
               "named IPC channels. Unusual channel names, or unexpected "
               "processes creating them, are strong compromise signals.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        window=timedelta(hours=2),
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="credential.store_access_on_host",
        title="Credential store access on {host}",
        objective="Find processes accessing the operating system's credential "
                  "store on {host}.",
        reason="Reading the OS credential store is how attackers harvest "
               "passwords and tokens for lateral movement. Legitimate access "
               "is rare, so hits deserve immediate attention.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="process.code_injection_on_host",
        title="Cross-process code injection on {host}",
        objective="Find cross-process injection activity (remote thread "
                  "creation, suspicious process access) on {host}.",
        reason="Code injection lets malware execute inside trusted processes "
               "to evade detection. Injection events on this device expose "
               "both the injecting malware and its disguise.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="process.injection_by_process",
        title="Code injection performed by {process}",
        objective="Find cross-process injection activity performed by this "
                  "process instance (or by name where no process GUID exists).",
        reason="If this process injects into others, the target processes are "
               "also compromised and continue the attack under a different "
               "name.",
        applies=lambda e: _is_process(e) and bool(e.process),
        params=lambda e: {"entity_id": e.process_entity_id,
                          "process": e.process} if e.process else None,
        window=timedelta(hours=2),
        entity_kinds=("process",),
    ),

    # ---------------- file creation ----------------
    IntentTemplate(
        key="file.created_by_process",
        title="Files created by {process}",
        objective="Find file-creation events attributable to this process "
                  "instance (or process name where no process GUID exists).",
        reason="Files a suspicious process writes are its droppers, payloads, "
               "staging archives and logs -- the artefacts to collect and hash.",
        applies=lambda e: _is_process(e) and bool(e.process),
        params=lambda e: {"entity_id": e.process_entity_id,
                          "process": e.process} if e.process else None,
        window=timedelta(hours=2),
        entity_kinds=("process",),
    ),
    IntentTemplate(
        key="file.created_on_host",
        title="Files created on {host} around the event",
        objective="Find file-creation activity on {host} in the window around "
                  "the seed event, by any process or user.",
        reason="Payloads dropped during the same session as the suspicious "
               "activity appear as file creations on the device, even when the "
               "writing process was not itself captured.",
        applies=lambda e: bool(e.host),
        params=lambda e: {"host": e.host} if e.host else None,
        window=timedelta(hours=1),
        entity_kinds=("host",),
        limit=200,
    ),
    IntentTemplate(
        key="file.created_by_user",
        title="Files created by {user}",
        objective="Find file-creation events attributed to {user} on any host "
                  "in the window.",
        reason="Files written under the implicated account during the window "
               "reveal staging, tooling, and exfiltration preparation.",
        applies=lambda e: _has_real_user(e),
        params=lambda e: {"user": e.user} if _has_real_user(e) else None,
        window=timedelta(hours=2),
        entity_kinds=("user",),
    ),

    # ---------------- session linkage ----------------
    IntentTemplate(
        key="auth.session_by_logon_id",
        title="Everything in logon session {logon_id} on {host}",
        objective="Find every event on {host} carrying logon session "
                  "{logon_id}: the logon itself and each process started "
                  "inside that session.",
        reason="A logon session ID joins a logon (who, how, from where) to the "
               "exact processes run within it. For an interactive or remote "
               "session this is the attacker's hands-on-keyboard activity, "
               "with no unrelated noise from the rest of the host.",
        applies=_session_key,
        params=lambda e: {"host": e.host, "logon_id": e.logon_id.lower()}
        if _session_key(e) else None,
        window=timedelta(hours=12),
        entity_kinds=("host",),
        limit=500,
    ),

    # ---------------- persistence (host scoped) ----------------
    IntentTemplate(
        key="persistence.services_on_host",
        title="Services installed or modified on {host}",
        objective="Find service installations and service ImagePath changes "
                  "on {host}.",
        reason="Installing a service is the most common way to survive a "
               "reboot with SYSTEM privileges. New services near suspicious "
               "activity are persistence until proven otherwise.",
        applies=_attack_relevant,
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="persistence.scheduled_tasks_on_host",
        title="Scheduled tasks created on {host}",
        objective="Find scheduled task creation or modification on {host}, "
                  "including schtasks.exe executions.",
        reason="Scheduled tasks give an attacker timed re-execution. A task "
               "created during the incident window is a persistence artefact "
               "to remove during containment.",
        applies=_attack_relevant,
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="persistence.autorun_registry_on_host",
        title="Autorun registry and startup-folder changes on {host}",
        objective="Find writes to Run/RunOnce keys, Winlogon, Image File "
                  "Execution Options and startup folders on {host}.",
        reason="Autorun locations execute code at logon or boot. Writes to them "
               "by unusual processes are classic persistence (T1547).",
        applies=_attack_relevant,
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="persistence.wmi_on_host",
        title="WMI event subscriptions on {host}",
        objective="Find WMI filter/consumer/binding registrations and WMI "
                  "subscription activity on {host}.",
        reason="Permanent WMI event subscriptions are a stealthy persistence "
               "mechanism (T1546.003) that survives reboots without files in "
               "autorun locations.",
        applies=_attack_relevant,
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),
    IntentTemplate(
        key="persistence.accounts_created_on_host",
        title="Accounts created or added to groups on {host}",
        objective="Find account creation, re-enabling, password resets and "
                  "group membership changes recorded on {host}.",
        reason="Creating or elevating an account gives the attacker a way back "
               "in that survives a password reset of the original victim.",
        applies=_attack_relevant,
        params=lambda e: {"host": e.host} if e.host else None,
        entity_kinds=("host",),
    ),

    # ---------------- network ----------------
    IntentTemplate(
        key="network.events_involving_ip",
        title="All events involving {ip}",
        objective="Find every event that references {ip} in any position: "
                  "source, destination, or resolved DNS answer.",
        reason="An address tied to suspicious activity may appear elsewhere -- "
               "other victims connecting to it, or it probing other systems.",
        applies=lambda e: _is_network(e) and bool(e.destination_ip or e.source_ip),
        params=lambda e: {"ip": e.destination_ip or e.source_ip}
        if (e.destination_ip or e.source_ip) else None,
        window=timedelta(days=3),
        entity_kinds=("ip",),
    ),
    IntentTemplate(
        key="network.dns_lookups_domain",
        title="DNS lookups of {domain}",
        objective="Find every DNS resolution of {domain} and the processes that "
                  "requested it.",
        reason="Each resolution of a suspicious domain is a potential victim; "
               "the requesting process identifies the implant.",
        applies=lambda e: bool(e.network and e.network.dns_question),
        params=lambda e: {"domain": e.network.dns_question}
        if (e.network and e.network.dns_question) else None,
        window=timedelta(days=3),
        entity_kinds=("domain",),
    ),
]


def _cmdline_pattern_params(e: CanonicalEvent) -> dict | None:
    """Pick the most distinctive token of the command line as the pattern."""
    cmd = e.process_command_line or ""
    if len(cmd) < 12:
        return None
    tokens = [t for t in cmd.replace('"', " ").split() if len(t) >= 6]
    flags = [t for t in tokens if t.lower() in
             ("-enc", "-encodedcommand", "-nop", "-noni", "downloadstring",
              "frombase64string", "invoke-expression", "iex")]
    # prefer a suspicious flag, else the longest non-path token
    pattern = None
    for t in tokens:
        low = t.lower()
        if low.startswith(("-enc", "-encodedcommand")) or "downloadstring" in low \
                or "frombase64" in low:
            pattern = t
            break
    if pattern is None:
        non_paths = [t for t in tokens if "\\" not in t and "/" not in t]
        pattern = max(non_paths, key=len, default=None) or max(tokens, key=len,
                                                               default=None)
    if not pattern:
        return None
    return {"pattern": pattern.strip("\"'")}


TEMPLATE_INDEX: dict[str, IntentTemplate] = {t.key: t for t in TEMPLATES}


# ---------------------------------------------------------------------------
# parameter introspection
#
# An LLM provider has to be told the exact parameter NAMES each intent expects,
# or it guesses ("process" instead of "entity_id") and the adapter rejects the
# query. Rather than maintaining a second hand-written list that can drift, the
# names are derived from the templates themselves by running each params()
# callable against one maximally-populated probe event.
# ---------------------------------------------------------------------------

_PROBE_EVENT = CanonicalEvent(
    timestamp=datetime(2020, 5, 2, 3, 0, 0, tzinfo=timezone.utc),
    logon_id="0x3731f3",
    host="probe-host.example.local",
    user="probeuser",
    event_type="process",
    event_action="process-created",
    outcome="success",
    process="powershell.exe",
    process_command_line="powershell.exe -NoP -W Hidden -Enc UHJvYmU= /user:probe2",
    process_entity_id="{probe-entity}",
    parent_process="explorer.exe",
    parent_process_entity_id="{probe-parent}",
    source_ip="203.0.113.10",
    destination_ip="198.51.100.20",
    destination_port=443,
    network=NetworkInfo(protocol="dns", dns_question="probe.example.com"),
    file_hash=FileHashes(sha256="0" * 64),
    raw_content="{}",
)


def _derive_param_names(template: IntentTemplate) -> tuple[str, ...]:
    try:
        params = template.params(_PROBE_EVENT)
    except Exception:           # a template that cannot be probed advertises none
        return ()
    return tuple(sorted(params)) if params else ()


PARAM_NAMES: dict[str, tuple[str, ...]] = {
    t.key: _derive_param_names(t) for t in TEMPLATES}


def catalog_lines() -> list[str]:
    """The intent catalog as shown to an LLM provider: key, what it asks, and
    the exact parameter names it takes."""
    lines = []
    for key in sorted(TEMPLATE_INDEX):
        t = TEMPLATE_INDEX[key]
        names = PARAM_NAMES.get(key, ())
        params = ", ".join(names) if names else "no params"
        lines.append(f"- {key} (params: {params}): {t.objective.split('.')[0]}")
    return lines


def applicable_templates(event: CanonicalEvent) -> list[IntentTemplate]:
    """Every template whose predicate holds AND whose params resolve."""
    out = []
    for template in TEMPLATES:
        try:
            if template.applies(event) and template.params(event) is not None:
                out.append(template)
        except Exception:       # a bad predicate must never break generation
            continue
    return out


def build_intent(template: IntentTemplate, event: CanonicalEvent) -> QueryIntent:
    params = template.params(event) or {}
    return QueryIntent(
        intent_key=template.key,
        params={k: v for k, v in params.items() if v is not None},
        time_range=TimeWindow(
            gte=event.timestamp - template.window,
            lte=event.timestamp + template.window,
        ),
        limit=template.limit,
    )


def render_texts(template: IntentTemplate, params: dict) -> tuple[str, str, str]:
    """(title, objective, reason) with params substituted."""
    safe = dict(params)
    safe.setdefault("hash_short", str(safe.get("hash", ""))[:12] + "…")
    return (_fmt(template.title, safe), _fmt(template.objective, safe),
            _fmt(template.reason, safe))


# ---------------------------------------------------------------------------
# parameter validation -- placeholders must never reach the SIEM
# ---------------------------------------------------------------------------

_PLACEHOLDER_TOKENS = ("unknown", "n/a", "placeholder", "from_current", "example",
                       "tbd", "todo", "<", ">", "...", "\u2026", "?")
_PLACEHOLDER_EXACT = {"", "none", "null", "nil", "na", "-", "any", "*",
                      "user", "host", "ip", "hash", "process", "domain"}
_HEX = re.compile(r"^[0-9a-f]+$")


def invalid_param(name: str, value) -> str | None:
    """Why this parameter value is unusable, or None when it is fine. Rejects
    placeholders an LLM emits when it does not know the value (e.g.
    'unknown_from_current_results') and values of the wrong shape."""
    if value is None:
        return "missing"
    if isinstance(value, (bool, int, float)):
        return None
    v = str(value).strip()
    low = v.lower()
    if low in _PLACEHOLDER_EXACT:
        return f"placeholder value {v!r}"
    if name in ("entity_id", "parent_entity_id"):
        if v.startswith("{") and v.endswith("}") and "unknown" not in low:
            return None
        return f"not a process GUID: {v!r}"
    if name not in ("pattern", "query") and any(t in low for t in _PLACEHOLDER_TOKENS):
        return f"placeholder value {v!r}"
    if name == "ip":
        import ipaddress
        try:
            ipaddress.ip_address(v)
        except ValueError:
            return f"not an IP address: {v!r}"
    if name == "hash" and not (_HEX.match(low) and len(low) in (32, 40, 64)):
        return f"not an MD5/SHA1/SHA256 hash: {v!r}"
    if name == "logon_id" and not (low.startswith("0x") and _HEX.match(low[2:])):
        return f"not a logon ID: {v!r}"
    return None


def invalid_params(params: dict) -> list[str]:
    return [f"{k}: {why}" for k, v in (params or {}).items()
            if k != "hash_short" and (why := invalid_param(k, v))]
