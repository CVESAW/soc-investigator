# Query intent roadmap — activity-centric, derived from MITRE D3FEND

Source analysis: D3FEND Detect tactic (`d3fend.mitre.org/api/matrix.json`,
fetched 2026-07-25), cross-checked against the telemetry available in the
current environment.

## Design principle: intents describe ACTIVITY, adapters own ARTIFACTS

An intent is an investigative question about *what happened*, phrased so it is
true in any environment:

> "Find remote terminal sessions to this host."

It is NOT a statement about *how a particular product records it*:

> ~~"Find event 4624 logon type 10 or Sysmon 3 dport 3389."~~

Rules for the intent layer:

- **No event IDs, no vendor telemetry names, no log-channel names.** Those live
  exclusively in adapter builders (`services/adapters/elastic.py` today;
  a Splunk/SentinelOne adapter tomorrow maps the same intent differently).
- **Name by function, not mechanism**, borrowing D3FEND's artifact vocabulary
  where possible: "credential store access" not "lsass access"; "system init
  configuration change" not "registry Run key"; "IPC channel" not "named pipe";
  "scheduled job" not "schtasks/4698".
- **Platform-bound activities are fine** (some activities only exist on some
  platforms) as long as they are named by what they *are*. An adapter that
  cannot express an intent rejects it (`AdapterError`) and generation drops it
  — this capability negotiation already exists.
- **Parameters are entities/attributes from the timeline** (user, host,
  address, process, file, domain, pattern, session), never artifact fields.
- The canonical event schema grows by *activity-named* fields when a new pivot
  needs one (e.g. `session_id`, not `winlog.logon.id` — the normalizer maps
  product fields into it).

Every existing intent already conforms; the additions below follow the same
shape. (One optional tidy-up: `process.powershell_*` could generalize to
`script.executions_by_user` / `on_host` with the engine as a param, but the
existing keys are not worth breaking.)

## Feasibility tiers

- **A** — raw-event intent, implementable now (template + adapter builder).
- **B** — needs aggregation support in the adapter (baselines, counts,
  first-seen). Phase 2 architecture work.
- **C** — needs data/enrichment not collected (geolocation, reputation feeds,
  file content, memory).

---

## Pivot matrix — new intents by seed attribute

The library's value is pivoting: take an attribute of a curated timeline event
and ask where else it leads. Existing intents noted for context; everything
else is proposed.

### Pivot: user

*Existing: logins by user, failed logins, session activity, script executions,
process executions, file creations, account-referenced-in-command-line.*

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `auth.hosts_accessed_by_user` | Which systems has this account authenticated to — its lateral-movement map. | D3-ANET | A |
| `access.shared_resources_by_user` | Which shared/remote resources (file shares, remote volumes) did this account access. | D3-RAPA | ✅ done |
| `auth.privileged_sessions_by_user` | Where did this account hold privileged/administrative sessions. | D3-UBA | A |
| `iam.changes_by_user` | What account-management actions did this user perform (accounts created, group membership changes). | D3-DAM/D3-LAM | A |
| `iam.changes_to_user` | What account-management actions were performed *on* this account. | D3-DAM/D3-LAM | A |
| `auth.delegated_credential_use` | Where were explicit/alternate credentials used by or naming this account (run-as style authentication). | D3-CCSA | A |
| `persistence.created_by_user` | What persistence mechanisms (scheduled jobs, services, init config) did this account register. | D3-SJA/D3-SDM | A |
| `auth.new_locations_for_user` | First-seen source systems/addresses for this account. | D3-UGLPA (approx.) | B |

### Pivot: host / device

*Existing: activity window, script executions on host, file creations on host.*

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `auth.accounts_authenticated_to_host` | Every account that authenticated to this (suspect) device — all are potentially compromised. | D3-CCSA | ✅ done |
| `access.remote_terminal_sessions` | Interactive remote sessions to/from this device. | D3-RTSD | ✅ done |
| `lateral.remote_admin_activity` | Remote administration/management activity between this device and others (remote execution, management protocols, admin resource access). | D3-ANAA/D3-RTA | ✅ done |
| `host.ipc_channels` | Inter-process communication channels created or connected on this device (implant-style IPC). | D3-IPCTA | ✅ done |
| `persistence.changes_on_host` | Persistence mechanisms registered on this device in the window (jobs, services, init config, event-triggered execution). | D3-SJA/D3-SDM/D3-SICA | A |
| `network.name_resolutions_by_host` | Every name-resolution request this device made. | D3-DNSTA | A |
| `credential.store_access_on_host` | Access to OS credential stores (credential manager process/files) on this device. | D3-SCA | ✅ done |
| `process.code_injection_on_host` | Cross-process code injection / remote thread activity on this device. | D3-SCA | ✅ done |

### Pivot: network address

*Existing: authentications from source address, all events involving address.*

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `network.hosts_contacting_address` | Which devices communicated with this address — the blast radius of a C2 endpoint. | D3-IAA | A |
| `network.processes_contacting_address` | Which *programs* communicated with this address — identifies the implant on every infected device. | D3-IAA | A |
| `network.host_pair_traffic` | All communication between device A and device B — the lateral-movement corridor. | D3-NTCD (raw) | A |
| `network.connections_to_service_port` | Which devices connected to this (unusual) service port anywhere in the environment. | D3-CAA (partial) | A |
| `network.beaconing_to_address` | Regular-interval communication to this address. | D3-NTCD | B |

### Pivot: process

*Existing: children, ancestry tree, same executable name, network activity,
executions by user, file creations by process.*

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `process.code_modules_loaded` | What code modules/libraries this process loaded (unsigned, unusual-location, or capability-granting modules). | D3-PA | A |
| `process.injection_by_process` | Cross-process injection performed *by* this process. | D3-SCA | ✅ done |
| `process.injection_into_process` | Which processes injected *into* this one (how it was hollowed/hijacked). | D3-SCA | A |
| `process.config_changes_by_process` | System/user configuration changes this process made (init config, persistence locations). | D3-SICA | A |
| `process.ipc_by_process` | IPC channels this process created or connected to. | D3-IPCTA | A |
| `process.same_executable_path` | Executions from this exact filesystem path on any device (distinct from same name / same hash). | D3-IAA | A |
| `process.location_mismatch` | Executions of this (system-binary) name from a non-standard location — masquerading. | D3-HD (analog) | A |

### Pivot: command-line content

*Existing: similar command-line pattern, accounts referenced in command line.*
The extraction pattern generalizes — mine the command line for every entity
type and pivot on each:

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `cmdline.referenced_domains` | Domains/URLs referenced in the command line → name-resolution and traffic pivots. | D3-IAA | A |
| `cmdline.referenced_addresses` | Network addresses referenced in the command line → address pivots. | D3-IAA | A |
| `cmdline.referenced_paths` | File/remote-share paths referenced in the command line → file pivots + the referenced device. | D3-IAA | A |
| `cmdline.referenced_jobs` | Scheduled-job / service names referenced in the command line → every event touching that job/service. | D3-SJA/D3-SDM | A |
| `script.content_pattern` | The pattern searched in *script content* (any scripting engine's recorded script bodies), not just command lines. | D3-SEA | A |

### Pivot: file

*Existing: same hash, created by process / on host / by user.*

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `file.by_name_anywhere` | Everywhere this file name/path appears: creations, references in command lines, and *executions of it*. | D3-IAA | A |
| `file.dropped_then_executed` | Creation of this file followed by its execution — the dropper chain. | D3-FCA | A |
| `file.same_directory_activity` | Other file activity in the same directory — staging folders. | D3-FAPA | A |
| `file.executable_drops` | Executable/script files written (by this process / on this device / by this user) — high-signal subset of file creation. | D3-FCA | A |
| `file.archive_creation` | Archive files written — collection/exfiltration staging. | D3-FCA | A |
| `file.system_area_writes` | Writes into protected system locations by non-system processes. | D3-SFA/D3-FIM | A |

### Pivot: domain name

*Existing: name resolutions of domain.*

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `network.traffic_to_resolved_addresses` | Traffic to the addresses this domain resolved to. | D3-DNSTA | A (needs resolution answers captured) |
| `network.related_domain_activity` | Activity involving sibling/parent domains of this domain. | D3-DNRA (raw) | A |

### Pivot: session

New canonical attribute: **`session_id`** — the platform's logon/session
identifier, captured by the normalizer. Converts time-window approximations
into exact joins.

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `session.all_activity` | Every event in the same logon session as the seed event — processes, files, network, exactly scoped. | D3-UBA | A (after schema addition) |
| `session.duration_outliers` | Session start/end pairing and duration anomalies. | D3-SDA | B |

Supporting canonical-schema additions (all activity-named, populated by the
normalizer from whatever the product records): `session_id`, `config_object`
(init-config/persistence location touched), `ipc_channel`, `job_name`
(scheduled job / service name), `module_path` (loaded code module).

### Pivot: the whole investigation

| Intent | Question | D3FEND | Tier |
|---|---|---|---|
| `ioc.sweep` | Search every indicator currently on the timeline (accounts, devices, addresses, hashes, domains) in one query. | D3-IAA | A |
| `timeline.entity_gap_fill` | Everything involving *any* implicated entity between two timeline events — bounded narrative gap-filling. | D3-UBA | A |

---

## Not intents: detection sweeps recast

Some D3FEND-derived ideas are detection rules, not pivots (they take no entity
from the timeline). They only enter this tool recast as entity-scoped pivots:

- Suspicious parent→child execution pairs → scoped **on a device** or **by a
  user** (`process.suspicious_spawns_on_host`).
- Interpreter/LOLBin execution sweeps → scoped by device/user
  (already representable via `script.interpreter_executions` params).
- Masquerading name/location mismatch → scoped to a process name from the
  timeline (`process.location_mismatch` above).

## Tier B (needs aggregation support in adapters)

Authentication volume thresholding (D3-ANET), first-seen analyses (D3-UGLPA),
session duration (D3-SDA), beaconing regularity / community deviation
(D3-NTCD), inbound session volume (D3-ISVA), transfer-ratio analysis
(D3-PHDURA). These require a second `TranslatedQuery` shape (aggregation
spec + tabular result rendering) — one architecture change unlocks all of them.

## Tier C (needs new data sources)

Geolocation logon analysis, identifier reputation (hash/address/domain —
natural future "TI provider" abstraction mirroring the AI provider pattern),
file content rules, service binary verification, process self-modification.

---

## Appendix — current-environment mapping notes (adapter layer ONLY)

Implementation reference for `services/adapters/elastic.py` against the
present ECS/Windows dataset. **None of these identifiers may appear in the
intent layer.**

| Intent (activity) | Elastic/Windows realization |
|---|---|
| `access.remote_terminal_sessions` | authentication events with remote-interactive logon type; network connections to terminal-service ports |
| `credential.store_access_on_host` | process-access telemetry targeting the OS credential-store process (lsass) |
| `process.code_injection_*` | remote-thread-creation and process-access telemetry (Sysmon 8/10) |
| `persistence.scheduled_jobs` / `job` pivots | task-created audit events (4698), job-scheduler process executions |
| `persistence.system_services` | service-install events (7045), service-control executions |
| `persistence.init_config_changes` | registry value/key telemetry on autorun locations (Sysmon 12/13); startup-folder file creations |
| `persistence.event_triggered_execution` | WMI event filter/consumer/binding telemetry (Sysmon 19–21) |
| `host.ipc_channels` / `process.ipc_by_process` | named-pipe created/connected telemetry (Sysmon 17/18) |
| `process.code_modules_loaded` | image-load telemetry (Sysmon 7) |
| `network.name_resolutions_by_host` | DNS-query telemetry (Sysmon 22) |
| `access.shared_resources_by_user` / `lateral.remote_admin_activity` | share-access audit events (5140/5145); connections to management ports (135/445/5985-6) |
| `iam.*` | account-management audit events (4720/4722/4724/4728/4732/4738/4756); account-management tool executions |
| `auth.privileged_sessions_by_user` | special-privilege assignment events (4672) |
| `auth.delegated_credential_use` | explicit-credential logon events (4648) |
| `session.all_activity` | `winlog.logon.id` → canonical `session_id` |
| `script.content_pattern` | script-block logging text (PowerShell 4104) |
