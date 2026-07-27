# Dataset

Everything about the data in `soc-events-*`: where it came from, what it
contains, what it does **not** contain, how it was transformed, and the exact
ECS fields available to query.

All figures below were measured on the loaded corpus, not estimated.

---

## 1. At a glance

| | |
|---|---|
| **Total documents** | **197,428** |
| Index pattern | `soc-events-*` (alias `soc-events`) |
| Time span | `2020-04-25T08:09:14Z` → `2020-05-02T03:28:17Z` (7 days) |
| On-disk size | ~113 MB |
| Distinct users | 26 |
| Distinct hosts | 8 |
| Distinct IP addresses | 125 |
| Distinct file/process hashes | 6,477 |
| Schema | ECS 8.11.0 |

| Index | Documents | Kind | Source |
|---|---:|---|---|
| `soc-events-apt29-day1` | 196,081 | Real capture | MITRE ATT&CK Evaluations APT29, day 1 |
| `soc-events-baseline` | 1,347 | Synthetic | Generated (`scripts/generate_baseline.py`) |
| `soc-events-apt29-day2` | *(opt-in)* | Real capture | ATT&CK Evaluations APT29, day 2 |

Every document carries `soc.dataset` and `soc.dataset_kind`
(`real-capture` | `synthetic`), so synthetic data can always be excluded:

```json
{ "query": { "term": { "soc.dataset_kind": "real-capture" } } }
```

---

## 2. Primary dataset — APT29 / ATT&CK Evaluations

### Provenance

| | |
|---|---|
| Project | **OTRF Security-Datasets** (formerly **Mordor**) |
| Repository | <https://github.com/OTRF/Security-Datasets> |
| Path | `datasets/compound/apt29/day1/apt29_evals_day1_manual.zip` |
| Scenario | MITRE Engenuity ATT&CK Evaluations — **APT29 / Cozy Bear** emulation |
| Emulation plan | <https://github.com/OTRF/detection-hackathon-apt29> |
| Download size | 13,944,973 bytes (13.3 MB) |
| Uncompressed | 385 MB (367.5 MiB), 196,081 NDJSON records |
| SHA-256 | `98a073140860560d70080ace9142961be4f64b4862bae892d62d0f254d0fdbe5` |

The checksum is pinned in `scripts/soc_elastic.py`. `download` verifies it and
**refuses to load an archive that does not match**, so the corpus is
byte-reproducible on any machine.

Day 2 is available behind `LOAD_APT29_DAY2=true` (43 MB compressed, **1.7 GB**
uncompressed, ~600k events). It is off by default — day 1 already supports every
scenario in the brief.

### Licence and usage

Security-Datasets is published under the **MIT License**
(<https://github.com/OTRF/Security-Datasets/blob/master/LICENSE>), which permits
commercial use, modification and redistribution with attribution.

The capture is *synthetic adversary activity executed against a purpose-built
lab range* — the `dmevals.local` domain built by MITRE Engenuity for the public
ATT&CK Evaluations. It contains **no real personal data and no real production
telemetry**. Account names (`pbeesly`, `dschrute`) are fictional characters; the
IP space is lab-internal. It is safe to use in development and demos.

Attribution when the dataset is shown externally: *"MITRE Engenuity ATT&CK
Evaluations — APT29 emulation, captured and published by the Open Threat
Research Forge (OTRF) Security-Datasets project."*

### What it is

Windows event logs from a four-host Active Directory lab during a two-day
red-team emulation of APT29 tradecraft, forwarded by NXLog through a Windows
Event Collector. Day 1 covers initial access through credential theft and
lateral movement:

`cod.3aka3.scr` (an RTLO-disguised screensaver) is executed by `pbeesly` on
SCRANTON, spawns PowerShell, establishes C2, enumerates the domain, dumps
credentials, and pivots to other hosts.

### Hosts

| Host | Role | Documents |
|---|---|---:|
| `scranton.dmevals.local` | Victim workstation (patient zero) | 131,329 |
| `nashua.dmevals.local` | Workstation | 29,273 |
| `newyork.dmevals.local` | Domain controller | 23,963 |
| `utica.dmevals.local` | Workstation | 12,176 |

### Event sources

| `event.dataset` | Documents | Channel |
|---|---:|---|
| `windows.sysmon_operational` | 144,897 | Microsoft-Windows-Sysmon/Operational |
| `windows.security` | 41,282 | Security |
| `windows.powershell_operational` | 5,748 | Microsoft-Windows-PowerShell/Operational |
| `windows.powershell` | 5,285 | Windows PowerShell (classic) |
| `windows.system` | 91 | System |
| `windows.wmi_activity` | 90 | Microsoft-Windows-WMI-Activity/Operational |
| *(six others)* | 35 | Terminal Services, Firewall, BITS |

### Event types present

| Event | ID | Count | Gives you |
|---|---|---:|---|
| Registry key create/delete | Sysmon 12 | 61,152 | Persistence artefacts |
| Process access | Sysmon 10 | 39,286 | Credential-dumping / injection signal |
| Image loaded | Sysmon 7 | 20,259 | DLL side-loading, `dll.*` + hashes |
| Registry value set | Sysmon 13 | 17,542 | `registry.path`, `registry.value` |
| Object handle closed / requested | 4658 / 4656 | 10,973 / 5,497 | File access auditing |
| Handle duplicated | 4690 | 5,471 | Process-access chains |
| Object accessed | 4663 | 5,337 | File read/write auditing |
| **PowerShell pipeline (classic)** | 800 | 5,113 | `powershell.command.value`, host application |
| **PowerShell pipeline (modern)** | 4103 | 5,080 | Invocation details, cmdlet names |
| Filtering-platform connection | 5156 | 3,163 | `source.ip` / `destination.ip` per process |
| **File created** | Sysmon 11 | 1,653 | `file.path`, `file.name` |
| **Network connection** | Sysmon 3 | 1,229 | Full 5-tuple + owning process |
| **Process creation (Sysmon)** | Sysmon 1 | 447 | Command line, **parent**, **hashes** |
| **Process creation (Security)** | 4688 | 460 | Command line, parent path |
| **PowerShell script block** | 4104 | 468 | `powershell.file.script_block_text` |
| **Successful logon** | 4624 | 453 | Logon type, source IP, account |
| Process terminated | Sysmon 5 / 4689 | 799 | Process lifetime |
| **DNS query** | Sysmon 22 | 81 | `dns.question.name`, `dns.resolved_ip` |
| Pipe created / connected | Sysmon 17 / 18 | 446 | Named-pipe C2 |
| File deleted | Sysmon 23 | 422 | Anti-forensics |

### What day 1 does **not** contain

This is the honest gap list — each one is the reason the synthetic baseline exists.

| Missing | Impact on the product's pivots |
|---|---|
| **Zero failed logons** (no 4625 anywhere) | "Suspicious login" has no failures to be suspicious about |
| **One interactive user** (`pbeesly`; other accounts are machine/service accounts) | "Similar activity for **other users**" has nothing to pivot to |
| **33-minute span** (02:55 → 03:28 UTC) | No room for a configurable time-window pivot |
| **No external source IPs** — everything is RFC1918 or `::1` | Cannot demonstrate "logins from a suspicious external address" |
| No `user.email`, `user.full_name`, department, or manager | Identity enrichment must come from elsewhere |
| No `host.mac`, `host.architecture`, OS build detail | Device inventory must come from elsewhere |
| No EDR alerts, no detection verdicts | The corpus is raw telemetry, not alerts |
| No proxy / HTTP / TLS metadata, no Zeek logs | URL-level investigation is not possible from host logs alone |
| `process.parent.*` only on process-**creation** events (0.7% of docs) | Process trees are built from Sysmon 1 / 4688, not from every event |

> **Zeek network logs and PCAPs for the same emulation exist** in the same
> upstream repository (`datasets/compound/apt29/day1/zeek`, `.../pcaps`). They
> are not loaded here because they need a different schema and the brief calls
> for a small, high-quality dataset. They are the obvious next addition when
> network-layer investigation matters.

---

## 3. Supplementary dataset — synthetic corporate baseline

**1,347 documents · `soc-events-baseline` · `soc.dataset_kind: "synthetic"`**

Generated by `scripts/generate_baseline.py`. It exists to close exactly the four
gaps above and does nothing else. It is deterministic — fixed seed, fixed anchor
date, no wall-clock reads — so it produces byte-identical documents on every run
and reloading is idempotent.

It deliberately uses the **same domain (`dmevals.local`), the same four hosts,
and the same `pbeesly` account** as the real capture, and ends immediately before
the APT29 window. The two datasets therefore form one continuous 7-day timeline:
benign baseline activity, then the real intrusion.

### What it adds

| | |
|---|---|
| Users | 12 interactive accounts (`pbeesly`, `mscott`, `dschrute`, `jhalpert`, `ahernandez`, `kmalone`, `obmartinez`, `tflenderson`, `cbratton`, `rhoward`, `smithy`, `svc_backup`) |
| Hosts | The four APT29 hosts plus `accounting`, `warehouse`, `reception`, `annex` |
| Time span | 7 days, 2020-04-25 → 2020-05-02 |
| Authentication | Interactive (type 2), Network (3) and RemoteInteractive (10) logons, successes **and 40 failures** |
| External IPs | `45.77.65.211` (attacker), `185.220.101.44` (C2), plus benign public addresses |
| Process trees | `userinit.exe` → `explorer.exe` → `powershell.exe` → `rundll32.exe` |
| PowerShell | Benign admin scripting across many users, plus base64-encoded payloads |
| Network / DNS | Beaconing to a C2 domain, plus benign resolutions |

### The synthetic intrusion

A second, deliberately distinct storyline so it never blurs with the APT29
tradecraft:

1. **Password spray** — 15 failed logons against 5 accounts from `45.77.65.211`.
2. **One account falls over** — `tflenderson` authenticates successfully from
   the same address.
3. **Lateral movement** — RDP (logon type 10) onto `reception.dmevals.local`.
4. **Execution** — `powershell.exe -NoP -NonI -W Hidden -Enc <base64>` under
   `explorer.exe`, with the decoded `IEX (New-Object
   Net.WebClient).DownloadString(...)` in the script-block log.
5. **C2** — DNS lookup of `cdn-telemetry-sync.net` then six beacons to
   `185.220.101.44:443` from the same PID.
6. **Defense evasion** — `rundll32.exe` spawned as a child of that PowerShell.
7. **Repeat on a second host** — the same tradecraft against `rhoward` on
   `warehouse`, 25 minutes later, so "other users performing similar activity"
   has a real answer.

Documents are tagged `spray`, `lateral-movement`, `execution`,
`command-and-control` and `defense-evasion` for quick orientation.

---

## 4. Scenario coverage

### Scenario A — suspicious login

| Pivot | Supported | Query | Field |
|---|---|---|---|
| Seed: suspicious login by user X | ✅ | Q02 | `event.category:authentication`, `source.ip` |
| Other logins by the same user | ✅ | Q01 | `user.name` |
| Logins from the same source IP | ✅ | Q04 | `source.ip` / `related.ip` |
| Activity during the session window | ✅ | Q05 | `related.user` + `@timestamp` range |
| Activity on the same device | ✅ | Q06 | `host.name` / `host.id` |
| Activity from related devices | ✅ | Q07 | `related.hosts` |
| Similar login activity for other users | ✅ | Q08 | aggregation on `user.name` |

Session correlation also works through `winlog.logon.id`, which is present on
logon events and on process creations started within that session.

### Scenario B — suspicious PowerShell

| Pivot | Supported | Query | Field |
|---|---|---|---|
| Seed: PowerShell executed by user X | ✅ | Q09 | `event.dataset:windows.powershell*` |
| Other PowerShell by the same user | ✅ | Q10 | `related.user` |
| Other PowerShell on the same host | ✅ | Q11 | `host.name` |
| Within a configurable time window | ✅ | Q12 | `@timestamp` range around an anchor |
| Parent/child process tree | ✅ | Q13, Q14 | `process.entity_id` ↔ `process.parent.entity_id` |
| Related process executions | ✅ | Q15 | `event.category:process` + `event.type:start` |
| Network activity for the process | ✅ | Q16, Q18 | `process.entity_id` + `destination.ip` / `dns.*` |
| Other users doing similar things | ✅ | Q20 | wildcard on `process.command_line` |

---

## 5. Field reference

Coverage percentages are of all 197,428 documents. A field being sparse is
normal and expected — `process.parent.*` only exists on process-creation events.

### Always present

| Field | Type | Coverage | Notes |
|---|---|---:|---|
| `@timestamp` | `date` | 100% | Sysmon's true `UtcTime` where available, otherwise collector receipt time |
| `event.id` | `keyword` | 100% | SHA-1 of the source record; also the document `_id` |
| `event.kind` | `keyword` | 100% | Always `event` |
| `event.category` | `keyword[]` | 100% | `process`, `network`, `authentication`, `file`, `registry`, `library`, `iam`, `session`, `configuration`, `host` |
| `event.type` | `keyword[]` | 100% | `start`, `end`, `access`, `change`, `creation`, `deletion`, `connection`, `info`, `protocol`, `allowed`, `denied` |
| `event.action` | `keyword` | 100% | 60+ normalised values; 99.84% explicitly mapped |
| `event.code` | `keyword` | 100% | Windows event ID as a string |
| `event.dataset` | `keyword` | 100% | **Query this, not `winlog.channel`** — see normalisation note below |
| `event.module` | `keyword` | 100% | Always `windows` |
| `event.provider` | `keyword` | 100% | e.g. `Microsoft-Windows-Sysmon` |
| `host.name` | `keyword` | 100% | Lowercased FQDN, e.g. `scranton.dmevals.local` |
| `host.hostname` | `keyword` | 100% | Short name |
| `host.id` | `keyword` | 100% | **Synthesised** — UUIDv5 of the FQDN (see below) |
| `host.domain` | `keyword` | 100% | `dmevals.local` |
| `event.original` | `keyword` | 100% | Complete source record as a JSON string. **Retrievable, not searchable** (`index: false`) |
| `soc.dataset`, `soc.dataset_kind` | `keyword` | 100% | Provenance |

### Frequently present

| Field | Type | Coverage | Notes |
|---|---|---:|---|
| `process.name` | `keyword` | 93.8% | Basename of the executable |
| `process.executable` | `keyword` | 93.8% | Full path |
| `process.entity_id` | `keyword` | 73.1% | Sysmon ProcessGuid — the reliable process-tree join key |
| `registry.path` | `keyword` | 39.9% | Full key path; `registry.hive` and `registry.key` also split out |
| `user.name` | `keyword` | 23.8% | Lowercased, no domain prefix |
| `related.user` | `keyword[]` | 23.8% | **Every** account named anywhere in the event |
| `event.outcome` | `keyword` | 20.9% | `success` / `failure` on audited events |
| `related.hash` | `keyword[]` | 10.7% | Every hash in the event, any algorithm |
| `file.path` | `keyword` | 10.5% | Also `file.name`, `file.directory`, `file.extension` |
| `dll.path` | `keyword` | 10.3% | Image-load events |

### Sparse but essential

| Field | Type | Coverage | Present on |
|---|---|---:|---|
| `process.command_line` | `wildcard` | 5.9% | Process creation, PowerShell host application |
| `powershell.command.value` | `wildcard` | 5.0% | 4103 payloads, classic 800 events |
| `network.transport` | `keyword` | 3.5% | Sysmon 3, WFP 5156/5158 |
| `related.ip` | `ip[]` | 3.0% | Any event naming an address, source **or** destination **or** DNS answer |
| `source.ip` / `source.port` | `ip` / `long` | 2.7% | Network + authentication events |
| `destination.ip` / `destination.port` | `ip` / `long` | 2.4% | Network events |
| `host.ip` | `ip` | 1.1% | Derived from outbound Sysmon 3 connections |
| `process.parent.name` | `keyword` | 0.7% | **Process-creation events only** (Sysmon 1, 4688) |
| `process.parent.entity_id` | `keyword` | 0.4% | **Sysmon 1 only** — the exact tree join key |
| `process.parent.command_line` | `wildcard` | 0.4% | Sysmon 1 |
| `winlog.logon.type` | `keyword` | 0.4% | `Interactive`, `Network`, `RemoteInteractive`, `Service`, … |
| `process.hash.sha256` / `.sha1` / `.md5` | `keyword` | 0.3% | Sysmon 1 |
| `process.pe.imphash` | `keyword` | 0.3% | Sysmon 1 |
| `file.hash.sha256` | `keyword` | 0.2% | Sysmon 15, 23 |
| `dns.question.name` | `keyword` | 0.2% | Sysmon 22 |
| `dns.resolved_ip` | `ip[]` | 0.2% | Sysmon 22, A/AAAA answers only |
| `dns.answers[]` | object | 0.2% | Full CNAME chain preserved |
| `powershell.file.script_block_text` | `wildcard` | 0.2% | 4104. 157 of day 1's 468 script-block events carry no text **in the source**; nothing is lost in transformation |

### Windows-native fields (lossless)

`winlog.channel`, `winlog.event_id`, `winlog.record_id`, `winlog.provider_name`,
`winlog.computer_name`, `winlog.task`, `winlog.opcode`, `winlog.activity_id`,
`winlog.process.pid`, `winlog.process.thread.id`, `winlog.user.*`,
`winlog.logon.id`, `winlog.logon.type`, `winlog.logon.failure.*`, and
`winlog.event_data.*` — every source field not promoted to ECS, preserved with
original casing and truncated at 2,048 characters.

---

## 6. Transformation

Source → ECS is done by `scripts/transform_apt29.py`.

### The source format

The published archive is **not** ECS and **not** winlogbeat output. It is NXLog
`im_msvistalog` output: one flat JSON object per line of raw Windows event-log
field names.

```json
{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,
 "Hostname":"SCRANTON.dmevals.local","Image":"C:\\ProgramData\\victim\\...",
 "CommandLine":"...","ParentImage":"C:\\Windows\\explorer.exe",
 "User":"DMEVALS\\pbeesly","Hashes":"SHA1=...,MD5=...,SHA256=...", ...}
```

A real mapping step is therefore required — this is not a passthrough load.

### Mapping rules

| Source | ECS target |
|---|---|
| `UtcTime` (Sysmon) → else `@timestamp` | `@timestamp` |
| `@timestamp` (collector receipt time) | `event.created` |
| `Channel` + `EventID` | `event.category` / `event.type` / `event.action` via a 100-entry taxonomy table |
| `Hostname` | `host.name`, `host.hostname`, `host.domain`, `host.id` |
| `Image` / `NewProcessName` | `process.executable` + `process.name` |
| `CommandLine` | `process.command_line` |
| `ProcessGuid` / `ParentProcessGuid` | `process.entity_id` / `process.parent.entity_id` |
| `Hashes` (`SHA1=..,MD5=..,IMPHASH=..`) | `process.hash.*` / `file.hash.*` / `dll.hash.*` + `process.pe.imphash` |
| `SourceIp`/`DestinationIp`/`SourceAddress`/`DestAddress` | `source.ip` / `destination.ip` |
| `Protocol` (name or IANA number) | `network.transport` |
| `Initiated` / WFP `Direction` (`%%14592`) | `network.direction` |
| `QueryName` / `QueryResults` | `dns.question.name` / `dns.answers[]` / `dns.resolved_ip` |
| `TargetFilename` | `file.path` + `file.name` + `file.directory` + `file.extension` |
| `TargetObject` / `Details` | `registry.path` / `registry.hive` / `registry.key` / `registry.data.strings` |
| `ScriptBlockText` / `ScriptBlockId` | `powershell.file.script_block_text` / `.script_block_id` |
| `Payload` + `ContextInfo` (4103) | `powershell.command.value`, `.invocation_details[]`, `.engine.version`, `.runspace_id` |
| Event 800 rendered message | parsed key/value → `powershell.*` + `user.name` |
| `LogonType` (`"3"`) | `winlog.logon.type` (`"Network"`) |

### Normalisation decisions

These are deliberate and affect how queries must be written.

1. **`user.name`, `host.name`, `host.hostname`, `host.domain` are lowercased.**
   The corpus mixes `SCRANTON$`, `scranton`, `SCRANTON.dmevals.local` and
   `DMEVALS\pbeesly`. Keyword fields are case-sensitive, so without
   normalisation a pivot on a user or host silently misses rows. Original
   casing survives in `winlog.event_data.*` and `event.original`.

2. **`winlog.channel` keeps its source casing** — the collector emitted both
   `Security` and `security`. It is preserved verbatim for fidelity.
   **Query `event.dataset` instead**, which is normalised (`windows.security`).

3. **`host.id` is synthesised** — UUIDv5 of the lowercased FQDN. The capture
   contains no native host GUID. It is stable across reloads, across day1 and
   day2, and across the synthetic baseline. It is *not* a real machine SID.

4. **Sysmon events take `user.*` from the `User` field**, the process owner —
   not from `AccountName`, which on Sysmon records is the Sysmon service
   identity (always `SYSTEM`). Getting this backwards would attribute every
   process on the estate to SYSTEM.

5. **Logon events take `user.*` from the target account** (`TargetUserName`),
   matching Elastic's own winlogbeat security module. The requesting subject
   stays in `winlog.event_data.SubjectUserName` and is made pivotable through
   `related.user`. It is *not* mapped to `user.effective`, which in ECS means
   "privileges assumed" — a different thing.

6. **`related.*` is populated on every document.** `related.user`,
   `related.hosts`, `related.ip` and `related.hash` collect every principal,
   hostname, address and hash named anywhere in the event. This is what turns
   "find everything involving this IP" from three OR'd queries into one term
   query (see Q17).

7. **HTML entities are decoded.** The Windows event XML arrives with `&lt;`,
   `&gt;`, `&amp;` in `CommandLine`, `ScriptBlockText`, `PipeName` and others.
   These are unescaped so script content matches what an analyst expects.

8. **The RTLO filename is passed through byte-for-byte, mojibake and all.**
   APT29's first-stage payload used U+202E (right-to-left override) to disguise
   the extension. The upstream collector already mis-decoded those bytes, so
   the published dataset contains `â€®cod.3aka3.scr` — the UTF-8 bytes of
   U+202E read as CP1252 — rather than the character itself. The transformer
   does **not** try to repair this: the corrupted form is what the source says,
   and silently "fixing" evidence is worse than preserving it. Query it with a
   wildcard on `*3aka3*`, and expect the same string in `event.original`.

9. **NT device paths are stripped of the `\device\` prefix.** WFP events report
   `\device\harddiskvolume4\windows\system32\dns.exe`. There is no reliable
   volume→drive-letter map in the capture, so the result is device-relative and
   documented as such.

10. **`-`, `""`, `N/A` are treated as missing** and omitted, rather than indexed
    as literal `"-"`. Windows writes `-` for "not applicable" throughout.

### Idempotency

Each document's `_id` is the SHA-1 of its **untransformed** source record,
indexed with the `index` bulk action. Consequences:

- Running `load` twice leaves exactly 197,428 documents. Verified.
- Exact duplicate source records collapse into one document.
- Two genuinely distinct events can never collide.
- Changing the transformer and reloading **updates documents in place** — the
  ids are derived from the source, not from the output.
- **An interrupted load is resumable.** If the loader is killed part-way
  through, just run `load` again: already-indexed documents are rewritten
  identically and the remainder is filled in. There is no partial-state cleanup
  and no need to `reset` first.
- After a reload the loader force-merges away the tombstones, so repeat loads
  do not grow the data volume.

### Time shifting

`SHIFT_TIMESTAMPS=true` applies **one uniform offset to every document in every
dataset**, computed so the newest APT29 event lands five minutes before now.
Relative ordering across the whole corpus is preserved exactly, so the intrusion
narrative still reads correctly and Kibana's "Last 24 hours" becomes useful.

Default is `false`, which keeps the real capture times and matches the published
ATT&CK Evaluations timeline. Note that shifting changes document ids (the
timestamp is part of the transformed document), so switching the flag is a
`reset --yes` + `load`, not an in-place update.

---

## 7. Reloading and resetting

```bash
# reload in place; document count does not change
docker compose run --rm loader load

# wipe the event data only, keeping cluster, template, roles and users
docker compose run --rm loader reset --yes
docker compose run --rm loader load

# add day 2: set LOAD_APT29_DAY2=true in .env, then
docker compose run --rm loader download
docker compose run --rm loader load

# load one dataset explicitly
docker compose run --rm loader load --datasets apt29-day1
```

Re-verify the checksum of a cached archive at any time with
`docker compose run --rm loader download`.
