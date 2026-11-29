# M4.5-A · Windows Execution Architecture
**Status:** DESIGN ONLY · 2026-11-29 · Proposed director review  
**Branch:** `design/m4-5-windows-execution` (branched from `main` at `d9f2126f6a7ad5316c35dba0987c3a319ebfedb0`).  
**Release flag:** `Windows Gate B = OFF`. No code change, merge, deployment or service modification.

## 1. Purpose and boundaries

Build an owner-controlled Windows 11 executor for LunexRemoteMCP that progressively replaces Termalin for scoped files, transfers, Git/Python/PowerShell/CMD, durable tasks and Unity Android APK builds. A remote ChatGPT OAuth login, a 30-day panel delegation and a paired outbound agent **must never** amount to standing shell, administrator or unrestricted filesystem rights.

Existing source reviewed: `scripts/agent.py` (HTTPS outbound polling, independent per-device bearer credential, retry and optional readonly/file transfer), `scripts/readonly_worker.py`, `scripts/sandbox_reader.py`, `scripts/check_windows_agent.ps1`, `docs/ROADMAP.md`, `docs/PROJECT_STATUS.md`, `docs/SAFE_COMMAND.md` and both R1/R3 security reviews. Main currently has a read-only Windows agent, Task Scheduler S4U recovery and typed host.info; M4.4 Gate A and Linux Gate B are still PR code, **not a Windows execution precedent**. The Windows implementation must be separate and never weaken the existing Windows CLI Gate B blocker.

**Important roadmap naming:** `docs/DIRECTOR_MVP.md` reserves M4.5 for *scoped files*, M4.6 for *durable jobs*, M4.7 for *Termalin-OFF acceptance*. This document is task `M4.5-A` (Windows architecture), **not authorization to supersede those delivery stages**.

## 2. Threat model and trust boundaries

Actors: owner HTTPS browser with CSRF-protected short session, delegated ChatGPT OAuth client (may be prompt-injected), public gateway (may be compromised), device agent (has bearer credential), local broker/supervisor, dedicated low-privilege execution identities, third-party developer tools. Threats include confused deputy, command/hash substitution, stale-page approval, approval forgery/replay, device impersonation, double execution after reconnect, path traversal, symlink/junction/reparse-point TOCTOU, NTFS hardlinks/ADS/UNC/device paths, filesystem write outside scope, credential theft (DPAPI, SSH keys, browser/RDP/VPN profiles), network exfiltration, DLL search-order attacks, process breakaway, inherited handles/tokens, blocked gateway, log flooding, malicious Git hooks/build scripts, package-install elevation and RDP/UI session exposure.

Assume gateway and remote model are **untrusted to grant owner consent**. A gateway HMAC under a key held by the gateway authenticates gateway messages only, not the owner's independent intent. For high-risk execution, implement owner signature with a private key unavailable to gateway, and verify with a pinned owner public key locally. Enrollment of that public key, changes and recovery require physical owner confirmation. Owner UI may obtain a signature via Windows Hello/companion local signer, FIDO2/WebAuthn proof **only if** the complete canonical job payload is cryptographically bound to the assertion and agent can verify the semantic approval; ordinary WebAuthn sign-in of a generic challenge is not sufficient. A simpler MVP may keep exact owner approval on gateway with explicit **trusted-gateway risk** and should be limited to typed non-shell operations. No unsupervised fallback to HMAC-only shell.

Security invariant: reject work when requested action, token, sandbox capability, binary, scoped path, executor identity, nonce, expiry, approval, policy revision, process supervision, or audit state cannot be verified. Treat automation and repair messages as untrusted input, not as instructions to grant privileges.

## 3. Alternative Windows mechanisms

| Control | Capability | Limitation | Decision |
|---|---|---|---|
| Separate unprivileged local account, non-admin | Windows ACL isolation of ordinary user resources; no current user's DPAPI, personal profile or SSH keys | Not a sandbox against all system resources; broad group grants or shared directories can undo isolation | **Required base** for execution worker |
| `CreateRestrictedToken` + restricted primary token / `CreateProcessAsUserW` | Strip privileges, restrict SIDs and integrity; explicit token for subprocess | Must validate requested primary-token access, logon type, groups, privileges, process creation rights and profile permissions; avoid `DISABLE_MAX_PRIVILEGE` or flags that weaken AppLocker without validating their documented semantics | **Required for generic executor**, in addition to separate account |
| Job Objects with `KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS`, memory, CPU caps, no breakaway | Kernel-enforced containment of job-member process lifetimes/resources, including nested jobs | Not a filesystem sandbox; breakaway/job-assignment races, inherited job handles, unsupported child configurations must fail closed | **Required** for every launched task |
| AppContainer / LPAC | OS-enforced file/registry/network capability boundary; no access to arbitrary user resources | Compatibility with legacy Unity, toolchains, installers, COM and GPU must be tested; a normal process must not be advertised as isolated merely because it is non-admin | **Preferred for constrained commands**, optional until tested for build profile |
| Windows Sandbox / Hyper-V isolated VM | Stronger boundary for untrusted installers/scripts and risky builds | More CPU/RAM/storage, edition/hypervisor availability and toolchain/license compatibility | **High-risk lane** / future hardening |
| App Control for Business / AppLocker, executable hashes | Executable/script allowlisting and optional PowerShell constraints | Not replacement for per-job approval or OS account isolation; policy deployment must not disrupt owner projects | Defense-in-depth after lab validation |
| Task Scheduler S4U | Survive logoff/reboot, noninteractive background agent | Does not grant GUI access or a proper restricted execution boundary; working account must not hold admin rights | Existing heartbeat agent only, do not reuse privileged account for executor |
| ACL + validated NT file handles | Exact file access under predefined roots; atomic replace and recovery | Reparse/junction/ADS/UNC/TOCTOU and hardlinks require handle-based validation | **MVP file lane** |

Microsoft references: [restricted token](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken), [job objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects), [nested jobs](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs), [AppContainer isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation), [App Control and PowerShell](https://learn.microsoft.com/en-us/powershell/scripting/security/app-control/how-app-control-works).

## 4. Proposed architecture and components

```mermaid
flowchart TD
  C["ChatGPT OAuth / propose only"] --> G["Gateway: policy, durable queue, audit"]
  O["Owner HTTPS + device-bound approval signer"] --> G
  G <-->|"Outbound HTTPS, mTLS or per-device bearer"| A["Existing Windows agent: heartbeat and typed polls"]
  G <-->|"Short-lived signed job / receipt"| W["Windows job dispatcher"]
  A --> T["Gate A: fixed typed diagnostics (no shell)"]
  A --> F["M4.5 scoped file broker (handle-based)"]
  W --> V["Local signed-grant verifier + replay ledger"]
  V --> S["Windows supervisor + independent watchdog"]
  S --> J["Job Object + restricted token + ACL / AppContainer"]
  J --> E["Dedicated non-admin worker"]
  E --> B["Profiled Git/Python/PS/CMD / Unity builds"]
  S --> R["Durable status / bounded artifact references"]
```

**No listener on public Windows interfaces.** The existing Python outbound agent remains transport + typed diagnostic orchestrator and never invokes arbitrary remote command text. Separate Windows Native Broker (`.NET 10` or native Rust/C++ with carefully reviewed P/Invoke) validates owner-signed jobs locally and exposes a named pipe restricted by explicit SDDL to the transport identity. **Do not run a LocalSystem execution service with broad user-controlled paths**. If a privileged bootstrap is ultimately needed, it must be a narrow, auditable installer/registration component only, with signed allowlisted operations and interactive confirmation; no general admin exec.

Three independently deliverable gates:

- **Gate A, diagnostic:** `os.identity`, `host.uptime`, `disk.free`, optional bounded process and temperature metrics from fixed APIs; no shell, scripts, writes or unsolicited sensitive data.
- **Gate F, typed files and transfers:** allowlisted root IDs + exact operations `list/read/write/mkdir/rename`, binary upload/download with SHA-256/resume, atomic staging/rename, quotas, ACLs and rollback. Separate owner approval for each write scope; never use a free-form path to escape mapped root. This is the fastest safe Termalin replacement milestone.
- **Gate B, owner-signed execution:** fixed executable profile and explicit canonical argv/working root; no `cmd /c` or `powershell -EncodedCommand` in MVP. Generic scripts and developer tools are subsequent opt-in profiles with additional isolation, per-job risk and network policy.

**File broker details:** map signed `root_id` to locally configured absolute canonical directory; deny system directories, profile secrets, Windows/Program Files, `C:\TestGame` unless owner separately opts in; limit tree depth/size/types, reject `\\?\`, `\\.\`, UNC, ADS, reserved devices, reparse traversal, symlink, hardlink ambiguity and case-folding collisions. Use `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`, file identity/volume checks and parent handle security checks; handle-based relative traversal using native NT APIs only after dedicated review. A pathname `Path.resolve()` check is never sufficient for Windows TOCTOU. Use staging on same volume with owner ACL, fsync/flush, versioned backup and `ReplaceFileW` or reviewed atomic rename; if replace semantics unavailable, fail closed. Root permissions must be granted at OS ACL level only to the file-broker SID and named workspace SID. Never inherit owner's interactive session token.

**Transfer:** chunk-bound and total-byte quotas, storage quotas, SHA-256 of entire file, symlink/reparse checks per open, restart-safe offset+digest, explicit destination root grant, malware scanning where possible, no anonymous download URLs. Downloading arbitrary executable from internet is not the same permission as executing it.

## 5. Windows execution broker and lifecycle

1. **Proposal:** ChatGPT provides typed operation or command profile with canonical JSON containing `protocol_version`, `device_id`, `job_id`, `policy_revision`, `operation/profile_id`, exact executable identity (path + file hash/publisher + signature policy), argv array (not parsed from raw shell text), `working_root_id`, input artifact hashes, optional network scope, resource caps, `nonce`, `issued_at`, `not_before`, `expires_at`, `duration_limit`, `output_policy`, `rollback_policy`.
2. **Owner review:** privileged operations require explicit confirmation of device, executable profile, complete command and parameters, effective file/network scope, predicted side effects, expiry and duration, ideally a direct owner signature of the canonical digest. Multiple approvals for long-run template use are **not** equivalent to a standing generic shell grant.
3. **Agent receipt:** parse schema with strict allowlist, independent owner signature verification and local policy revision; store nonce/job ID atomically in a hardened SQLite/DPAPI-protected or ACL-restricted replay database **before** any effects. A gateway signature alone is not sufficient for broad shell.
4. **Local preflight:** reject if Windows protections unexpectedly disabled, identity not restricted, sandbox mechanism unavailable, path/executable hash mismatch, ACL not as expected, environment/handle sanitization not possible, clock deadline exceeded, unsafe overlapping workspace lock, or job resource limits cannot be configured.
5. **Create suspended:** obtain restricted token with no administrative privileges, create Job Object with kill-on-close and no breakaway; use `CREATE_SUSPENDED` then `AssignProcessToJobObject` while suspended **before ResumeThread**, and fail closed on assignment error. Prefer `PROC_THREAD_ATTRIBUTE_JOB_LIST` where available/verified to avoid races. Ensure child cannot inherit job handles, pipe tokens, device credentials or files. Use explicit working directory, clean environment block and controlled DLL search paths.
6. **Run:** local supervisor owns process handles and Job Object. Stream stdout/stderr through bounded ring buffers (e.g. 16 KiB retained per stream) with independent pipe drainer; total output rate/disk quotas; metadata-only to MCP. Do not block watchdog on network. A single-shot local monotonic deadline and Job Object limits apply even if gateway is unreachable.
7. **Cancel/revoke:** cancellation is an authenticated control plane event; when gateway is unreachable, a short offline grace period **may only** be used for approved durable jobs with explicit offline policy, otherwise terminate locally. Local cancel UI / emergency switch revokes all capabilities. Inflight job cancellation kills the Job Object and observes completion/descendant drain before reporting stopped.
8. **Completion:** persist `accepted`, `verified`, `started`, `completed`/`cancelled`/`failed`/`unknown` in separate durable local ledger. Mark `started` only after process creation and job assignment. Never silently replay unknown-outcome non-idempotent operations after restart.
9. **Result:** only exit/status/timestamps, bounded redacted metadata and artifact SHA+URL references. Detailed logs only via separate owner-approved scoped read. Audit events hashed and externally anchored where feasible; secrets never logged.

Resource policy **defaults for first lab profile, not verified guarantees:** one concurrent job; 30 s execution; 256 MiB memory; max 4 subprocesses; bounded output 16 KiB per stream; no network; read-only tools + one disposable workspace. Unity/build profile uses separately owner-approved CPU/memory/disk budgets and longer duration, never recycled from shell MVP.

### Separation of runtime profiles

| Profile | Purpose | Isolation and permissions | Release |
|---|---|---|---|
| `diag.read` | Fixed host telemetry | Readonly APIs, no shell | independent, first |
| `file.scoped` | List/read/write/transfer in granted root | ACL-rooted typed broker + SHA and rollback | first MVP |
| `exec.inspect` | `git status`, `git diff --stat`, `python --version` | signed argv profile, restricted account, Job Object, no network | first command MVP **only after audited broker** |
| `exec.git` | Git fetch/clone/commit/push | dedicated workspace, network allowlist or owner-approved proxy, constrained Git hooks/config environment | later, separately approved |
| `exec.script` | PowerShell/CMD/Python script | untrusted code: AppContainer/VM or per-job isolated profile; PowerShell application control; no implicit admin | later |
| `build.unity` | Launch Unity batchmode, Gradle/SDK, Android APK | dedicated non-admin build identity, project-scoped write, managed SDK/licenses, GPU/session requirements verified, owner budget, Job Object, artifact signing isolated | later |
| `install.tools` | Install development tools | staged verified signed packages/allowlist, offline hash+publisher check, dedicated installer flow and owner interactive elevation if necessary | later, not generic command grant |
| `job.durable` | Long-lived controlled jobs | persistent supervisor + Job Object, crash/reboot/lease recovery, output spool quota | after M4.6 acceptance |

**Unity nuance:** Unity Editor may require a logged-in desktop, licensing, GPU, and substantial RAM. Restricted AppContainer may break required APIs. Design an explicit **build agent in a dedicated non-admin user profile** with project ACL only, own build cache and SDK, and a one-writer-per-Unity-project lock. Run `-batchmode -nographics -quit` only when compatible; interactive editor/GUI tasks require separate user session and later M5 UI consent, never piggyback RDP or owner session. APK signing keys are stored outside build worker reach and injected through separately approved signing step, never in logs. Do not modify existing Unity installs during this design stage.

## 6. Lessons from Linux Gate B reviews

- **R1 CRITICAL output OOM:** never call `capture_output=True` on untrusted continuous output; memory and disk output are separately bounded, verified under adversarial high-rate stdout and stderr.
- **R3 sandbox shim:** security tests must exercise the **real Windows restricted token/AppContainer/ACL** boundary; mock tests alone do not establish isolation.
- **R3 detached descendants:** no `taskkill /T` as sole boundary; Job Object with kill-on-close and non-breakaway, and real nested/detached-child tests.
- **R3 gateway stall:** HTTPS cancellation polling must not block the local watchdog. Network and execution control run in independent tasks/processes.
- **R3 HMAC limitation:** gateway HMAC is not proof of owner intent; require independent owner-signed job for high-risk operations, or disclose trusted-gateway assumption and restrict to typed safe operations.
- **R3 started receipt:** mark started only when actual child process exists **inside** the enforced Job Object.
- **R3 unknown outcome:** journal non-idempotent actions, do not auto-retry after ambiguous disconnect.
- **R3 filesystem:** sandbox root mode or path prefix alone is insufficient; OS ACL and handle-based defenses, real negative E2E.

## 7. Implementation work packages

1. **M4.5-A, architecture (this deliverable):** review and documented design; no changes outside this file.
2. **M4.5-F1, typed Windows files (P0):** root grants, ACL-backed read-only list/read with secure Windows handle checks. Directory tree tests and owner audit. No commands.
3. **M4.5-F2, safe writes/transfers (P0):** mkdir/rename/staged atomic write/undo plus resumable SHA-256 binary transfer, quotas, Windows reparse/hardlink/ADS tests. Owner scope grant.
4. **M4.6-J1, durable task protocol:** states, leases, local receipts, anti-replay, watchdog, offline semantics; test without launching OS commands.
5. **M4.5-W1, native sandbox prototype:** separate account, restricted token, Job Object and optional AppContainer on **disposable Windows 11 lab**. Run only fixed trivial signed probes, no shell, and prove denied host secrets/network, breakaway, resource caps and recovery.
6. **M4.5-W2, signed execution:** full owner key lifecycle, canonical payload, local verification/replay; staged Git read-only commands; independent security review.
7. **M4.6-J2, long jobs:** Git network profiles, controlled Python/PowerShell/CMD, resilient log/artifact upload, scoped cancel/revoke, no session-hijack.
8. **M9-W, Unity/Android:** dedicated build identity, project lock, SDK/cache, deterministic builds and APK hash/signing, automated rollback, performance profile.
9. **M7.1 bootstrap/backup + M4.7 Termalin-OFF:** independently install/recover using own GitHub and repo-pinned artifacts; owner-permitted clean-host test and staged release.

All packages must have separate opt-in flags, CI targets and security reviews; work on isolated branches. Cursor's active M4.4-R4 branch is not a dependency or write target.

## 8. Tests and release acceptance

**CI (Windows 11 GitHub runner + disposable self-hosted VM):**
- Schema canonicalization, owner signature (valid/invalid/expired/changed device/changed command/changed policy), key revocation/rotation, malicious UTF-16/unicode, monotonic deadline under clock drift and one-use nonce across concurrent invocations/reboots.
- Without owner consent: no started/leased commands or writes; OAuth delegation cannot create signed execution grants. Denied, expired, replayed, cross-device, swapped-argv and tampered artifact requests fail closed.
- Real restricted SID integrity/token privileges, profile/ACL, inherited handles, inaccessible DPAPI, SSH/RDP/VPN/browser secrets, system files, registry and network; no virtual/simulated-only sandbox acceptance.
- Reparse points, junctions, symlinks, hardlinks, ADS, UNC, NT native/device paths, long path, case collisions, read/write TOCTOU, file sharing locks, atomic crash recovery and rollback.
- Real process tree: child, grandchild, detached/CREATE_BREAKAWAY_FROM_JOB and nested-job attempts; no survivors after cancel, owner revoke, expiry, broker crash or host shutdown. Verify cleanup via PID/query, not only success response.
- Concurrent pipes with continuous multi-GiB-equivalent output to stdout and stderr under tiny memory limits; verify bounded resident memory, no deadlock and accurate truncation flags.
- Gateway blackhole / TLS error / 15-second blocked request / DNS outage mid-command: independent watchdog still kills within local deadline, no duplicated job after reconnect.
- Scripts/Git: malicious post-checkout hooks, `GIT_CONFIG_SYSTEM`, `PYTHONPATH`, DLL search order and PowerShell profiles never inherit unsafe state; App Control policies not weakened.
- Build profile: Unity fails cleanly under restricted token if unsupported; approved project-only APK build, no unauthorized reads of other projects, signing secrets isolated, project lock enforced.
- Compatibility: existing S4U heartbeat, VPN tunnel, SSH, RDP, owner browser session and independent Gate A remain healthy; no changes to network adapters or service startup defaults.

**Release gates:** documented threat-model sign-off, passing Windows unit/integration + real isolated VM negative tests, independent security review, package signature and SBOM, secure key provisioning, reviewed no-inbound listener, safe rollback and encrypted backup, owner browser opt-in, emergency local deny, physical test on designated non-production Windows 11 before any live opt-in. Production enabling or changing VPN, SSH, RDP, Windows policies, Task Scheduler and games is outside this design task.

## 9. Minimal safe Termalin replacement MVP

**Do not wait for generic PowerShell or admin shell.** Ship, after separate authorizations:
- Existing reliable Windows outbound HTTPS heartbeat + typed `host.info`/`os.identity`/`host.uptime`/`disk.free`.
- Per-root typed read/list and owner-approved write/mkdir/rename; resumable exact-file transfers with SHA-256 and atomic rollback.
- Safe job queue to monitor/cancel typed operations and produce bounded result receipts.
- Optional minimal signed `exec.inspect` on disposable Windows account for Git status/version checks **only after** token, Job Object and detached-child tests PASS.
- M7.1 bootstrap/backup and M4.7 physical Termalin-OFF acceptance.

These cover the first useful Windows file/diagnostic workflows without pretending to have full unrestricted Termalin parity. Unity builds, arbitrary CMD/PowerShell, installers, device administration and GUI automation are **explicitly not in the first MVP** and require stronger profiles and owner approval.

## 10. Decision log and non-goals

- Recommend **dual-lane** architecture: typed file/diagnostic broker first; separate restricted Windows process supervisor second. No global admin user or arbitrary shell in the first lane.
- Prefer **separate non-admin account + restricted token + Job Object** as core execution baseline; AppContainer for compatible workloads, VM for risky tooling. Treat actual isolation as **unverified until VM tests**.
- Require local owner-signed command grants for high-risk execution and durable anti-replay; gateway-only HMAC insufficient for compromise-resistant owner proof.
- Windows Gate B remains disabled; M4.4 Linux branch/PR and its working code untouched.
- No merge/deploy, production service modifications, VPN/firewall/SSH/RDP changes or game project access in this assignment.

**Architecture status:** READY FOR DIRECTOR DESIGN REVIEW, NOT implementation acceptance or rollout permission.
