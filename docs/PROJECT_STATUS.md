# Lunex Remote MCP: verified status

**Updated 2026-11-29.** Public repo: https://github.com/maillunex-lang/LunexRemoteMCP.

## Director P0 priority, 2026-11-29

Termalin expiration risk makes safe Windows/VPS commands, files and jobs urgent. M4.4 is assigned to Cursor (PR only), executor NOT implemented/deployed. M6.5+ deprioritized. See [director decision](DIRECTOR_MVP.md) and [Cursor task](CURSOR_TASK_M4_4.md). No runtime services altered by this planning commit.

## M4.5-F1 · Windows File Broker implementation candidate (2026-11-29)

**BRANCH ONLY; NO MERGE/DEPLOY; Windows Gate B remains OFF.** Own branch: \`feature/m4-5-f1-file-broker\` (base main \`d9f2126\`). Does not alter Cursor's M4.4-R4 work or running Windows/VPS agents. Design copied from approved \`7f45aaa\`; see [Windows File Broker](WINDOWS_FILE_BROKER.md).

- New \`scripts/windows_file_broker.py\` local opt-in restricted to an operator-selected Windows root, with typed disk/list/stat/search/UTF-8 read/line ranges, create/edit/mkdir/copy/move/soft-delete/SHA-256.
- New \`file_broker_queue.py\`: SQLite one-shot requests and leases; reuses owner folder grants, SecurityPolicy (deny by default), separate read/write \`send/receive\`, device authentication, OAuth \`files:transfer\`, delegated ChatGPT, audit and explicit browser approval for delete. Agent CLI has new opt-in \`--file-broker-root\`; there is **no default remote filesystem access**.
- 15 \`panel_fs_*\` MCP tools, owner HTTPS file-only policy and delete confirmation with full request SHA and target details. Worker forbids arbitrary subprocess / PowerShell / CMD.
- Linux + real GitHub-hosted Windows tests use ephemeral/synthetic sandbox folders, not user projects; the GitHub Actions \`windows-file-broker\` job exercises Win32 file handles.
- **Not production-ready:** independent negative Windows NTFS ACL/reparse/TOCTOU and simultaneous mutation review pending; no isolated full physical agent E2E, no live rollout. Existing file transfer and Gate A preserved by tests. See [M4.5-F1 implementation review](reviews/M4.5-F1-IMPLEMENTATION.md).

## Current snapshot (supersedes historical entries below)

- Three agents online; actual ChatGPT delegation active, scoped grant creation/revocation and 70,000-byte Windows→Android transfer verified. No active file grants after test.
- Gateway da3ac5d; 210 tests; no arbitrary shell, desktop or filesystem writes. Large APK and durable resume pending.
- [Physical test report](reports/2026-11-29-M6-E2E.md) · [Next tasks](NEXT_TASKS.md).

## Historical acceptance snapshot

| Stage | Status | Evidence / remaining gate |
|---|---|---|
| M0 | Accepted | HTTPS diagnostic MCP with authenticated ping and restricted application folder |
| M1 | Accepted on Ubuntu | Docker, GitHub Actions and clean Ubuntu installation; independent public ACME migration remains untested |
| M2 | Accepted for remote:read | The owner connected real ChatGPT and invoked ping and roadmap_task_context after OAuth; expanded/write scopes are not enabled |
| M17 | Core implemented | Automatic task hierarchy, managed indexes, document links and token-bounded context; remote roadmap apply remains gated |
| M18 | M18.1 library implemented | Per-project SQLite memory + tests; private memory is not yet remotely exposed through MCP |
| M3.1 | Implemented and tested | Device SQLite registry, expiring owner-approved pairing, per-device credentials, revocation |
| M3.2 | Paired and connected | Real LUNEX-Windows and Lunex-VPS agents send 30-second heartbeat; Windows Task Scheduler and VPS systemd autostart configured; neither has reboot acceptance yet |
| M3.4 | Security kernel partially implemented | Default-deny policies, readonly/allowlist/full policy evaluation, single-use approvals, hash-chained audit, owner audit summary, readonly connected_devices MCP. Public remote writes remain blocked; secure limited owner policy UI is being tested |
| M3.6 | Intent queue core implemented, not an executor | SQLite per-device task intent store, idempotent requests, approval state transitions, cancellation and five-minute expiry. Owner dashboard shows pending tasks after password verification. No agent execution enabled. |
| M3.7 | Owner dashboard deployed | 15-minute owner session, CSRF/same-origin, login throttling, paired-device deny/readonly admin. 95 tests and CI 3/3 successful; no shell/file writes. |
| M3.8–M3.11 | Gateway deployed; agent opt-in not activated | Strict host.info queue and agent opt-in, cancellation, bounded result, 110 tests, CI 3/3. Windows/VPS remain heartbeat-only deny. |
| M3.3 | Owner paired iQOO 15R with APK 0.1.1; heartbeat confirmed online | Native Android 17-compatible source, Keystore AES-GCM, foreground HTTPS, pairing and host.info. APK signed for testing only; no physical phone acceptance. |
| M3.5, M3.15 | Partially physically accepted | Android 17 owner pairing and heartbeat online proven; background lifetime and Windows reboot remain open. |
| M4.1 | Local-only sandbox verified on Windows and VPS | Fixed-root list/read with small UTF-8 test files; 125 local tests, CI 3/3 green. No remote file API or live agent dispatch. |
| M4.2A | Local-only core tested, NOT network enabled | In-memory text transfer queue, owner/test capability, bounded leases, paired readonly devices, 13 security tests; real relay requires M4.3. |
| M4 onward | Planned | Shell/file/desktop capabilities only after M3 security gates |

## Privacy, transport and operations

- Public OAuth gateway: https://rikagro.ru/mcplunex/mcp; owner device page: https://rikagro.ru/mcplunex/owner/devices.
- Both outbound agents are authenticated separately from ChatGPT; no inbound Windows port or VPN changes.
- Current agent sends heartbeat only. **No remote shell/PowerShell execution, filesystem write or screen access. Android test APK exists but is not yet installed/accepted.**
- Task intents persist in `/state/tasks.sqlite3` and contain only action types, device IDs and status. No shell text, file paths or environment variables can be submitted. See [TASK_QUEUE.md](TASK_QUEUE.md).
- The new security DB is private `/state/security.sqlite3`. Device policies default to `deny`; the active read-only heartbeat protocol is unchanged. The owner controls pairing via a password form. OAuth still permits `remote:read` only.
- Audit is hash-chained for tamper detection, but **not immutable against database administrators**; external anchoring and stronger rate limits/CSRF controls remain roadmap items.

## Roadmap and documentation

- [Main roadmap](ROADMAP.md), [M3 agent transport](AGENT_TRANSPORT.md), [M3 security policies](SECURITY_POLICIES.md), [Termalin parity matrix](TERMALIN_PARITY.md).
- [Intelligence Engine](INTELLIGENCE_ENGINE.md), [Roadmap Engine](ROADMAP_ENGINE.md).
- All priorities and dependencies are indexed by `docs/roadmap/catalog.json` and generated `docs/roadmap/INDEX.md`.
- For each accepted package, executor must update this status, catalog, main roadmap, regenerated indexes, relevant tests and commit them together.

## M3.4 deployment acceptance (2026-11-29)

- Implementation commit: `845d076`; [CI run 46189533596](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46189533596) **3/3 success**, 74 Python tests. `docs/roadmap` validation: 19 stages, 27 tasks, 0 warnings.
- Private, integrity-checked backup copies of both OAuth and device SQLite databases made before rollout. Gateway updated in isolated Docker runtime `/opt/lunex-remote-m2-check`, version `845d076`, health **healthy**.
- After deploy: `connected_devices` returns LUNEX-Windows and Lunex-VPS both **online** with effective policy **deny**; owner devices page HTTPS 200, unauthorized MCP request 401, Nginx and old diagnostic MCP active, no fresh application errors in the sampled window.
- The connected ChatGPT plugin discovery still lists the earlier **six** tools. The seventh `connected_devices` was verified in the Docker runtime but **not yet exercised through the ChatGPT client**; reconnect/refresh may be required.
- Windows and VPS agents remain unchanged and only send heartbeat. No file write or shell execution is possible from this release. Reboot verification remains open.

## M3.6 live acceptance (2026-11-29)

- Source: `ba37ae2` (queue plus isolated CI SQLite path), [GitHub Actions 46190136632](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46190136632): **3/3 success**, 89 local unit/integration tests.
- Backed up OAuth/device/security SQLite databases privately before Docker rollout; `/opt/lunex-remote-m2-check` now runs `ba37ae2`, health **healthy**. Task queue DB created with 0 pending intents, owner page HTTPS 200, no-token MCP 401, no new errors in sampled logs.
- Both real agents still **online**, with policy `deny`; no agent code was updated or commands sent. Nginx, old diagnostic MCP, VPS agent and Windows VPN continue unchanged.
- Owner dashboard can display pending intents after password verification; no request submission / owner approval endpoint or agent execution path is enabled yet.

## Next mandatory gates

1. Verify the security kernel and readonly device inventory in local tests, Docker and actual OAuth MCP; keep passwords/credentials out of logs.
2. Build the owner policy administrator with CSRF/rate limits/higher OAuth scopes, then add signed payloads, agents-side sandbox and explicit execution approval. M3.6 is a persistent **intent-only** queue, not yet executable.
3. Build Android client and verify all three device categories; reboot-test Windows/Linux autostart when approved.
4. Proceed to M4 restricted shell, files and jobs. **Do not replace live agents until permission model, cancellation and rollback are tested.**

No production game services, firewall, SSH, VPN or unrelated projects are modified by this release.

## M3.7 live acceptance (2026-11-29)

- GitHub CI [46190649035](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46190649035): all 3 jobs green; 95 Python tests pass.
- Private integrity-checked backups of OAuth, device, security and task SQLite databases created before update. Live gateway Docker SHA `82610ad` healthy, owner UI HTTPS 200, unauthorized MCP 401, no new errors in sampled logs.
- LUNEX-Windows and Lunex-VPS both online with policy deny. Windows Amnezia VPN and old heartbeat-only agents were not modified.
- New owner dashboard uses 15-minute cookie session, SameSite/HttpOnly/Secure over public HTTPS, Origin + CSRF checks, bounded login attempts, and **deny/readonly only** permissions. It does NOT run remote commands.
- Next: owner physical UI acceptance, signed restricted agent work protocol with read-only sandbox and anti-replay, then staged execution with approval.

## M3.8–M3.11 live acceptance (2026-11-29)

- GitHub CI [46191092892](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46191092892): 3/3 success; 110 local tests.
- Private integrity-checked backup copies of OAuth, device, security, task and owner-session SQLite databases taken before deployment. Live Docker SHA `1d1aa90` healthy, owner UI HTTPS 200, no-token MCP 401, unauthenticated agent work 401, no new errors in sampled logs.
- Both real Windows and VPS agents online, policy deny, legacy heartbeat unchanged. New host.info read-only worker exists in GitHub and is **opt-in**. Physical delivery of a job to a real Windows/Linux agent has not yet been accepted.
- No command execution, file read/write, desktop control, OAuth write scope, or Android APK.

## M3.12 VPS physical test and M3.13 Windows blocker (2026-11-29)

- VPS /home/gamedev/.local/share/lunex-agent/agent.py updated with saved private backup, systemd service amended with `--readonly-work`, systemd verification and restart passed. Nginx/legacy MCP remained active.
- One real host.info job over public HTTPS completed through **our own VPS agent**: Linux / kernel 7.0.0-42-generic / 4 CPUs. Default-deny was temporarily changed to readonly for this controlled test and **restored to deny** immediately afterward. Audit integrity check passed.
- Windows code files agent.py and readonly_worker.py prepared and syntax-checked, VPN remains active. Prior agent and Task Scheduler XML backed up under user local app data. However Task Scheduler `LunexRemoteAgent` LastTaskResult **267011** (task has not run); Start-ScheduledTask did not produce a durable process. Test Start-Process briefly succeeded but child disappeared after the remote-command session. No verified reliable Windows heartbeat startup from this test. Reverted task configuration to heartbeat-only (no --readonly-work).
- Windows old last_seen can remain recently online for up to 90 seconds after process stops, so **do not claim Windows currently connected** without a fresh, advancing heartbeat measurement. Next step: fix Windows scheduled task logon/start path without disabling Amnezia, get durable process and physical host.info result with owner policy, then restore deny.
- Do not silently enable readonly on Windows, auto-run shell/file changes, or alter Windows VPN/logon.

## M3.13 Windows recovered: verified live S4U + host.info (2026-11-29)

- Root cause of Windows Task Scheduler status 267011: task required the InteractiveToken of user `maill`, but active desktop/RDP session was under `lunexrdp`. A separate minimal scheduled probe also never ran. `267011 = 0x41303` means task never executed, not a Python error.
- Before changing the task, exported Task Scheduler XML backup in `%LOCALAPPDATA%\LunexRemoteMCP\backups`. Task's principal changed to S4U (same maill SID, no interactive logon), **no user passwords, VPN, accounts or Windows login were modified**. Test Start-ScheduledTask succeeded: State `Running`, LastTaskResult 267009 (running).
- Enabled `--readonly-work` in the scheduled task; restarted ONLY LunexRemoteAgent scheduled task and observed one durable process outside SSH session. No duplicate Python agent.
- Physical host.info via HTTPS from Windows finished: `platform=windows, system=Windows, release=11, cpu_count=16`. Owner-authorized temporary policy `readonly` was restored to `deny`; audit hash-chain validates. VPS also online with deny; MCP unauthenticated endpoint still returns 401. Amnezia process remains running.
- M3.13 accepted except reboot resilience, which remains a dedicated M3.14 test. No reboot was performed. No shell, file access, screen control, or Android APK was enabled.

## M4.1 sandbox local core (2026-11-29)

- Prepared `scripts/sandbox_reader.py`, tested only with temporary sandbox files, not user project content. Local default root Windows `%LOCALAPPDATA%\LunexRemoteMCP\read-sandbox`, Linux `~/.local/share/lunex-agent/read-sandbox`. File names/size/extension constrained; no nested paths, symlinks, hardlinks (POSIX), Windows reparse points, or arbitrary shell access.
- `tests/test_sandbox_reader.py` adds 15 security tests; local suite has 125 tests. This is intentionally **not connected** to existing device transport, public MCP, OAuth, or live agents. Neither Windows nor VPS production files were read.
- M3.14 Windows reboot check remains open until the user restarts tomorrow. Added `scripts/check_windows_agent.ps1` for read-only inspection after restart; it does not schedule or perform a reboot.
- M4 remains INCOMPLETE. The 36-tool Termalin parity table must not claim any new equivalent method until physical authenticated device+owner validation.

## M4.1 physical local sandbox acceptance (2026-11-29)

- GitHub CI [46192675736](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46192675736): 3/3 jobs green; tests: 125 (15 new sandbox-specific).
- Windows: downloaded exact `3c9d001` sandbox_reader and check_windows_agent script into the user's existing LunexRemoteMCP local folder. Created *only* `read-sandbox/probe_m41.txt` as a harmless sample. Local Python list and UTF-8 read succeeded; the existing scheduled Windows agent remains Running (one instance), VPN running.
- VPS: installed identical offline sandbox_reader under `/home/gamedev/.local/share/lunex-agent/`, created `read-sandbox/probe_m41.txt` owned by gamedev with restrictive permissions. Local Python list/read succeeded. VPS agent, Nginx, Docker remain active.
- Windows ExecutionPolicy prevented launching a downloaded `.ps1` file directly. Did **not** disable or bypass this policy; equivalent read-only checks via Termalin PowerShell succeed. Owner's reboot planned for later, not performed.
- M4.2 is future work: typed authenticated owner-approved sandbox.list/read via agent. Current remote agent still executes only `host.info`, and both devices remain `deny` by default. No user project files were accessed by the sandbox test.

## M3.3 Android test APK built (2026-11-29)

- GitHub research: MeshCentralAndroidAgent (Apache-2.0), PocketMCP (MIT), Termux:API (GPLv3, referenced only) were evaluated; original Android Java app has no third-party runtime dependencies.
- Native `ru.rikagro.lunexagent` package: SDK 29–36, target 36; explicit owner pairing with a 10-minute code; HTTPS outgoing to the existing gateway; Android Keystore AES-256-GCM for the device bearer credential; user-started foreground dataSync with notification/stop and 30-second heartbeat. No phone-side shell/ADB/file/Accessibility access.
- SDK Build Tools 36.0.0 on VPS built a **test-signed APK**; zipalign and apksigner verified. Exact artifact recorded in [ANDROID_AGENT.md](ANDROID_AGENT.md). The server and running Windows/VPS agents were **not** modified for this build.
- Android 17 physical installation, owner pairing and heartbeat remain unverified until owner installs. Android 15+ dataSync time limit and OEM background throttling must be tested before persistent claims.

## M3.3 Android release acceptance (2026-11-29)

- Test prerelease: [android-agent-v0.1.0-alpha](https://github.com/maillunex-lang/LunexRemoteMCP/releases/tag/android-agent-v0.1.0-alpha), APK SHA-256 `980a675b1d7338acd51c93bdf8179c27e0a7534be1eb5e9a6fbe1f6e2c66b5ef` verified against independent download.
- Clean Android CI 46193911036 green; main server CI 46193911037 all 3 jobs green; 132 local Python tests. APK signed by test key, Android SDK 36 manifest min29/target36.
- No Android deployment was attempted without owner. Mobile status remains unpaired; existing VPS, Windows and Amnezia untouched.
- Next checkpoint M3.15: user installs test APK, confirms one-time code in owner portal, launches foreground connection, verifies 3 devices online.

## M3.16 owner reverse-proxy origin hotfix (2026-11-29)

- Owner observed «Источник запроса отклонён» while signing into `https://rikagro.ru/mcplunex/owner/devices`. Root cause in `server.py`: browser Origin was compared to issuer including URL path, and cookies were scoped to internal route instead of public prefix.
- Fix and public-prefix ASGI integration test: correct browser origin, HttpOnly Secure SameSite=Strict cookie Path, rejected forged origins and CSRF, valid owner login and pairing approval. Suite: 133 tests.
- Prior to deployment, six private SQLite DBs were backed up with `sqlite3.backup`, each `PRAGMA integrity_check=ok`, under `/root/lunex-backups/owner-origin-cookie-20261128T220134Z` on VPS. No user password or live code needed for the simulated login test.
- Keep device access policies at default deny, leave Windows/VPS agents, Amnezia, Nginx and games unchanged.

## M3.16 public owner portal hotfix deployed (2026-11-29)

- GitHub Actions [46194559975](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46194559975): 3/3 green.
- Deploy repository at /opt/lunex-remote-m2-check updated to commit `12be03c`; Docker gateway healthy. No Nginx or game service changes.
- Public HTTPS: GET owner 200; form action contains /mcplunex/owner/devices/login. POST with correct Origin and deliberately invalid password reaches **password denial**, not Origin denial; foreign Origin still rejected 403. No real owner password entered or stored in diagnostics.
- New realistic ASGI test confirms valid owner password, cookie Path /mcplunex/owner/devices, Secure/HttpOnly/SameSite, CSRF, successful pairing approval and logout using test credentials only. Physical owner browser login still requires user confirmation.
- MCP without OAuth 401; unauthenticated agent work 401. Windows/VPS remain online under deny, security audit hash chain valid, Nginx and VPS agent active.
- Six state DB backup copies: /root/lunex-backups/owner-origin-cookie-20261128T220134Z (integrity check OK).

## M3.17 browser-origin verification (2026-11-29)

- Commit `081703d` deployed successfully after CI [46194817469](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46194817469) 3/3 green. Public GET returns `Referrer-Policy: same-origin`.
- Real Chromium 159 in mobile emulation submitted invalid diagnostic password via actual HTML form; request Origin matched `https://rikagro.ru`, password rejection not origin rejection. This validates desktop Chromium mobile emulation only, **not the owner's iQOO physical browser**.
- Both existing Windows/VPS agents online under `deny`; audit chain valid; Nginx/VPS agent active. No change to VPN, Windows, Android APK or game services.

## M3.18: Android iQOO Keystore pairing failure fix (2026-11-29)

- Physical screenshot: original Android app displays generic VPS connection failure. Nginx already recorded **two requests from Android 17 I2508 with 201**, narrowing problem to client post-response handling. Source `SecureStore.write` independently confirms Android Keystore caller-supplied IV policy mismatch.
- Native Android Agent `0.1.1`: provider-generated GCM IV from `Cipher.getIV()`, exact persisted data format kept. Added sanitized UI diagnostics for HTTP, HTTPS and Keystore failures, without raw tokens, passwords or exception messages.
- Test upgrade: versionCode 2, same APK application ID, same VPS private test signing certificate as 0.1.0 (digest `d3e4037e2948f33648da5479511f98b5f51dd08855db20fcb04f91b007003501`). APK local build passed; suite 137 tests. This is a **test-signed APK**, not a production release.
- Android 17 installation and actual handshake are NOT accepted until user upgrades, retries pairing and agent appears on server. Do not silently weaken Android Keystore or clear app data.


## M3.18 Android Keystore hotfix published (2026-11-29)

- GitHub test prerelease [0.1.1](https://github.com/maillunex-lang/LunexRemoteMCP/releases/tag/android-agent-v0.1.1-alpha). HTTPS downloaded APK SHA-256 `103937142047609a166179e20f35b4e23367cf40ff092dcb16139356ff3750ec` matches local source binary byte-for-byte; published asset 29170 bytes.
- Android CI [46233313915](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46233313915) successful; gateway CI [46233313910](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46233313910) 3/3 successful. Local 137 tests, apksigner and zipalign PASS.
- Same signing certificate as VPS-signed 0.1.0; upgrade in place should work. **Actual iQOO 15R install, Keystore write, pairing and heartbeat remain unverified pending owner phone action.** No server deploy required.

## M3.19 Windows reconnect/boot trigger (2026-11-29)

- At inspection, Windows TaskScheduler `LunexRemoteAgent` = Ready, LastTaskResult 1, no monitor process; Windows gateway heartbeat offline ~7 h. Direct authenticated HTTPS heartbeat and lease from same maill account returned 200; manual task start restored running process. This supports a transient crash and missing restart trigger, not a credential revocation.
- Exported Task Scheduler XML to the private Windows user backup folder before changing triggers. Task now has AtStartup + AtLogOn(maill), StartWhenAvailable=true, existing S4U and Limited. Windows reboot test remains pending; no reboot requested. VPN still active.
- Agent Python source now has bounded transient network retries (max 300 s), while 401/403 still stops on revocation. Six new targeted tests pass (suite 143). Rollout to Windows/VPS is a separate step, with backups.
- Android 0.1.1 screenshot showed Online and public VPS registry independently showed device online with policy deny. Actual real-life background longevity remains unverified.

## M3.19 deployed physical acceptance (2026-11-29)

- Source `e4383c8`, CI `46233889734` green (3/3), suite 143. Both Windows and VPS agents updated from immutable source SHA-256 `1253f78669136ac2bb98e33c2a583ea3c4257eb0ad35d579ecdab0587892c3bf` after private backups; Windows task and VPS service restarted individually only.
- Windows Task Scheduler: one running monitor, S4U, AtStartup+AtLogOn and StartWhenAvailable enabled; VPN still running. VPS systemd agent active without restart loop.
- Three real devices online with `deny`, security audit valid. Android iQOO heartbeat physically observed. Windows **physical reboot** test still outstanding. No game services/Nginx/SSH/VPN modified.

## M4.2A local-only small file relay core (2026-11-29)

- Added `file_relay.py` (not loaded by deployed MCP): ephemeral memory-only typed text tickets for up to 4096 UTF-8 bytes with 3min TTL, 45s leases, SHA-256 integrity and strict ASCII basename allowlist. No arbitrary file paths, shell, file access or sender-to-recipient network routes.
- Requires explicit owner boolean flag, two different active registered devices, both with `readonly`. Old ticket cannot reactivate after policy flip, using monotonically increasing policy.change audit ID. By default all physical devices remain `deny`; no actual user file is read.
- 13 tests cover positive synthetic payload, replay, owner auth, device isolation, policy revoke-and-regrant, bad file paths, oversize/binary, expiry, cancellation and concurrency. The security model must be retested after HTTP integration, as a cross-store policy revocation race is not yet a formal guarantee.
- Public MCP / live agents / Android APK unchanged for M4.2A. Next M4.3: owner+agent HTTPS with authentication, owner CSRF, auditable transfer, Android app-private inbox. APK chunks/resume remain M6.

## M4.2A local-only acceptance and safe live checks (2026-11-29)

- Source [94e5f96](https://github.com/maillunex-lang/LunexRemoteMCP/commit/94e5f96). CI [46234183037](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46234183037): 3/3 success, full unittest suite 156 tests.
- Current production gateway intentionally remains SHA `081703d` (healthy) because this module is a *local-only* preparatory library. No public remote file API, no credential changes and no APK update.
- Three real devices online with `deny`; security audit valid, nginx and VPS agent active. M4.3 requires explicit owner-signed HTTPS routes, agent sandbox bridge, Android private inbox and physical owner-approved E2E test.

## M4.3 first HTTPS small relay implementation (2026-11-29)

- Added owner-only relay forms and token-authenticated agent HTTPS routes in `server.py`, a source-only `--relay-source` flag in Python agent, and app-private Android 0.1.2 receiver.
- Device policies remain deny by default, owner consent required for paired source+destination. Only small UTF-8 files from local `read-sandbox`; no arbitrary paths, remote commands, APK streaming or external storage.
- Android test APK 0.1.2 built (versionCode=3), same signer SHA-256 `d3e4037e2948f33648da5479511f98b5f51dd08855db20fcb04f91b007003501`; **not yet installed** on owner phone.
- Simulated owner+agent HTTPS public-prefix integration proves positive and negative cases without real credentials; total suite 168 tests. Live deploy and physical handoff are further checkpoints, not accepted yet.


## M4.3 deployed gateway, Windows sender, Android test APK release (2026-11-29)

- Implementation SHA `8c34ee3`, 168 local tests; GitHub Actions server [46234661425](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46234661425) 3/3 and Android [46234661532](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46234661532) success.
- Gateway private six-SQLite backup `/root/lunex-backups/m43-gateway-before-20261129T064258Z`, integrity OK; live Docker gateway `8c34ee3` healthy and owner page HTTPS 200. Unauthenticated source/destination endpoints 401; valid audit, all 3 paired devices online policy deny.
- Windows source-only agent updated with private .py backup and SHA-256 verification; Scheduled Task Running one Python monitor `--relay-source`, Windows Amnezia VPN still running. Neither game folders nor regular user documents read.
- Android 0.1.2 test-signed APK available [direct download](https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.2-alpha/Lunex-Agent-0.1.2-test.apk), verified SHA-256 `6dad4cfbd0cd976a8352aae013afc7b71e95ee68057ed2ea499c85790de09ae0`, same test signer as 0.1.1; **not yet installed** by owner.
- M4.3 physical Windows→VPS→iQOO transfer **pending**. No real file transfer conducted; all policies remain deny. M6 APK streaming is not implemented. Reboot acceptance Windows M3.14 remains separately open.


## M6.1/M6.2 file-only scoped owner permissions and binary chunk core (2026-11-29)

- Source `transfer_grants.py`: SQLite owner-approved file grants with direction/path scope, limits/expiry/revoke and active paired-device checks, 9 tests. Owner form provides device dropdown and authenticated CSRF/Origin validation, 1 ASGI test. Grant/revoke audit names added without personal paths/credentials in audit.
- Source `binary_transfer.py`: one 64-KiB binary chunk resident per queued transfer (max 4, ≤2 GiB), retryable leases and two-sided hash check, 8 local tests. NOT wired to any live agent or HTTP API.
- File grants grant no shell/delete/desktop rights and do not initiate file transfers. Existing device policy deny remains unaffected.
- Current user request motivates the next M6.3 effort: specific OAuth transfer scope and exact-path job via the chat, hardened Windows reader and Android app-private/SAF receiver, physical end-to-end testing.
- No change to Windows agent, Android APK, VPN or game services in this source-only stage.

## M6.1 live file-only grants (2026-11-29)

- Implemented independent durable SQLite owner file grants and strict path, direction, size, expiry, revocation. No shell, desktop or deletion scopes. Owner portal uses dropdown device names, no manual device IDs. Grant itself is NOT a transfer request.
- CI [46235841876](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46235841876) 3/3 success after isolated test DB path correction. 187 local unittests, roadmap validate 19 stages 47 tasks.
- Six SQLite state backups `/root/lunex-backups/m61-before-20261129T065915Z`, checked integrity OK; live gateway `e1d7873` healthy. Owner 200, unauthorized grant 403, relay unauthorized 401, all 3 paired devices online deny, security audit true. New transfer-grants database check OK; no active owner grants issued automatically.
- M6.2 local binary stream relay implemented (64KiB chunks, max 4 parallel, 2GiB per job, in-memory only, token expiry, chunk/hash, simulated retry). NOT exposed as public API, NOT on Windows/Android agents; no actual large transfer. M6.3 elevated OAuth + device file streaming + physical E2E pending. VPN/game services unaffected.

## M6.3 HTTPS, source sandbox, Android 0.1.3 and elevated OAuth code (2026-11-29)

- Added 64KiB bounded device-authenticated binary transport routes, owner-only exact-path job form/status/cancel, synthetic two-chunk HTTP positive and CSRF/foreign token/hash/grant revocation tests.
- Operator-opted `scripts/binary_source.py` and `--binary-source-root` require explicit root path, reject unsafe links/hardlinks, file mutations, out-of-scope paths. This flag is NOT enabled on the existing Windows agent task yet.
- Android test APK 0.1.3 compiled/signed with original test certificate, app-private binary-inbox only, chunk+whole-file SHA-256 and retry. Real physical install and Android 17 behavior remain unverified.
- Optional OAuth `files:transfer` scope and three MCP tools `file_transfer_request/status/cancel`; old `remote:read` tokens cannot initiate transfers even if grants exist. Owner must explicitly approve elevated OAuth on reconnect. File grant alone does not grant shell or global file access.
- Python suite 207 local PASS. Independent CI/production deployment and actual binary transfer remain not accepted. Gateway currently still operates previous stable build until CI+backup gate.

## M6.3 live deployment and APK 0.1.3 prerelease (2026-11-29)

- Source commit `4945692`; GitHub CI [46236945978](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46236945978) 3/3 green and Android CI [46236841272](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46236841272) 1/1 green. Local 207 tests PASS.
- Seven SQLite backups (`oauth`, `devices`, `security`, `tasks`, `owner-sessions`, `readonly-work`, `transfer-grants`) integrity OK at `/root/lunex-backups/m63-before-20261129T071335Z`. Gateway deployed 4945692 healthy. All three paired devices online and `deny`, audit chain verified; unauthenticated binary source/destination 401; no binary jobs queued.
- Windows agent updated with private backup, source file hashes verified; Task Scheduler running with one monitor, preserved S4U, AtStartup+AtLogOn and Amnezia VPN. No `--binary-source-root` enabled until exact folder scope/owner authorization.
- GitHub prerelease [Android Agent 0.1.3 TEST](https://github.com/maillunex-lang/LunexRemoteMCP/releases/tag/android-agent-v0.1.3-alpha), 33266 bytes, SHA `a4533bb8953f998b76a889f7e9eb6186bf4995978fc50ec859cde661524a1e5c`; test signing certificate unchanged; downloaded asset compared byte-identically to local build.
- Owner iQOO 0.1.3 physical install and real file transfer **PENDING**. Existing ChatGPT read-only OAuth scope not upgraded; `files:transfer` requires separate owner consent and scoped grants, with no shell/delete/desktop rights. No game services/Nginx/VPN modified.

## M6.4 · Однокнопочное делегирование панели (2026-11-29, предварительная приёмка)

- Реализован HTML owner dashboard с кнопкой включения на 30 дней и мгновенного отзыва, регистрация ChatGPT определяется по существующему OAuth client_id и HTTPS callback chatgpt.com. Сам OAuth read-only без включения доступа не создаёт право на операции.
- Добавлен модуль panel_delegation.py с базой внутри owner-sessions.sqlite3: durable client binding, expiry, revocation, per-grant/per-job/readonly-policy tracking, crash-resumable cleanup, deny on delegated policy revoke, authenticated heartbeat expiry cleanup.
- 16 ограниченных инструментов MCP: устройства и сопряжение по реальному коду, отзыв устройств, policy deny/readonly, host.info, список/создание/отзыв файловых разрешений, создание/состояние/отмена бинарных заданий, журнал. Никакого shell/delete/desktop или доступа к owner credential.
- Права файлов ограничены безопасными каталогами, лимитом 500 МиБ и максимум семью днями; отдельный operator-approved source root Windows по-прежнему необходим. Отзыв блокирует новые запросы даже со старым remote:read bearer, отменяет созданные делегированным клиентом задания и права, восстанавливает deny.
- Локальная изолированная ASGI owner-cookie+Origin+CSRF / OAuth client mismatch / expiration / revocation / negative path проверка, 210 Python unit tests OK. CI/продакшен и физическая приёмка владельца должны быть выполнены отдельно; функция НЕ активирована автоматически.
## M6.4 live gateway and personal plugin acceptance (2026-11-29)

Production gateway commit da3ac5d, Docker healthy; CI run 46240017195 success 3/3; 210 Python tests PASS.
Seven SQLite backups integrity OK: /root/lunex-backups/m64-before-20261129T075420Z.
Owner GET 200, unauthenticated delegation enable POST 403, registered ChatGPT client 1, active delegation 0. Sixteen server panel tools registered, audit valid, all three devices online deny, zero file grants/jobs. No VPN/game service changes.
Owned personal direct-MCP plugin lunex-remote-mcp updated via Plugin Creator to v0.2.0 at https://chatgpt.com/plugins/plugins_6b0b3650e0e08191a5427b07c262947d, retains DCR remote:read and same MCP URL. Existing AppSDK plugin in this chat still exposes only six old tools; user may need one-time connect or refresh of the private direct MCP plugin.
Owner activation and real delegated ChatGPT action, and physical M6.3 Windows-to-iQOO transfer, remain pending; do not claim these passed.
