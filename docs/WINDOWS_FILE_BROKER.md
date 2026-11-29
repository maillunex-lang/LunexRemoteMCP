# M4.5-F1 · Windows File Broker

**Status:** feature branch only, opt-in disabled; **not merged or deployed**. Windows Gate B (arbitrary command execution) remains OFF. See [Windows execution architecture](design/WINDOWS_EXECUTION_ARCHITECTURE.md).

## Scope

An explicitly owner-granted typed file API, not a shell, PowerShell wrapper, RDP control tool, or generic filesystem server. It reuses the existing device registry, HTTPS outbound Windows agent, OAuth owner panel delegation, owner-issued \`TransferGrants\`, \`SecurityPolicy\`, hash-chain audit and device credential. It adds a durable typed-file queue and a local Windows root-restricted worker.

No duplicate general transfer protocol is introduced: existing M6 binary transfer remains the basis for the subsequent large-file stage.

## What is implemented in this branch

| MCP tool | Operation | Owner grant |
|---|---|---|
| \`panel_fs_drives\` | Display only the drive containing the locally approved root | send/read |
| \`panel_fs_list\` | List entries in granted directory | send/read |
| \`panel_fs_stat\` | File metadata | send/read |
| \`panel_fs_search\` | Bounded filename search (400 visits, depth 3) | send/read |
| \`panel_fs_read\` | UTF-8 content, max 32 KiB | send/read |
| \`panel_fs_read_lines\` | Selected lines (max 200/request) in file max 32 KiB | send/read |
| \`panel_fs_sha256\` | Hash whole file, up to 256 MiB and grant budget | send/read |
| \`panel_fs_mkdir\` | Create one directory | receive/write |
| \`panel_fs_create_file\` | Create UTF-8 file, refuse existing | receive/write |
| \`panel_fs_edit\` | Atomic replace with previous complete SHA-256 | receive/write |
| \`panel_fs_copy\` | Copy inside same granted root, expected source SHA | receive/write |
| \`panel_fs_move\` | Move inside same root, expected source SHA | receive/write |
| \`panel_fs_delete\` | Propose soft-delete, requires one-time owner browser confirmation | receive/write |
| \`panel_fs_status\` | Retrieve result under *current* grant and policy | files:transfer |
| \`panel_fs_cancel\` | Revoke queued/leased operation | files:transfer |

All tools return a job ID. Agent performs operation after authenticated lease; use status to retrieve a bounded result. There is no ability to invoke arbitrary Windows commands or to select a different host except an actively paired Windows device.

## Owner authorization

1. Pair the Windows agent using the existing owner HTTPS login. Default policy \`deny\` blocks all file work.
2. From the owner dashboard, explicitly create a **send** grant for read or **receive** grant for write, for one Windows root, with TTL and byte limit. A grant is a ceiling; it is not an execution order. Revoke in the existing \`file-revoke\` form.
3. The existing \`deny\`/\`readonly\` policy is sufficient for read grants when it permits \`files.read\`. For mutations the owner can explicitly activate **file-only allowlist** using \`file-policy\`; it grants only \`host.info, files.list, files.read, files.write\`, not \`command.execute\`.
4. ChatGPT must have an active owner delegation and the explicitly elevated OAuth scope \`files:transfer\`, **not just** \`remote:read\`. It cannot use an expired/revoked folder grant. Existing \`panel_file_grant\` and \`panel_file_revoke\` remain available and unchanged.
5. For \`delete\`, ChatGPT only creates \`awaiting_owner\`. Owner dashboard presents exact device, root, filename, expected file SHA, job ID and full request SHA. Only a valid owner session, Origin, CSRF and matching hash can approve. Actual delete moves file into a local bounded trash directory for manual recovery.
6. For emergency stop: revoke folder grant or set device policy \`deny\`; the next lease and pre-action \`alive\` check reject. In-flight file effects are **not guaranteed instantly reversible**, so use only the approved isolated root until independent security acceptance.

**Local root opt-in is mandatory:** the agent separately requires \`--file-broker-root\` set to an existing absolute operator-chosen Windows directory. Its normalized name must equal the grant scope; a remote request cannot change it. The agent must be launched as a non-admin identity with NTFS ACL allowing only intended processes and files. No bootstrap or activation is performed by this PR.

Example for a *future isolated acceptance VM only*, after explicit director authorization:

\`\`\`powershell
python scripts/agent.py monitor --file-broker-root "C:\LunexMCP-F1-Test"
\`\`\`

Do not run this against production or existing project directories before security review.

## Security design and limits

- Path is **relative** to the operator-configured root; reject \`..\`, absolute/UNC/ADS/device names, reserved Windows names, invalid characters, non-normalized names, reparse points and symlink traversal. Internal staging, backup and trash directories cannot be addressed by MCP.
- Win32 reads use \`CreateFileW\` with \`FILE_FLAG_OPEN_REPARSE_POINT\`, \`GetFinalPathNameByHandleW\`, file identity and hardlink checks. Generic POSIX CI exercises a separate no-follow path. The configured root's identity is rechecked.
- Agent rejects jobs whose scope is not its locally configured exact root. Each request is bounded by grant byte limit plus built-in hard maximum. No accepted job calls \`subprocess\`, \`powershell\`, \`cmd\`, \`os.system\` or a script.
- File writes are UTF-8-only up to 32 KiB, with an optional SHA compare on replace; create/copy use atomic no-overwrite hardlink staging, followed by removal of the staging name. Modifications keep bounded on-root backups. Copy/move/soft-delete are max 8 MiB. Full-file hash is max 256 MiB. Owner byte quotas may reduce these.
- Queue uses SQLite \`BEGIN IMMEDIATE\`, at most 12 pending per device, request TTL 300 seconds and lease TTL 45 seconds; completion is single-use. Expired in-flight work is marked \`unknown\`, never automatically retried.
- Search depth 3, 400 visited entries, 100 matches; listing max 100 items. Result max 40 KiB. Backup and trash each limited to 128 entries and 32 MiB. No file data is placed in audit events; file contents *may* be returned in an authorized result and stored in the gateway's private SQLite until consumed/retention cleanup.
- Agent performs a fresh authenticated gateway \`alive\` check before effects; offline gateway fails closed. Underlying transport still has 15-second HTTPS request timeout, so this is **not** a real-time mid-operation watchdog.
- Per-write explicit \`expected_sha256\` detects stale edits, move/copy/delete. **Residual risk:** name-based mutation can still race a malicious concurrent actor changing a directory or file between check and rename. Windows OS-level handle-relative open/rename, strict NTFS ACL verification, local broker serialization and exhaustive adversarial TOCTOU tests are *not yet complete*. Therefore this branch is not certified for arbitrary existing user/project folders or production writes.

## Testing and acceptance

- Unit tests: \`tests/test_windows_file_broker.py\` cover all operations, path traversal, expected-hash mismatch, symlink/hardlink refusal where supported, quota, owner grant/policy, concurrent leases and delete approval.
- HTTP tests: \`tests/test_windows_file_http.py\` exercise real ASGI routes (in-process), session/CSRF, OAuth \`files:transfer\`, unauthenticated agent denial, lease, one-shot result, owner delete confirmation and revoke.
- The CI job \`windows-file-broker\` runs on **GitHub-hosted Windows** using a freshly created random temporary folder, including real Win32 handle operations. It is not a test on the owner's physical laptop. Ubuntu jobs run the entire test suite, OAuth HTTP and clean install; Docker packaging includes new queue dependencies.
- **Do not merge/deploy** until green CI on final tip and independent security review. Required before live opt-in: external filesystem threat test with actual reparse/junction/rename race, controlled ACL and service identity proof, negative grant revocation during write, startup/reboot, rollback of a deliberately failed edit, and full Windows+MCP E2E in a disposable non-production VM.

## Large-file next step

Use M6 existing SHA-256 chunk transfer protocol and \`TransferGrants\` for byte ranges/resume; keep F1 control operations typed and metadata-only where possible. Add streamed read/write under handle locks and enforce total disk/recovery quotas. Do not expand current text-result envelope to giant base64/JSON replies.
