# M3.8 Read-only work protocol: четыре задачи

1. ЗАЩИЩЁННАЯ ОЧЕРЕДЬ. readonly_work.py stores host.info tasks in /state/readonly-work.sqlite3. No shell, file paths or arbitrary payloads. Owner can request only through session + CSRF and only for paired devices with readonly policy. Expiry 300s, lease 60s, at most eight pending per device. Lease hash stored on server.

2. БЕЗОПАСНЫЙ ИСПОЛНИТЕЛЬ. scripts/readonly_worker.py gathers platform, system, release, cpu_count from Python standard library. No subprocess, shell, files, screens or secrets. Requires explicitly enabled --readonly-work option; existing agents continue heartbeat-only if unchanged.

3. ОТМЕНА И АНТИПОВТОР. Owner may check or cancel jobs using authenticated session, same-origin and CSRF form. Agent bearer bound to device. Wrong lease, expired lease, revoked policy or second completion rejected. Expired leases do not replay automatically.

4. ПРИЁМКА. Unit and ASGI tests cover denied policy, CSRF, unauthenticated agent, single-use lease, concurrent claims, cancellation and timeout. Validate Docker, CI, backup databases and actual heartbeat. Production changes do not replace current Windows/VPS agent automatically.

Scope limitation: only host.info, no arbitrary commands or file access. No privileged MCP tool, no Android APK in this package. Physical owner acceptance remains separate.

## Live acceptance

Gateway Docker commit `1d1aa90`, healthy, 110 unit/ASGI tests and CI 46191092892 all successful. Both real devices online with deny and no active job dispatch; agents not upgraded automatically. Real end-to-end optional host.info execution remains unverified pending owner-controlled enablement.
