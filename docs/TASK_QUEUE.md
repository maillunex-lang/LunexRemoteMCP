# M3.6 · Safe durable task queue (intent-only)

**Status:** implementation and local tests. No remote execution by agent.

## Purpose
Create a persistent, idempotent and owner-gated task **intent** queue before enabling any execution. A request is only a typed action associated with a device and expiration. No command, arbitrary input, file path, environment variables, scripts or executable payload are accepted or saved.

## Data and scope
- Private SQLite database in /state/tasks.sqlite3, no production secrets in repository.
- Data fields: request ID, paired device ID, fixed action, idempotency key, state, created/expiration/updated timestamps. Intents expire in five minutes; max 10 unresolved per device.
- Allowed actions: host.info, files.list, command.execute, files.write, desktop.control. These are **labels**, not capabilities. No executor, no agent polling of these tasks, no arbitrary command execution.
- Default-deny policies gate creation; approval state transition reevaluates policy. A declined or cancelled task never returns to pending; an expired task cannot be approved. Repeated idempotency key for different action rejected.
- Owner password-verified /owner/devices/login page lists pending intents. It intentionally contains NO buttons for running commands and NO public endpoint to set policy or approve/execute tasks. Full owner-admin workflow is deferred until signed requests, CSRF, rate limiting, higher OAuth permissions and agent-side sandbox are implemented.
- Current Windows and VPS agents continue heartbeat only. Do not update their binaries or change their access modes. VPN and game services remain untouched.
- The queue is a developer foundation, not a fully functional background worker or an AutoContinue runtime.

## Evidence and acceptance
- Local tests cover persistence, device isolation for listing, deny by default, idempotency, concurrent requests, stale/expired approvals, cancellation and pending limit.
- Test containers create isolated /state/tasks.sqlite3. Existing paired device credential and OAuth databases remain mounted and unchanged.
- Production acceptance is **schema and read-only owner dashboard only**. All remote execution remains explicitly disabled.

## Live deployment evidence

CI run 46190136632: green 3/3 jobs. Runtime Docker commit `ba37ae2`: healthy, empty task queue, owner UI 200, unauthenticated MCP 401. Both real Windows and VPS agents online, policy deny. Current Python 3.12 agent implementations have no job-consumption code; queued status is **not execution**.
