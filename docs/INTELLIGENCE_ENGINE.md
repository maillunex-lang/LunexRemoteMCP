# Lunex Intelligence Engine · P0 architecture and staged implementation

**Owner approved:** 2026-11-29. Goal: long-term per-project memory, persistent task orchestration, context reduction, reusable skills, controlled autonomous continuation and multi-agent handoffs. This is a self-hosted application extension for the existing Lunex Remote MCP, **not an upgrade to the underlying model**.

## Mandatory development policy

After every implemented, tested milestone, the executor **must in the same commit** update `docs/ROADMAP.md`, `docs/PROJECT_STATUS.md`, `docs/roadmap/catalog.json`, regenerate indexes with `python3 scripts/roadmap.py --root . organize --apply`, and run `validate`. A status is accepted only with test evidence and precise outstanding limitations. No background ChatGPT agent should be promised without a running, separately authorized runtime.

## Inspiration to evaluate, not automatic dependencies

- Mem0: https://github.com/mem0ai/mem0
- Basic Memory: https://github.com/basicmachines-co/basic-memory
- MCP Memory Service: https://github.com/doobidoo/mcp-memory-service
- Graphiti: https://github.com/getzep/graphiti
- Cognee: https://github.com/topoteretes/cognee
- Hindsight: https://github.com/vectorize-io/hindsight
- Shrimp Task Manager: https://github.com/cjo4m06/mcp-shrimp-task-manager
- Task Master AI: https://github.com/eyaltoledano/claude-task-master
- Sequential Thinking: https://github.com/modelcontextprotocol/servers/tree/main/src/sequentialthinking
- Superpowers: https://github.com/obra/superpowers

Before copying implementation or code: independently inspect source, maintenance, security, license and resource consumption, pin a version and comply with attribution obligations. Initial M18 uses Python's built-in SQLite only, no mandatory vector model or paid API.

## Priority order: M18 intelligence kernel

| Task | Priority | Scope | Acceptance |
|---|---|---|---|
| M18.1 | P0 | SQLite project memory schema, per-project namespaces and isolation | Persistent create/get/list/search, limits, no cross-project reads, no secrets in logs |
| M18.2 | P0 | Owner-only tools to recall relevant project decisions and knowledge | Read-only retrieval first; writes only behind authenticated explicit approval |
| M18.3 | P0 | Task queue: dependencies, priorities, statuses, durable checkpoints | State transitions validated, crash recovery, idempotent jobs |
| M18.4 | P1 | AutoContinue: deterministic scheduler and consent/stop gates | Does not run ChatGPT in the background without approved model runtime |
| M18.5 | P1 | Context optimizer integrating M17 task links and memory | Source links, configurable character budget, no global repository scans |
| M18.6 | P1 | Skills catalogue and verification/review workflows | Validated skills only, source provenance and test record |
| M18.7 | P2 | Multi-agent project locks, handoff and audit | Expiring locks, conflict-free handoff, role-based scopes |
| M18.8 | P2 | Optional semantic retrieval / knowledge graph | Measure accuracy and memory budget before adopting dependencies |

## Data model v1

The memory store is **private SQLite in a persistent writable volume**, never inside the public Git repository. Data includes project IDs (safe slugs), record IDs, title, body, tags, source path or URL, timestamps and archived state. FTS5 when available; safe substring fallback. Records are project-scoped and read operations require an exact namespace, not wildcard. Never automatically store secrets or raw OAuth/session credentials. The read-only MCP gateway must not expose private memory until authentication, explicit per-project scopes, approval and audit are implemented.

## Acceptance and operational boundaries

- Fully self-hosted, CPU-only fallback, no paid API or external SaaS dependency.
- Durable state across container restarts and VPS migrations, with backup/recovery tested.
- Per-project memory separated from ChatGPT account memory; no claims of cross-chat model memory without explicit retrieval by tools.
- API writes must not be enabled without the M3 identity/policy model and owner approvals.
- Do not touch game services, Amnezia VPN, SSH/firewall/Nginx, or unrelated project work.
