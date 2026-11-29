"""M3 security policy kernel: deny by default, durable audit and approval tickets.

No shell execution. State is private to the gateway and stored under /state.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

DEVICE_RE = re.compile(r"^[0-9a-f]{32}$")
APPROVAL_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
ACTIONS = frozenset({"device.inventory", "host.info", "host.diagnostics", "files.list", "files.read",
                     "command.execute", "files.write", "desktop.control"})
PERMISSIONS = frozenset({"deny", "readonly", "allowlist", "full"})
READ_ACTIONS = frozenset({"device.inventory", "host.info", "host.diagnostics", "files.list", "files.read"})
# Owner-panel allowlist may only enable these high-risk actions (never desktop/write via UI).
OWNER_UI_ALLOWLIST_ACTIONS = frozenset({"command.execute"})
APPROVAL_TTL_SECONDS = 300


class PolicyError(ValueError):
    pass


def validate_device(value: str) -> str:
    if not isinstance(value, str) or not DEVICE_RE.fullmatch(value):
        raise PolicyError("Invalid device ID")
    return value


def validate_action(action: str) -> str:
    if not isinstance(action, str) or action not in ACTIONS:
        raise PolicyError("Unknown action")
    return action


def sanitize(value: str, max_length: int = 180) -> str:
    if not isinstance(value, str):
        raise PolicyError("Expected text")
    return "".join(ch for ch in value if ch.isprintable())[:max_length]


class SecurityPolicy:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _db(self):
        con = sqlite3.connect(str(self.path), timeout=10)
        try:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA busy_timeout=10000")
            con.execute("BEGIN IMMEDIATE")
            yield con
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()

    def _initialize(self):
        with self._db() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS device_policies (
                    device_id TEXT PRIMARY KEY, policy TEXT NOT NULL DEFAULT 'deny',
                    allow_actions TEXT NOT NULL DEFAULT '[]', updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id_hash TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL,
                    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending','approved','denied','used'))
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, happened_at INTEGER NOT NULL,
                    device_id TEXT, event TEXT NOT NULL, actor TEXT NOT NULL,
                    outcome TEXT NOT NULL, details TEXT NOT NULL,
                    previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL
                );
                """
            )

    def _log(self, con, device_id: str | None, event: str, actor: str, outcome: str, details: str):
        # Tamper-evident sequence; no passwords, OAuth codes, command payloads or credentials.
        now = int(time.time())
        previous = con.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = previous["event_hash"] if previous is not None else "0" * 64
        label = sanitize(event, 50)
        who = sanitize(actor, 64)
        result = sanitize(outcome, 30)
        message = sanitize(details, 180)
        payload = json.dumps([now, device_id, label, who, result, message, prev_hash],
                             ensure_ascii=False, separators=(",", ":"))
        checksum = hashlib.sha256(payload.encode()).hexdigest()
        con.execute(
            "INSERT INTO audit_events(happened_at,device_id,event,actor,outcome,details,previous_hash,event_hash) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (now, device_id, label, who, result, message, prev_hash, checksum)
        )

    def policy(self, device_id: str) -> dict:
        validate_device(device_id)
        with self._db() as con:
            row = con.execute("SELECT policy,allow_actions FROM device_policies WHERE device_id=?",
                              (device_id,)).fetchone()
            if row is None:
                return {"device_id": device_id, "policy": "deny", "allow_actions": []}
            return {"device_id": device_id, "policy": row["policy"],
                    "allow_actions": json.loads(row["allow_actions"])}

    def set_policy(self, device_id: str, policy: str, allow_actions: list[str] | None = None,
                   *, actor: str = "owner") -> dict:
        validate_device(device_id)
        if policy not in PERMISSIONS:
            raise PolicyError("Invalid policy mode")
        if not isinstance(allow_actions, list) and allow_actions is not None:
            raise PolicyError("Invalid action list")
        allow_actions = allow_actions or []
        if len(allow_actions) > 20 or len(set(allow_actions)) != len(allow_actions):
            raise PolicyError("Invalid/duplicate allow actions")
        for action in allow_actions:
            validate_action(action)
        if policy != "allowlist" and allow_actions:
            raise PolicyError("Only allowlist policy supports explicit actions")
        with self._db() as con:
            con.execute(
                "INSERT INTO device_policies(device_id,policy,allow_actions,updated_at) VALUES(?,?,?,?) "
                "ON CONFLICT(device_id) DO UPDATE SET policy=excluded.policy,"
                "allow_actions=excluded.allow_actions,updated_at=excluded.updated_at",
                (device_id, policy, json.dumps(sorted(allow_actions)), int(time.time()))
            )
            self._log(con, device_id, "policy.change", actor, "success", policy)
        return self.policy(device_id)

    @staticmethod
    def _mode_allows(mode: str, action: str, allow_actions: list[str]) -> bool:
        return (mode == "full" or
                (mode == "readonly" and action in READ_ACTIONS) or
                (mode == "allowlist" and action in allow_actions))

    def evaluate(self, device_id: str, action: str, *, owner_approved: bool = False) -> dict:
        validate_device(device_id)
        validate_action(action)
        mode = self.policy(device_id)
        policy_allows = self._mode_allows(mode["policy"], action, mode["allow_actions"])
        high_risk = action not in READ_ACTIONS
        permitted = policy_allows and (not high_risk or owner_approved)
        return {
            "device_id": device_id, "action": action,
            "allowed": bool(permitted), "policy": mode["policy"],
            "requires_approval": high_risk,
            "reason": "allowed" if permitted else (
                "policy_denied" if not policy_allows else "owner_approval_required"
            )
        }

    def new_approval(self, device_id: str, action: str, *, actor: str = "chatgpt") -> dict:
        validate_device(device_id)
        validate_action(action)
        if action in READ_ACTIONS:
            raise PolicyError("Read operations do not require approval tickets")
        preliminary = self.evaluate(device_id, action, owner_approved=False)
        if preliminary["reason"] != "owner_approval_required":
            raise PolicyError("Device policy denies this request")
        # No client may forge a completed authorization; owner approves out of band.
        request_id = secrets.token_urlsafe(27)
        now = int(time.time())
        with self._db() as con:
            con.execute(
                "INSERT INTO approvals(id_hash,device_id,action,actor,created_at,expires_at,state) "
                "VALUES(?,?,?,?,?,?,?)",
                (hashlib.sha256(request_id.encode()).hexdigest(), device_id, action,
                 sanitize(actor, 64), now, now + APPROVAL_TTL_SECONDS, "pending")
            )
            self._log(con, device_id, "approval.requested", actor, "pending", action)
        return {"request_id": request_id, "device_id": device_id, "action": action,
                "expires_in": APPROVAL_TTL_SECONDS, "state": "pending"}

    def decide(self, request_id: str, approved: bool, *, actor: str = "owner") -> bool:
        if not isinstance(request_id, str) or not APPROVAL_RE.fullmatch(request_id):
            return False
        key = hashlib.sha256(request_id.encode()).hexdigest()
        with self._db() as con:
            row = con.execute(
                "SELECT device_id,action FROM approvals WHERE id_hash=? AND state='pending' AND expires_at>=?",
                (key, int(time.time()))
            ).fetchone()
            if row is None:
                return False
            target = "approved" if approved else "denied"
            con.execute("UPDATE approvals SET state=? WHERE id_hash=?", (target, key))
            self._log(con, row["device_id"], "approval.decision", actor, target, row["action"])
            return True

    def consume(self, request_id: str, device_id: str, action: str) -> bool:
        validate_device(device_id)
        validate_action(action)
        if not isinstance(request_id, str) or not APPROVAL_RE.fullmatch(request_id):
            return False
        key = hashlib.sha256(request_id.encode()).hexdigest()
        with self._db() as con:
            row = con.execute(
                "SELECT device_id,action FROM approvals WHERE id_hash=? AND state='approved' AND expires_at>=?",
                (key, int(time.time()))
            ).fetchone()
            if row is None or row["device_id"] != device_id or row["action"] != action:
                return False
            effective = con.execute("SELECT policy, allow_actions FROM device_policies WHERE device_id=?", (device_id,)).fetchone()
            if effective is None or not self._mode_allows(effective["policy"], action, json.loads(effective["allow_actions"])):
                self._log(con, device_id, "approval.used", "gateway", "policy_denied", action)
                return False
            con.execute("UPDATE approvals SET state='used' WHERE id_hash=?", (key,))
            self._log(con, device_id, "approval.used", "gateway", "success", action)
            return True

    def record_owner_event(self, event: str, *, device_id: str | None = None,
                           outcome: str = "success") -> None:
        """Log a fixed event name, never request bodies, passwords or token material."""
        if event not in ("device.pair.approved", "device.revoked", "device.paired",
                         "file.grant.created", "file.grant.revoked",
                         "file.task.created", "file.task.cancelled",
                         "panel.delegation.enabled", "panel.delegation.revoked",
                         "panel.delegation.expired",
                         "diag.requested", "diag.cancelled",
                         "command.proposed", "command.approved", "command.denied",
                         "command.cancelled"):
            raise PolicyError("Unknown owner audit event")
        if outcome not in ("success", "denied", "failed"):
            raise PolicyError("Invalid owner audit outcome")
        if device_id is not None:
            validate_device(device_id)
        with self._db() as con:
            self._log(con, device_id, event, "owner" if event != "device.paired" else "agent",
                      outcome, "")

    def record_delegate_event(self,event: str, *, device_id: str | None=None,
                              outcome: str="success") -> None:
        """Hash-chained owner-panel operations, no path or secret disclosure."""
        allowed={"panel.device.policy", "panel.file.grant", "panel.file.revoke",
                 "panel.file.request", "panel.file.cancel",
                 "panel.readonly.request","panel.readonly.cancel",
                 "panel.device.approve","panel.device.revoke",
                 "panel.diag.request","panel.diag.cancel",
                 "panel.command.propose"}
        if event not in allowed or outcome not in ("success","denied","failed"):
            raise PolicyError("Invalid delegation audit event")
        if device_id is not None:
            validate_device(device_id)
        with self._db() as con:
            self._log(con,device_id,event,"delegated-mcp",outcome,"")

    def audit(self, *, limit: int = 20) -> list[dict]:
        if not isinstance(limit, int) or limit < 1 or limit > 100:
            raise PolicyError("Invalid audit limit")
        with self._db() as con:
            return [dict(row) for row in con.execute(
                "SELECT id,happened_at,device_id,event,actor,outcome,details,event_hash "
                "FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)
            )]

    def verify_audit(self) -> bool:
        with self._db() as con:
            previous = "0" * 64
            for row in con.execute("SELECT * FROM audit_events ORDER BY id"):
                payload = json.dumps(
                    [row["happened_at"], row["device_id"], row["event"], row["actor"],
                     row["outcome"], row["details"], previous],
                    ensure_ascii=False, separators=(",", ":")
                )
                if not hmac.compare_digest(row["previous_hash"], previous):
                    return False
                expected = hashlib.sha256(payload.encode()).hexdigest()
                if not hmac.compare_digest(row["event_hash"], expected):
                    return False
                previous = expected
            return True
