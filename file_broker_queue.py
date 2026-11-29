"""Durable typed Windows file queue. No arbitrary commands or direct host FS access.

Uses existing TransferGrants, SecurityPolicy, owner sessions and per-device
authentication. Delete is always awaiting exact owner SHA confirmation.
"""
from __future__ import annotations
import hashlib
import json
import ntpath
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from security_policy import validate_device
from transfer_grants import inside_scope, normalized_scope
from scripts.windows_file_broker import READ_OPERATIONS, WRITE_OPERATIONS, OPERATIONS, SAFE_SHA

MAX_PENDING = 12
TTL = 300
LEASE_TTL = 45
MAX_INPUT = 34 * 1024
MAX_RESULT = 40 * 1024

class FileQueueError(ValueError):
    pass

def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

class WindowsFileQueue:
    def __init__(self, path: str | Path, grants, policy):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.grants = grants
        self.policy = policy
        with self._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS windows_file_jobs(
                id TEXT PRIMARY KEY, device_id TEXT NOT NULL,
                grant_id TEXT NOT NULL, scope TEXT NOT NULL,
                operation TEXT NOT NULL, args_json TEXT NOT NULL,
                request_sha256 TEXT NOT NULL, created INTEGER NOT NULL,
                expires INTEGER NOT NULL, status TEXT NOT NULL,
                lease_hash TEXT, leased_until INTEGER,
                result_json TEXT, started INTEGER, finished INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_winfile_jobs ON windows_file_jobs(device_id,status);
            """)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(str(self.path), timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _grant(self, device_id: str, grant_id: str, operation: str, args: dict) -> dict:
        validate_device(device_id)
        if operation not in OPERATIONS or not isinstance(args, dict):
            raise FileQueueError("Invalid operation")
        allowed = {
            "drives": {"path"}, "list": {"path"}, "stat": {"path"},
            "search": {"path", "pattern"}, "read": {"path"},
            "read_lines": {"path", "start", "count"}, "sha256": {"path"},
            "mkdir": {"path"}, "create_file": {"path", "text", "expected_sha256"},
            "edit": {"path", "text", "expected_sha256"},
            "copy": {"path", "destination", "expected_sha256"},
            "move": {"path", "destination", "expected_sha256"},
            "delete": {"path", "expected_sha256"},
        }
        if set(args) - allowed[operation]:
            raise FileQueueError("Unexpected argument for operation")
        if operation in {"edit", "copy", "move", "delete"} and not (
                isinstance(args.get("expected_sha256"), str)
                and SAFE_SHA.fullmatch(args["expected_sha256"])):
            raise FileQueueError("Full expected file SHA-256 required")
        if operation == "create_file" and args.get("expected_sha256") != "missing":
            raise FileQueueError("Create may not overwrite")
        direction = "send" if operation in READ_OPERATIONS else "receive"
        policy_action = "files.read" if direction == "send" else "files.write"
        if not self.policy.evaluate(device_id, policy_action,
                                    owner_approved=direction == "receive")["allowed"]:
            raise FileQueueError("Device policy denies operation")
        candidates = [x for x in self.grants.list_grants(owner_confirmed=True)
                      if x["grant_id"] == grant_id and x["device_id"] == device_id
                      and x["kind"] == "windows" and x["direction"] == direction]
        if len(candidates) != 1:
            raise FileQueueError("Owner folder grant absent/expired/revoked")
        grant = candidates[0]
        scope = normalized_scope(grant["scope"], "windows")
        rel = args.get("path", "")
        if not isinstance(rel, str) or rel.startswith(("/", "\\")) or "\\" in rel:
            raise FileQueueError("Relative path required")
        if not rel:
            exact = scope
        else:
            # Filename lexical checks are enforced again by the agent.
            if any(p in ("", ".", "..") for p in rel.split("/")) or ":" in rel:
                raise FileQueueError("Invalid path segment")
            exact = normalized_scope(ntpath.join(scope, *rel.split("/")), "windows")
        if not inside_scope(scope, exact, "windows"):
            raise FileQueueError("Path escaped owner scope")
        if operation in {"copy", "move"}:
            dest = args.get("destination", "")
            if not isinstance(dest, str) or not dest or "\\" in dest or ":" in dest or (
                    any(p in ("", ".", "..") for p in dest.split("/"))):
                raise FileQueueError("Invalid destination")
            target = normalized_scope(ntpath.join(scope, *dest.split("/")), "windows")
            if not inside_scope(scope, target, "windows"):
                raise FileQueueError("Destination escaped owner scope")
        body_size = len(json.dumps(args, ensure_ascii=False).encode("utf-8"))
        if body_size > MAX_INPUT:
            raise FileQueueError("Request too large")
        if not self.grants.permits(grant_id, device_id, direction, exact,
                                   body_size if direction == "receive" else 0):
            raise FileQueueError("Grant does not permit this path")
        if operation in {"copy", "move"} and not self.grants.permits(
                grant_id, device_id, direction, target, 0):
            raise FileQueueError("Destination not permitted")
        if operation in {"create_file", "edit"} and body_size > 32768 + 1024:
            raise FileQueueError("Text too large")
        return grant

    def propose(self, device_id: str, grant_id: str, operation: str, args: dict) -> dict:
        grant = self._grant(device_id, grant_id, operation, args)
        serialized = json.dumps([device_id, grant_id, operation, args],
                                ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        now = int(time.time())
        identifier = secrets.token_urlsafe(27)
        status = "awaiting_owner" if operation == "delete" else "approved"
        with self._db() as db:
            self._prune(db, now)
            amount = db.execute(
                "SELECT COUNT(*) FROM windows_file_jobs WHERE device_id=? AND status IN "
                "('approved','leased','awaiting_owner')", (device_id,)).fetchone()[0]
            if amount >= MAX_PENDING:
                raise FileQueueError("Too many pending jobs")
            db.execute(
                "INSERT INTO windows_file_jobs(id,device_id,grant_id,scope,operation,"
                "args_json,request_sha256,created,expires,status) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (identifier, device_id, grant_id, grant["scope"], operation,
                 json.dumps(args, ensure_ascii=False), _sha(serialized), now, now + TTL, status))
        return {"job_id": identifier, "status": status, "request_sha256": _sha(serialized),
                "expires": now + TTL, "operation": operation}

    @staticmethod
    def _prune(db, now):
        db.execute("UPDATE windows_file_jobs SET status='expired',args_json='{}',"
                   "lease_hash=NULL WHERE status IN ('approved','awaiting_owner') AND expires<?", (now,))
        db.execute("UPDATE windows_file_jobs SET status='unknown',args_json='{}',"
                   "lease_hash=NULL WHERE status='leased' AND started IS NOT NULL "
                   "AND leased_until<?", (now,))
        db.execute("UPDATE windows_file_jobs SET status='expired',args_json='{}',"
                   "lease_hash=NULL WHERE status='leased' AND started IS NULL "
                   "AND leased_until<?", (now,))

    def pending_deletes(self, *, owner_confirmed: bool = False) -> list[dict]:
        """Exact path+file digest shown ONLY in authenticated owner dashboard."""
        if owner_confirmed is not True:
            return []
        with self._db() as db:
            self._prune(db, int(time.time()))
            rows = db.execute(
                "SELECT id,device_id,scope,args_json,request_sha256,expires "
                "FROM windows_file_jobs WHERE status='awaiting_owner' "
                "ORDER BY created LIMIT 20").fetchall()
            return [{"job_id": x["id"], "device_id": x["device_id"],
                     "scope": x["scope"],
                     "path": json.loads(x["args_json"]).get("path", ""),
                     "file_sha256": json.loads(x["args_json"]).get("expected_sha256", ""),
                     "request_sha256": x["request_sha256"], "expires": x["expires"]}
                    for x in rows]

    def approve_delete(self, job_id: str, expected_hash: str, *, owner_confirmed=False) -> bool:
        if owner_confirmed is not True or not isinstance(job_id, str) or not isinstance(expected_hash, str):
            return False
        with self._db() as db:
            self._prune(db, int(time.time()))
            row = db.execute("SELECT * FROM windows_file_jobs WHERE id=? AND "
                             "status='awaiting_owner'", (job_id,)).fetchone()
            if row is None or not secrets.compare_digest(row["request_sha256"], expected_hash):
                return False
            try:
                self._grant(row["device_id"], row["grant_id"], row["operation"],
                            json.loads(row["args_json"]))
            except (FileQueueError, ValueError):
                return False
            return db.execute("UPDATE windows_file_jobs SET status='approved' "
                              "WHERE id=? AND status='awaiting_owner'", (job_id,)).rowcount == 1

    def lease(self, device_id: str) -> dict | None:
        validate_device(device_id)
        now = int(time.time())
        with self._db() as db:
            self._prune(db, now)
            for row in db.execute(
                    "SELECT * FROM windows_file_jobs WHERE device_id=? AND status='approved' "
                    "AND expires>=? ORDER BY created LIMIT ?", (device_id, now, MAX_PENDING)).fetchall():
                try:
                    args = json.loads(row["args_json"])
                    grant = self._grant(device_id, row["grant_id"], row["operation"], args)
                except (FileQueueError, ValueError, KeyError, TypeError):
                    db.execute("UPDATE windows_file_jobs SET status='denied',args_json='{}' "
                               "WHERE id=?", (row["id"],))
                    continue
                lease = secrets.token_urlsafe(36)
                limit = min(now + LEASE_TTL, row["expires"])
                db.execute("UPDATE windows_file_jobs SET status='leased',lease_hash=?,"
                           "leased_until=? WHERE id=? AND status='approved'",
                           (_sha(lease), limit, row["id"]))
                return {"id": row["id"], "device_id": device_id, "lease": lease,
                        "operation": row["operation"], "args": args, "scope": row["scope"],
                        "grant_id": row["grant_id"], "max_bytes": grant["max_bytes"],
                        "deadline_epoch": limit}
        return None

    def still_active(self, device_id: str, job_id: str, lease: str) -> bool:
        now = int(time.time())
        with self._db() as db:
            self._prune(db, now)
            row = db.execute("SELECT * FROM windows_file_jobs WHERE id=? AND device_id=? "
                             "AND status='leased' AND leased_until>=?",
                             (job_id, device_id, now)).fetchone()
            if row is None or not secrets.compare_digest(row["lease_hash"], _sha(lease)):
                return False
            try:
                self._grant(device_id, row["grant_id"], row["operation"],
                            json.loads(row["args_json"]))
                return True
            except (FileQueueError, ValueError):
                return False

    def mark_started(self, device_id: str, job_id: str, lease: str) -> bool:
        """Record that authenticated agent completed local preflight."""
        if not self.still_active(device_id, job_id, lease):
            return False
        with self._db() as db:
            return db.execute(
                "UPDATE windows_file_jobs SET started=? WHERE id=? AND device_id=? "
                "AND lease_hash=? AND status='leased' AND started IS NULL",
                (int(time.time()), job_id, device_id, _sha(lease))).rowcount == 1

    def complete(self, device_id: str, job_id: str, lease: str, result: dict) -> bool:
        if not isinstance(result, dict) or len(json.dumps(result).encode("utf-8")) > MAX_RESULT:
            return False
        if not isinstance(lease, str) or len(lease) < 36:
            return False
        with self._db() as db:
            self._prune(db, int(time.time()))
            row = db.execute("SELECT * FROM windows_file_jobs WHERE id=? AND device_id=? AND "
                             "status='leased' AND started IS NOT NULL", (job_id, device_id)).fetchone()
            if row is None or not secrets.compare_digest(row["lease_hash"], _sha(lease)):
                return False
            try:
                self._grant(device_id, row["grant_id"], row["operation"],
                            json.loads(row["args_json"]))
            except (FileQueueError, ValueError):
                db.execute("UPDATE windows_file_jobs SET status='unknown',lease_hash=NULL "
                           "WHERE id=?", (job_id,))
                return False
            return db.execute("UPDATE windows_file_jobs SET status='completed',result_json=?,"
                              "lease_hash=NULL,finished=?,args_json='{}' WHERE id=?",
                              (json.dumps(result, ensure_ascii=False), int(time.time()), job_id)).rowcount == 1

    def cancel(self, device_id: str, job_id: str) -> bool:
        with self._db() as db:
            return db.execute("UPDATE windows_file_jobs SET status='cancelled',args_json='{}',"
                              "lease_hash=NULL WHERE id=? AND device_id=? AND status IN "
                              "('approved','awaiting_owner','leased')",
                              (job_id, device_id)).rowcount == 1

    def get(self, device_id: str, job_id: str) -> dict | None:
        with self._db() as db:
            self._prune(db, int(time.time()))
            row = db.execute("SELECT id,device_id,grant_id,scope,operation,status,"
                             "request_sha256,created,expires,started,finished,result_json "
                             "FROM windows_file_jobs WHERE id=? AND device_id=?",
                             (job_id, device_id)).fetchone()
            if row is None:
                return None
            # Owner can revoke access immediately, including stored file content.
            try:
                action = "files.read" if row["operation"] in READ_OPERATIONS else "files.write"
                owner = row["operation"] in WRITE_OPERATIONS
                if not self.policy.evaluate(device_id, action, owner_approved=owner)["allowed"]:
                    raise FileQueueError("Policy revoked")
                direction = "send" if row["operation"] in READ_OPERATIONS else "receive"
                if not self.grants.permits(row["grant_id"], device_id, direction,
                                           row["scope"], 0):
                    raise FileQueueError("Folder grant revoked")
            except (FileQueueError, ValueError):
                return {"job_id": job_id, "status": "denied", "result": None}
            return {"job_id": row["id"], "operation": row["operation"],
                    "status": row["status"], "request_sha256": row["request_sha256"],
                    "result": json.loads(row["result_json"]) if row["result_json"] else None}
