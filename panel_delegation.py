"""Revocable, client-bound owner panel delegation.

The owner enables an existing registered OAuth ChatGPT client via authenticated
Origin+CSRF form. Nothing is enabled by OAuth consent or registration alone.
Each MCP mutation rechecks durable SQLite state. Stored client IDs are public
identifiers, NOT bearer tokens or owner passwords.
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

MAX_DURATION_DAYS = 30

class PanelDelegationError(ValueError):
    pass

class PanelDelegation:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript("""
            CREATE TABLE IF NOT EXISTS panel_delegations(
                client_id TEXT PRIMARY KEY, created INTEGER NOT NULL,
                expires INTEGER NOT NULL, revoked INTEGER,
                created_by TEXT NOT NULL DEFAULT 'owner-browser'
            );
            CREATE TABLE IF NOT EXISTS panel_delegate_grants(
                grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL,
                created INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_panel_delegate_grants_client
                ON panel_delegate_grants(client_id);
            CREATE TABLE IF NOT EXISTS panel_delegate_jobs(
                job_id TEXT PRIMARY KEY, client_id TEXT NOT NULL,
                created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS panel_delegate_policies(
                device_id TEXT PRIMARY KEY, client_id TEXT NOT NULL,
                created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS panel_delegate_readonly_jobs(
                job_id TEXT PRIMARY KEY,device_id TEXT NOT NULL,
                client_id TEXT NOT NULL,created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS panel_delegate_diag_jobs(
                job_id TEXT PRIMARY KEY,device_id TEXT NOT NULL,
                client_id TEXT NOT NULL,created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS panel_delegate_exec_proposals(
                proposal_id TEXT PRIMARY KEY,device_id TEXT NOT NULL,
                client_id TEXT NOT NULL,created INTEGER NOT NULL
            );
            """)

    def _connect(self):
        class DB:
            def __init__(self,path):self.path=path
            def __enter__(self):
                self.db=sqlite3.connect(str(self.path),timeout=10)
                self.db.row_factory=sqlite3.Row
                self.db.execute("PRAGMA busy_timeout=10000")
                self.db.execute("BEGIN IMMEDIATE")
                return self.db
            def __exit__(self,typ,val,tb):
                try:
                    if typ is None:self.db.commit()
                    else:self.db.rollback()
                finally:self.db.close()
        return DB(self.path)

    def enable(self, client_id: str, days: int, *, owner_confirmed=False) -> dict:
        if owner_confirmed is not True:
            raise PanelDelegationError("Owner browser approval required")
        if not isinstance(client_id,str) or not (8<=len(client_id)<=128) or any(
                ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in client_id):
            raise PanelDelegationError("Invalid OAuth client identifier")
        if type(days) is not int or not (1<=days<=MAX_DURATION_DAYS):
            raise PanelDelegationError("Invalid duration")
        now=int(time.time())
        with self._connect() as db:
            db.execute("INSERT INTO panel_delegations(client_id,created,expires,revoked)"
                       " VALUES(?,?,?,NULL) ON CONFLICT(client_id) DO UPDATE SET "
                       "created=excluded.created,expires=excluded.expires,revoked=NULL",
                       (client_id,now,now+days*86400))
        return {"client_id":client_id,"expires":now+days*86400,"enabled":True}

    def active(self,client_id: str) -> bool:
        if not isinstance(client_id,str) or len(client_id)>128:return False
        with self._connect() as db:
            return db.execute("SELECT 1 FROM panel_delegations WHERE "
                              "client_id=? AND revoked IS NULL AND expires>?",
                              (client_id,int(time.time()))).fetchone() is not None

    def current(self) -> list[dict]:
        with self._connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT client_id,created,expires FROM panel_delegations "
                "WHERE revoked IS NULL AND expires>? ORDER BY created DESC",
                (int(time.time()),))]

    def track_grant(self,client_id: str,grant_id: str) -> bool:
        if not isinstance(grant_id,str) or not (20<=len(grant_id)<=100):
            return False
        with self._connect() as db:
            if db.execute("SELECT 1 FROM panel_delegations WHERE "
                          "client_id=? AND revoked IS NULL AND expires>?",
                          (client_id,int(time.time()))).fetchone() is None:
                return False
            db.execute("INSERT INTO panel_delegate_grants(grant_id,client_id,created) "
                       "VALUES(?,?,?)",(grant_id,client_id,int(time.time())))
            return True

    def track_job(self, client_id: str, job_id: str) -> bool:
        if not isinstance(job_id,str) or not (20<=len(job_id)<=100):
            return False
        with self._connect() as db:
            if db.execute("SELECT 1 FROM panel_delegations WHERE "
                          "client_id=? AND revoked IS NULL AND expires>?",
                          (client_id,int(time.time()))).fetchone() is None:
                return False
            db.execute("INSERT INTO panel_delegate_jobs(job_id,client_id,created) "
                       "VALUES(?,?,?)",(job_id,client_id,int(time.time())))
            return True

    def track_policy(self,client_id: str,device_id: str) -> bool:
        if not isinstance(device_id,str) or len(device_id)>128:
            return False
        with self._connect() as db:
            if db.execute("SELECT 1 FROM panel_delegations WHERE client_id=? "
                          "AND revoked IS NULL AND expires>?",
                          (client_id,int(time.time()))).fetchone() is None:
                return False
            db.execute("INSERT OR IGNORE INTO panel_delegate_policies(device_id,client_id,created) "
                       "VALUES(?,?,?)",(device_id,client_id,int(time.time())))
            return True

    def track_readonly_job(self,client_id: str,device_id: str,job_id: str) -> bool:
        if not isinstance(job_id,str) or not (20<=len(job_id)<=100):return False
        with self._connect() as db:
            if db.execute("SELECT 1 FROM panel_delegations WHERE client_id=? "
                          "AND revoked IS NULL AND expires>?",
                          (client_id,int(time.time()))).fetchone() is None:
                return False
            db.execute("INSERT INTO panel_delegate_readonly_jobs(job_id,device_id,client_id,created) "
                       "VALUES(?,?,?,?)",(job_id,device_id,client_id,int(time.time())))
            return True

    def track_diag_job(self,client_id: str,device_id: str,job_id: str) -> bool:
        if not isinstance(job_id,str) or not (20<=len(job_id)<=100):
            return False
        with self._connect() as db:
            if db.execute("SELECT 1 FROM panel_delegations WHERE client_id=? "
                          "AND revoked IS NULL AND expires>?",
                          (client_id,int(time.time()))).fetchone() is None:
                return False
            db.execute("INSERT INTO panel_delegate_diag_jobs(job_id,device_id,client_id,created) "
                       "VALUES(?,?,?,?)",(job_id,device_id,client_id,int(time.time())))
            return True

    def track_exec_proposal(self,client_id: str,device_id: str,proposal_id: str) -> bool:
        if not isinstance(proposal_id,str) or not (20<=len(proposal_id)<=100):
            return False
        with self._connect() as db:
            if db.execute("SELECT 1 FROM panel_delegations WHERE client_id=? "
                          "AND revoked IS NULL AND expires>?",
                          (client_id,int(time.time()))).fetchone() is None:
                return False
            db.execute(
                "INSERT INTO panel_delegate_exec_proposals(proposal_id,device_id,client_id,created) "
                "VALUES(?,?,?,?)",(proposal_id,device_id,client_id,int(time.time())))
            return True

    def remaining_seconds(self,client_id: str) -> int:
        if not isinstance(client_id,str) or len(client_id)>128:return 0
        with self._connect() as db:
            row=db.execute("SELECT expires FROM panel_delegations WHERE client_id=? "
                           "AND revoked IS NULL AND expires>?",
                           (client_id,int(time.time()))).fetchone()
            return max(0,row["expires"]-int(time.time())) if row else 0

    @staticmethod
    def _pending(db) -> dict:
        """Only revoked sessions are eligible for cleanup, not current grants."""
        eligible="client_id IN (SELECT client_id FROM panel_delegations WHERE revoked IS NOT NULL)"
        grants=[r[0] for r in db.execute(
            "SELECT grant_id FROM panel_delegate_grants WHERE "+eligible)]
        jobs=[r[0] for r in db.execute(
            "SELECT job_id FROM panel_delegate_jobs WHERE "+eligible)]
        policies=[r[0] for r in db.execute(
            "SELECT device_id FROM panel_delegate_policies WHERE "+eligible)]
        readonly=[(r[0],r[1]) for r in db.execute(
            "SELECT device_id,job_id FROM panel_delegate_readonly_jobs WHERE "+eligible)]
        diag=[(r[0],r[1]) for r in db.execute(
            "SELECT device_id,job_id FROM panel_delegate_diag_jobs WHERE "+eligible)]
        exec_proposals=[(r[0],r[1]) for r in db.execute(
            "SELECT device_id,proposal_id FROM panel_delegate_exec_proposals WHERE "+eligible)]
        return {"grants":grants,"jobs":jobs,
                "policies":policies,"readonly_jobs":readonly,
                "diag_jobs":diag,"exec_proposals":exec_proposals}

    def collect_cleanup(self) -> dict:
        """Automatically expire delegated access. Tracks persist until cleanup.

        Replaying on startup recovers a crash between revocation and cleanup.
        """
        with self._connect() as db:
            now=int(time.time())
            count=db.execute("UPDATE panel_delegations SET revoked=? WHERE "
                             "revoked IS NULL AND expires<=?",(now,now)).rowcount
            return {**self._pending(db),"expired_count":count}

    def revoke_all(self, *, owner_confirmed=False) -> dict:
        if owner_confirmed is not True:
            raise PanelDelegationError("Owner browser approval required")
        with self._connect() as db:
            now=int(time.time())
            db.execute("UPDATE panel_delegations SET revoked=? WHERE revoked IS NULL",(now,))
            return self._pending(db)

    def complete_cleanup(self) -> None:
        """Called only AFTER all backend revocations complete successfully."""
        with self._connect() as db:
            for name in ("panel_delegate_grants","panel_delegate_jobs",
                         "panel_delegate_policies","panel_delegate_readonly_jobs",
                         "panel_delegate_diag_jobs","panel_delegate_exec_proposals"):
                db.execute("DELETE FROM "+name+" WHERE client_id IN "
                           "(SELECT client_id FROM panel_delegations WHERE revoked IS NOT NULL)")
