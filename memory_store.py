"""Self-hosted, project-scoped, deterministic SQLite memory store.

No external APIs. Caller must enforce authorization before granting access.
Input validation and limits prevent a single project from exhausting the store.
"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
import json
import re
import secrets
import sqlite3
import time
from pathlib import Path

PROJECT_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
TAG_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
MAX_BODY = 24_000
MAX_TITLE = 200
MAX_SOURCE = 1024
MAX_PER_PROJECT = 20_000
MAX_TAGS = 12


class MemoryErrorSafe(ValueError):
    pass


def valid_project(project: str) -> str:
    if not isinstance(project, str) or PROJECT_RE.fullmatch(project) is None:
        raise MemoryErrorSafe("Invalid project ID; use 2-64 lowercase letters, digits, _ or -")
    return project


def valid_text(value: str, limit: int, field: str, *, nonempty: bool = True) -> str:
    if not isinstance(value, str) or len(value) > limit or (nonempty and not value.strip()):
        raise MemoryErrorSafe(f"Invalid {field}")
    if "\x00" in value:
        raise MemoryErrorSafe(f"NUL not allowed in {field}")
    return value.strip()


def valid_tags(tags: list[str] | None) -> list[str]:
    if tags is None:
        return []
    if not isinstance(tags, list) or len(tags) > MAX_TAGS or any(
        not isinstance(t, str) or TAG_RE.fullmatch(t) is None for t in tags
    ):
        raise MemoryErrorSafe("Invalid tags")
    if len(set(tags)) != len(tags):
        raise MemoryErrorSafe("Duplicate tags")
    return sorted(tags)


class MemoryStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self):
        con = sqlite3.connect(str(self.path), timeout=10)
        try:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA busy_timeout=10000")
            with con:
                yield con
        finally:
            con.close()

    def _init_db(self):
        with self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS memories (
                    project TEXT NOT NULL,
                    id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    tags TEXT NOT NULL,
                    source TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    archived_at INTEGER,
                    PRIMARY KEY (project, id)
                );
                CREATE INDEX IF NOT EXISTS memories_project_activity
                  ON memories(project, archived_at, updated_at DESC);
                CREATE UNIQUE INDEX IF NOT EXISTS memories_project_hash
                  ON memories(project, content_hash)
                  WHERE archived_at IS NULL;
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version','1');
                """
            )
            version = con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if not version or version["value"] != "1":
                raise MemoryErrorSafe("Unsupported memory DB schema")

    @staticmethod
    def _row(row):
        if row is None:
            return None
        obj = dict(row)
        obj["tags"] = json.loads(obj["tags"])
        return obj

    def remember(self, project: str, title: str, body: str,
                 tags: list[str] | None = None, source: str = "") -> dict:
        project = valid_project(project)
        title = valid_text(title, MAX_TITLE, "title")
        body = valid_text(body, MAX_BODY, "body")
        source = valid_text(source, MAX_SOURCE, "source", nonempty=False)
        tags = valid_tags(tags)
        unique = hashlib.sha256(
            json.dumps([title, body, tags, source], ensure_ascii=False, separators=(",", ":")).encode()
        ).hexdigest()
        now = int(time.time())
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            duplicate = con.execute(
                "SELECT * FROM memories WHERE project=? AND content_hash=? AND archived_at IS NULL",
                (project, unique)
            ).fetchone()
            if duplicate is not None:
                return {**self._row(duplicate), "deduplicated": True}
            amount = con.execute(
                "SELECT COUNT(*) FROM memories WHERE project=? AND archived_at IS NULL", (project,)
            ).fetchone()[0]
            if amount >= MAX_PER_PROJECT:
                raise MemoryErrorSafe("Project memory limit exceeded")
            for _ in range(3):
                mid = secrets.token_hex(16)
                try:
                    con.execute(
                        "INSERT INTO memories VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                        (project, mid, title, body, json.dumps(tags), source, unique, now, now)
                    )
                    break
                except sqlite3.IntegrityError:
                    continue
            else:
                raise MemoryErrorSafe("Unable to allocate memory ID")
            row = con.execute("SELECT * FROM memories WHERE project=? AND id=?", (project, mid)).fetchone()
            return {**self._row(row), "deduplicated": False}

    def get(self, project: str, memory_id: str) -> dict | None:
        project = valid_project(project)
        valid_text(memory_id, 64, "memory ID")
        with self._connect() as con:
            return self._row(con.execute(
                "SELECT * FROM memories WHERE project=? AND id=? AND archived_at IS NULL",
                (project, memory_id)
            ).fetchone())

    def list(self, project: str, *, limit: int = 20, cursor: tuple[int, str] | None = None) -> list[dict]:
        project = valid_project(project)
        if not isinstance(limit, int) or not 1 <= limit <= 100:
            raise MemoryErrorSafe("Invalid limit")
        query = "SELECT * FROM memories WHERE project=? AND archived_at IS NULL"
        params: list = [project]
        if cursor:
            if len(cursor) != 2 or not isinstance(cursor[0], int) or not isinstance(cursor[1], str):
                raise MemoryErrorSafe("Invalid cursor")
            query += " AND (updated_at < ? OR (updated_at=? AND id < ?))"
            params.extend([cursor[0], cursor[0], cursor[1]])
        query += " ORDER BY updated_at DESC,id DESC LIMIT ?"
        params.append(limit)
        with self._connect() as con:
            return [self._row(row) for row in con.execute(query, params)]

    def search(self, project: str, phrase: str, limit: int = 20) -> list[dict]:
        project = valid_project(project)
        phrase = valid_text(phrase, 150, "query")
        if not isinstance(limit, int) or not 1 <= limit <= 100:
            raise MemoryErrorSafe("Invalid limit")
        # No wildcard injection or FTS query parser; LIKE safely escaped.
        expression = "%" + phrase.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        with self._connect() as con:
            rows = con.execute(
                """SELECT * FROM memories WHERE project=? AND archived_at IS NULL
                   AND (title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\'
                   OR tags LIKE ? ESCAPE '\\')
                   ORDER BY updated_at DESC,id DESC LIMIT ?""",
                (project, expression, expression, expression, limit)
            )
            return [self._row(row) for row in rows]

    def archive(self, project: str, memory_id: str) -> bool:
        project = valid_project(project)
        valid_text(memory_id, 64, "memory ID")
        with self._connect() as con:
            updated = con.execute(
                "UPDATE memories SET archived_at=? WHERE project=? AND id=? AND archived_at IS NULL",
                (int(time.time()), project, memory_id)
            )
            return updated.rowcount == 1

    def stats(self, project: str) -> dict:
        project = valid_project(project)
        with self._connect() as con:
            row = con.execute(
                "SELECT COUNT(*) AS active, COALESCE(SUM(length(body)),0) AS body_chars "
                "FROM memories WHERE project=? AND archived_at IS NULL",
                (project,)
            ).fetchone()
        return {"project": project, "active": row["active"], "body_chars": row["body_chars"]}
