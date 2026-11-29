"""SQLite-backed, single-owner OAuth provider for Lunex Remote MCP.

OAuth clients never see the owner's long-lived secret. OAuth authorization
requires explicitly entering it on the self-hosted owner's consent page.
"""
import hashlib
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from owner_auth import verify_password
from oauth_redirect import make_cipher, valid_redirect_destination
from cryptography.fernet import InvalidToken

ACCESS_TTL = 3600
REFRESH_TTL = 30 * 24 * 3600
CODE_TTL = 300
TICKET_TTL = 300
RETRY_TTL = 90

def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def allowed_redirect(uri: str) -> bool:
    target = urlsplit(uri)
    if target.username or target.password or target.fragment:
        return False
    if target.scheme == "https" and target.hostname == "chatgpt.com" and target.port in (None, 443):
        return True
    if target.scheme == "http" and target.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    return False

class SQLiteOAuthProvider:
    def __init__(self, path: Path, owner_secret_file: Path, issuer_url: str, resource_url: str):
        self.path = Path(path)
        self.owner_secret_file = Path(owner_secret_file)
        self.issuer_url = issuer_url.rstrip("/")
        self.resource_url = resource_url
        self.lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript("""
            CREATE TABLE IF NOT EXISTS clients (client_id TEXT PRIMARY KEY, metadata TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pending (
              key_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
              redirect_explicit INTEGER NOT NULL, state TEXT, scopes TEXT NOT NULL,
              challenge TEXT NOT NULL, resource TEXT, expires INTEGER NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS codes (
              key_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
              redirect_explicit INTEGER NOT NULL, scopes TEXT NOT NULL,
              challenge TEXT NOT NULL, resource TEXT, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consent_retries (
              key_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL,
              encrypted_redirect TEXT NOT NULL, expires INTEGER NOT NULL,
              used INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS access_tokens (
              key_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, scopes TEXT NOT NULL,
              family TEXT NOT NULL, resource TEXT, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS refresh_tokens (
              key_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, scopes TEXT NOT NULL,
              family TEXT NOT NULL, expires INTEGER NOT NULL
            );
            """)
            columns = {row[1] for row in con.execute("PRAGMA table_info(pending)")}
            if "attempts" not in columns:
                con.execute("ALTER TABLE pending ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")

    def _connect(self):
        class ManagedConnection:
            def __enter__(self_inner):
                self_inner.connection = sqlite3.connect(str(self.path), timeout=10)
                self_inner.connection.row_factory = sqlite3.Row
                self_inner.connection.__enter__()
                return self_inner.connection

            def __exit__(self_inner, exc_type, exc_value, traceback):
                try:
                    return self_inner.connection.__exit__(exc_type, exc_value, traceback)
                finally:
                    self_inner.connection.close()
        return ManagedConnection()

    def _begin(self, con):
        con.execute("BEGIN IMMEDIATE")

    def _purge(self, con):
        now = int(time.time())
        for table in ("pending", "codes", "access_tokens", "refresh_tokens", "consent_retries"):
            con.execute(f"DELETE FROM {table} WHERE expires < ?", (now,))

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self.lock, self._connect() as con:
            row = con.execute("SELECT metadata FROM clients WHERE client_id=?", (client_id,)).fetchone()
            return OAuthClientInformationFull.model_validate_json(row["metadata"]) if row else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.client_id or not client_info.redirect_uris:
            raise RegistrationError("invalid_client_metadata", "Client ID and redirect URI required")
        if not all(allowed_redirect(str(uri)) for uri in client_info.redirect_uris):
            raise RegistrationError("invalid_redirect_uri", "Only ChatGPT and local testing redirects permitted")
        if client_info.scope and not set(client_info.scope.split()).issubset({"remote:read", "offline_access", "files:transfer"}):
            raise RegistrationError("invalid_client_metadata", "Unsupported scope")
        if client_info.token_endpoint_auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            raise RegistrationError("invalid_client_metadata", "Unsupported client authentication")
        with self.lock, self._connect() as con:
            if con.execute("SELECT COUNT(*) FROM clients").fetchone()[0] >= 100:
                raise RegistrationError("invalid_client_metadata", "Client registration limit reached")
            con.execute(
                "INSERT INTO clients(client_id,metadata) VALUES(?,?)",
                (client_info.client_id, client_info.model_dump_json()),
            )

    def list_chatgpt_clients(self) -> list[dict]:
        """Only pre-registered ChatGPT callback clients, never user-entered IDs."""
        from urllib.parse import urlsplit
        result=[]
        with self.lock, self._connect() as con:
            for row in con.execute("SELECT client_id,metadata FROM clients"):
                try:
                    value=json.loads(row["metadata"])
                    redirects=value.get("redirect_uris",[])
                    if value.get("client_name")!="ChatGPT" or not redirects:
                        continue
                    if not all(urlsplit(str(uri)).scheme=="https" and
                               urlsplit(str(uri)).hostname=="chatgpt.com" and
                               urlsplit(str(uri)).port in (None,443)
                               for uri in redirects):
                        continue
                    result.append({"client_id":row["client_id"],"name":"ChatGPT"})
                except (TypeError,ValueError,KeyError):
                    continue
        return result

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource is not None and params.resource != self.resource_url:
            raise AuthorizeError("invalid_request", "Incorrect resource identifier")
        if not set(params.scopes or ["remote:read"]).issubset({"remote:read", "offline_access", "files:transfer"}):
            raise AuthorizeError("invalid_scope", "Scope not allowed")
        ticket = secrets.token_urlsafe(32)
        with self.lock, self._connect() as con:
            self._purge(con)
            if con.execute("SELECT COUNT(*) FROM pending").fetchone()[0] >= 100:
                raise AuthorizeError("temporarily_unavailable", "Too many pending requests")
            con.execute(
                """INSERT INTO pending (key_hash, client_id, redirect_uri, redirect_explicit,
                   state, scopes, challenge, resource, expires) VALUES(?,?,?,?,?,?,?,?,?)""",
                (
                    digest(ticket), client.client_id, str(params.redirect_uri),
                    int(params.redirect_uri_provided_explicitly), params.state,
                    json.dumps(params.scopes or ["remote:read"]), params.code_challenge,
                    params.resource or self.resource_url, int(time.time()) + TICKET_TTL,
                ),
            )
        return f"{self.issuer_url}/?ticket={quote(ticket)}"

    def pending_details(self, ticket: str) -> dict | None:
        if not ticket or len(ticket) > 256:
            return None
        with self.lock, self._connect() as con:
            row = con.execute(
                "SELECT p.*,c.metadata FROM pending p JOIN clients c ON c.client_id=p.client_id "
                "WHERE p.key_hash=? AND p.expires>=?",
                (digest(ticket), int(time.time())),
            ).fetchone()
        if row is None:
            return None
        client = OAuthClientInformationFull.model_validate_json(row["metadata"])
        return {
            "client_name": client.client_name or "MCP client",
            "redirect_uri": row["redirect_uri"],
            "scopes": json.loads(row["scopes"]),
        }

    def check_owner_secret(self, candidate: str) -> bool:
        try:
            stored_hash = self.owner_secret_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return False
        return verify_password(candidate, stored_hash)

    def authenticate_owner(self, ticket: str, candidate: str) -> bool:
        """At most five owner-password guesses per short-lived authorization ticket."""
        if not ticket or len(ticket) > 256:
            return False
        with self.lock, self._connect() as con:
            self._begin(con)
            row = con.execute(
                "SELECT attempts FROM pending WHERE key_hash=? AND expires>=?",
                (digest(ticket), int(time.time())),
            ).fetchone()
            if row is None or row["attempts"] >= 5:
                con.rollback()
                return False
            con.execute("UPDATE pending SET attempts=attempts+1 WHERE key_hash=?", (digest(ticket),))
            con.commit()
        return self.check_owner_secret(candidate)

    def complete_authorization(self, ticket: str, *, approved: bool) -> str | None:
        if not ticket or len(ticket) > 256:
            return None
        with self.lock, self._connect() as con:
            self._begin(con)
            row = con.execute(
                "SELECT * FROM pending WHERE key_hash=? AND expires>=?",
                (digest(ticket), int(time.time())),
            ).fetchone()
            if row is None:
                con.rollback()
                return None
            con.execute("DELETE FROM pending WHERE key_hash=?", (digest(ticket),))
            if approved:
                code = secrets.token_urlsafe(32)
                con.execute(
                    """INSERT INTO codes (key_hash,client_id,redirect_uri,redirect_explicit,
                       scopes,challenge,resource,expires) VALUES (?,?,?,?,?,?,?,?)""",
                    (
                        digest(code), row["client_id"], row["redirect_uri"], row["redirect_explicit"],
                        row["scopes"], row["challenge"], row["resource"], int(time.time()) + CODE_TTL,
                    ),
                )
            if approved:
                target = construct_redirect_uri(row["redirect_uri"], code=code, state=row["state"], iss=self.issuer_url)
                if valid_redirect_destination(target):
                    cipher = make_cipher(self._redirect_secret())
                    encrypted = cipher.encrypt(target.encode("utf-8")).decode("ascii")
                    con.execute(
                        "INSERT INTO consent_retries (key_hash,client_id,encrypted_redirect,expires) VALUES (?,?,?,?)",
                        (digest(ticket), row["client_id"], encrypted, min(int(time.time()) + RETRY_TTL, int(time.time()) + CODE_TTL)),
                    )
            con.commit()
        if approved:
            return target
        return construct_redirect_uri(
            row["redirect_uri"], error="access_denied", state=row["state"], iss=self.issuer_url,
        )

    def replay_redirect(self, ticket: str) -> str | None:
        """Return the same already-issued redirect only before code exchange.

        Stored encrypted, never issue a second code or bypass owner approval.
        An expired or consumed code cannot be replayed.
        """
        if not ticket or len(ticket) > 256:
            return None
        with self.lock, self._connect() as con:
            row = con.execute(
                "SELECT encrypted_redirect,expires,client_id FROM consent_retries "
                "WHERE key_hash=? AND expires>=? AND used=0",
                (digest(ticket), int(time.time())),
            ).fetchone()
            if row is None:
                return None
            try:
                destination = make_cipher(self._redirect_secret()).decrypt(row["encrypted_redirect"].encode()).decode()
            except (InvalidToken, UnicodeDecodeError):
                return None
            if not valid_redirect_destination(destination):
                return None
            # The short-lived OAuth authorization code must still exist.
            from urllib.parse import parse_qs
            params = parse_qs(urlsplit(destination).query)
            code = params.get("code", [None])[0]
            if code is None:
                return None
            allowed = con.execute(
                "SELECT 1 FROM codes WHERE key_hash=? AND client_id=? AND expires>=?",
                (digest(code), row["client_id"], int(time.time())),
            ).fetchone()
            return destination if allowed else None

    def _redirect_secret(self) -> bytes:
        import os
        supplied = os.environ.get("LUNEX_REMOTE_REDIRECT_KEY_FILE")
        if supplied:
            return Path(supplied).read_bytes().strip()
        # Derive only from private owner-password verifier to avoid plaintext keys.
        return self.owner_secret_file.read_bytes().strip()

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self.lock, self._connect() as con:
            row = con.execute(
                "SELECT * FROM codes WHERE key_hash=? AND client_id=? AND expires>=?",
                (digest(authorization_code), client.client_id, int(time.time())),
            ).fetchone()
        if row is None:
            return None
        return AuthorizationCode(
            code=authorization_code, client_id=row["client_id"],
            scopes=json.loads(row["scopes"]), expires_at=row["expires"],
            code_challenge=row["challenge"], redirect_uri=AnyUrl(row["redirect_uri"]),
            redirect_uri_provided_explicitly=bool(row["redirect_explicit"]),
            resource=row["resource"],
        )

    def _issue_tokens(self, con, client_id: str, scopes: list[str], family: str) -> OAuthToken:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        con.execute(
            "INSERT INTO access_tokens VALUES(?,?,?,?,?,?)",
            (digest(access), client_id, json.dumps(scopes), family, self.resource_url, int(time.time()) + ACCESS_TTL),
        )
        con.execute(
            "INSERT INTO refresh_tokens VALUES(?,?,?,?,?)",
            (digest(refresh), client_id, json.dumps(scopes), family, int(time.time()) + REFRESH_TTL),
        )
        return OAuthToken(
            access_token=access, token_type="Bearer", expires_in=ACCESS_TTL,
            scope=" ".join(scopes), refresh_token=refresh,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self.lock, self._connect() as con:
            self._begin(con)
            found = con.execute(
                "SELECT key_hash FROM codes WHERE key_hash=? AND client_id=? AND expires>=?",
                (digest(authorization_code.code), client.client_id, int(time.time())),
            ).fetchone()
            if found is None:
                con.rollback()
                raise TokenError("invalid_grant", "Authorization code invalid or already used")
            con.execute("DELETE FROM codes WHERE key_hash=?", (found["key_hash"],))
            # Revoke any matching duplicate-form redirect result after exchange.
            rows = con.execute("SELECT key_hash, encrypted_redirect FROM consent_retries WHERE client_id=? AND used=0",
                               (client.client_id,)).fetchall()
            for retry in rows:
                try:
                    dest = make_cipher(self._redirect_secret()).decrypt(retry["encrypted_redirect"].encode()).decode()
                    from urllib.parse import parse_qs
                    token_code = parse_qs(urlsplit(dest).query).get("code", [None])[0]
                    if token_code and digest(token_code) == found["key_hash"]:
                        con.execute("UPDATE consent_retries SET used=1 WHERE key_hash=?", (retry["key_hash"],))
                except (InvalidToken, UnicodeDecodeError):
                    continue
            token = self._issue_tokens(con, client.client_id, authorization_code.scopes, secrets.token_urlsafe(16))
            con.commit()
            return token

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        with self.lock, self._connect() as con:
            row = con.execute(
                "SELECT * FROM refresh_tokens WHERE key_hash=? AND client_id=? AND expires>=?",
                (digest(refresh_token), client.client_id, int(time.time())),
            ).fetchone()
        if row is None:
            return None
        return RefreshToken(token=refresh_token, client_id=row["client_id"], scopes=json.loads(row["scopes"]), expires_at=row["expires"])

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        with self.lock, self._connect() as con:
            self._begin(con)
            row = con.execute(
                "SELECT * FROM refresh_tokens WHERE key_hash=? AND client_id=? AND expires>=?",
                (digest(refresh_token.token), client.client_id, int(time.time())),
            ).fetchone()
            if row is None:
                con.rollback()
                raise TokenError("invalid_grant", "Refresh token invalid or already used")
            original = json.loads(row["scopes"])
            actual = scopes or original
            if not set(actual).issubset(set(original)):
                con.rollback()
                raise TokenError("invalid_scope", "Scope escalation blocked")
            con.execute("DELETE FROM refresh_tokens WHERE family=?", (row["family"],))
            con.execute("DELETE FROM access_tokens WHERE family=?", (row["family"],))
            tokens = self._issue_tokens(con, client.client_id, actual, row["family"])
            con.commit()
            return tokens

    async def load_access_token(self, token: str) -> AccessToken | None:
        if not token or len(token) > 512:
            return None
        with self.lock, self._connect() as con:
            row = con.execute(
                "SELECT * FROM access_tokens WHERE key_hash=? AND expires>=?",
                (digest(token), int(time.time())),
            ).fetchone()
        if row is None:
            return None
        return AccessToken(
            token=token, client_id=row["client_id"],
            scopes=json.loads(row["scopes"]), expires_at=row["expires"], resource=row["resource"],
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        table = "access_tokens" if isinstance(token, AccessToken) else "refresh_tokens"
        with self.lock, self._connect() as con:
            row = con.execute("SELECT family FROM " + table + " WHERE key_hash=?", (digest(token.token),)).fetchone()
            if row is not None:
                con.execute("DELETE FROM access_tokens WHERE family=?", (row["family"],))
                con.execute("DELETE FROM refresh_tokens WHERE family=?", (row["family"],))
