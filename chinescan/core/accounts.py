"""Single-operator email credentials and process-local opaque sessions."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from chinescan.core.storage.sqlite import begin_immediate

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$")
RESET_TOKEN_TTL_SECONDS = 15 * 60
RESET_RATE_LIMIT_SECONDS = 60
SESSION_ABSOLUTE_TTL_SECONDS = 30 * 60
SESSION_IDLE_TTL_SECONDS = 10 * 60
TOTP_ENROLLMENT_TTL_SECONDS = 10 * 60
TOTP_VERIFICATION_WINDOW_SECONDS = 5 * 60
TOTP_VERIFICATION_MAX_ATTEMPTS = 5
TOTP_RECOVERY_CODE_COUNT = 10
_CREDENTIAL_LOCK = threading.RLock()
_COMMON_PASSWORDS = frozenset(
    line.strip().casefold()
    for line in resources.files("chinescan.core.data")
    .joinpath("common_passwords.txt")
    .read_text(encoding="utf-8")
    .splitlines()
    if line.strip() and not line.lstrip().startswith("#")
)
_DUMMY_HASH = PasswordHasher().hash("Chinescan dummy verification only")
_TOTP_RECOVERY_HASHER = PasswordHasher()


class CredentialError(ValueError):
    """Credential file is missing or invalid."""


def normalize_email(email: str) -> str:
    """Trim and case-fold email for case-insensitive local identity lookup."""
    normalized = unicodedata.normalize("NFKC", email).strip().lower()
    if any(ord(char) < 32 or ord(char) == 127 for char in normalized):
        raise CredentialError("Enter a valid email address.")
    if len(normalized) > 254 or not EMAIL_RE.fullmatch(normalized):
        raise CredentialError("Enter a valid email address.")
    local, domain = normalized.rsplit("@", 1)
    if (
        len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or len(domain) > 253
        or any(not label or len(label) > 63 for label in domain.split("."))
        or any(label.startswith("-") or label.endswith("-") for label in domain.split("."))
    ):
        raise CredentialError("Enter a valid email address.")
    return normalized


def _read(path: Path) -> dict[str, Any]:
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError
        return data
    except (OSError, ValueError, TypeError) as exc:
        raise CredentialError("Local operator account is unavailable or invalid.") from exc


def _write_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".operator-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.chmod(temp_name, 0o600)
        except OSError:
            pass
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


class LoginThrottle:
    """Per-process throttling for local authentication requests."""

    def __init__(self, limit: int = 5, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allowed(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            recent = [
                stamp for stamp in self._failures.get(key, []) if now - stamp < self.window_seconds
            ]
            if len(recent) >= self.limit:
                self._failures[key] = recent
                return False
            recent.append(now)
            self._failures[key] = recent
            return True

    def succeeded(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class ProgressiveLockout:
    """Escalating lockouts shared by authentication endpoints (persisted when engine is given)."""

    def __init__(self, *, engine: Any = None, clock: Any = time.time) -> None:
        self._engine = engine
        self._clock = clock
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key_hash(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8", errors="replace")).hexdigest()

    def retry_after(self, keys: list[str]) -> int:
        now = self._clock()
        if self._engine is not None:
            from sqlalchemy import select

            from chinescan.core.storage.sqlite import auth_lockouts

            hashes = [self._key_hash(k) for k in set(keys)]
            if not hashes:
                return 0
            with self._engine.connect() as connection:
                rows = connection.execute(
                    select(auth_lockouts.c.locked_until).where(auth_lockouts.c.key_hash.in_(hashes))
                ).scalars()
                return max(
                    (max(0, int((lu or 0) - now + 0.999)) for lu in rows),
                    default=0,
                )
        with self._lock:
            return max(
                (max(0, int(self._locked_until.get(key, 0) - now + 0.999)) for key in keys),
                default=0,
            )

    def fail(self, keys: list[str]) -> int:
        now = self._clock()
        if self._engine is not None:
            from sqlalchemy import select, update

            from chinescan.core.storage.sqlite import auth_lockouts

            hashes = sorted({self._key_hash(k) for k in keys})
            if not hashes:
                return 0
            max_retry = 0
            with self._engine.connect() as connection:
                begin_immediate(connection)
                try:
                    for key_hash in hashes:
                        row = connection.execute(
                            select(auth_lockouts.c.failure_count).where(
                                auth_lockouts.c.key_hash == key_hash
                            )
                        ).first()
                        count = (int(row.failure_count) if row else 0) + 1
                        locked_until: float | None = None
                        if count >= 5:
                            stage = min((count - 5) // 5, 2)
                            locked_until = now + (60, 300, 900)[stage]
                            max_retry = max(max_retry, max(0, int(locked_until - now + 0.999)))
                        if row is None:
                            connection.execute(
                                auth_lockouts.insert().values(
                                    key_hash=key_hash,
                                    failure_count=count,
                                    locked_until=locked_until,
                                    updated_at=now,
                                )
                            )
                        else:
                            connection.execute(
                                update(auth_lockouts)
                                .where(auth_lockouts.c.key_hash == key_hash)
                                .values(
                                    failure_count=count,
                                    locked_until=locked_until,
                                    updated_at=now,
                                )
                            )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
            return max_retry
        with self._lock:
            for key in set(keys):
                count = self._failures.get(key, 0) + 1
                self._failures[key] = count
                if count >= 5:
                    stage = min((count - 5) // 5, 2)
                    self._locked_until[key] = now + (60, 300, 900)[stage]
            return max(
                (max(0, int(self._locked_until.get(key, 0) - now + 0.999)) for key in keys),
                default=0,
            )

    def reserve_rate_limit(self, keys: list[str], *, maximum: int, window_seconds: int) -> int:
        """Atomically count successful and failed sensitive actions per hashed key."""
        now = self._clock()
        if self._engine is None:
            return 0
        from sqlalchemy import select, update

        from chinescan.core.storage.sqlite import auth_lockouts, begin_immediate

        hashes = sorted({self._key_hash(key) for key in keys})
        if not hashes:
            return 0
        with self._engine.connect() as connection:
            begin_immediate(connection)
            try:
                rows = {
                    row.key_hash: row
                    for row in connection.execute(
                        select(auth_lockouts).where(auth_lockouts.c.key_hash.in_(hashes))
                    )
                }
                retry = 0
                for key_hash in hashes:
                    row = rows.get(key_hash)
                    if row is not None and row.updated_at > now - window_seconds:
                        count = int(row.failure_count)
                        if count >= maximum:
                            retry = max(retry, int(row.updated_at + window_seconds - now + 0.999))
                if retry:
                    connection.rollback()
                    return retry
                for key_hash in hashes:
                    row = rows.get(key_hash)
                    count = (
                        int(row.failure_count) + 1
                        if row is not None and row.updated_at > now - window_seconds
                        else 1
                    )
                    if row is None:
                        connection.execute(
                            auth_lockouts.insert().values(
                                key_hash=key_hash,
                                failure_count=count,
                                locked_until=None,
                                updated_at=now,
                            )
                        )
                    else:
                        connection.execute(
                            update(auth_lockouts)
                            .where(auth_lockouts.c.key_hash == key_hash)
                            .values(failure_count=count, locked_until=None, updated_at=now)
                        )
                connection.commit()
                return 0
            except Exception:
                connection.rollback()
                raise

    def succeed(self, keys: list[str]) -> None:
        if self._engine is not None:
            from chinescan.core.storage.sqlite import auth_lockouts

            hashes = [self._key_hash(k) for k in set(keys)]
            if not hashes:
                return
            with self._engine.begin() as connection:
                connection.execute(
                    auth_lockouts.delete().where(auth_lockouts.c.key_hash.in_(hashes))
                )
            return
        with self._lock:
            for key in set(keys):
                self._failures.pop(key, None)
                self._locked_until.pop(key, None)


def migrate_legacy_operator(path: Path) -> bool:
    """Move a legacy username to email only when it is already a valid email."""
    if not path.exists():
        return False
    data = _read(path)
    if "username" not in data:
        if data.get("schema_version") == 2:
            return False
        timestamped_credential_backup(path)
        data["schema_version"] = 2
        data.setdefault("auth_epoch", secrets.token_hex(16))
        _write_atomic(path, data)
        return True
    try:
        email = normalize_email(str(data["username"]))
    except CredentialError:
        data["legacy_username"] = data["username"]
        data["requires_email_recovery"] = True
    else:
        data["email"] = email
        data.pop("requires_email_recovery", None)
    data.pop("username", None)
    data["schema_version"] = 2
    data.setdefault("auth_epoch", secrets.token_hex(16))
    timestamped_credential_backup(path)
    _write_atomic(path, data)
    return True


def create_operator(path: Path, email: str, password: str) -> None:
    """Create one Argon2id operator record without overwriting an existing account."""
    normalized = normalize_email(email)
    _validate_password(normalized, password)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {
            "schema_version": 2,
            "email": normalized,
            "identity_id": str(uuid.uuid4()),
            "password_hash": PasswordHasher().hash(password),
            "auth_epoch": secrets.token_hex(16),
        },
        separators=(",", ":"),
    )
    try:
        with path.open("x", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
    except FileExistsError as exc:
        raise CredentialError(
            "An operator account already exists; refusing to replace it."
        ) from exc
    try:
        path.chmod(0o600)
    except OSError:
        pass


def operator_email(path: Path) -> str | None:
    data = _read(path)
    value = data.get("email")
    if not isinstance(value, str):
        return None
    try:
        return normalize_email(value)
    except CredentialError:
        return None


def operator_identity_summary(path: Path) -> tuple[str, bool]:
    """Return only a safe username label and whether an email field is present."""
    data = _read(path)
    username = data.get("username")
    if not isinstance(username, str) or "@" in username:
        username = "local-operator"
    username = " ".join(username.replace("\r", " ").replace("\n", " ").split())[:100]
    return username or "local-operator", "email" in data


def operator_auth_epoch(path: Path) -> str:
    data = _read(path)
    epoch = data.get("auth_epoch")
    if not isinstance(epoch, str) or len(epoch) < 16:
        return "legacy"
    return epoch


def operator_identity_id(path: Path) -> str | None:
    """Return the stable credential-account UUID when it has been initialized."""
    try:
        value = _read(path).get("identity_id")
        return str(uuid.UUID(value)) if isinstance(value, str) else None
    except (CredentialError, ValueError, TypeError, AttributeError):
        return None


def ensure_operator_identity_id(path: Path, identity_id: str) -> str:
    """Persist a stable identity reference without changing authentication secrets."""
    try:
        selected = str(uuid.UUID(identity_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise CredentialError("Local operator identity is invalid.") from exc
    with _CREDENTIAL_LOCK:
        data = _read(path)
        current = data.get("identity_id")
        if current is not None:
            try:
                normalized = str(uuid.UUID(current))
            except (ValueError, TypeError, AttributeError) as exc:
                raise CredentialError("Local operator identity is invalid.") from exc
            if normalized != current:
                raise CredentialError("Local operator identity is invalid.")
            return normalized
        data["identity_id"] = selected
        timestamped_credential_backup(path)
        _write_atomic(path, data)
        return selected


def verify_operator(path: Path, email: str, password: str) -> bool:
    try:
        data = _read(path)
    except CredentialError:
        _verify_dummy(password)
        return False
    stored_email = data.get("email")
    password_hash = data.get("password_hash")
    if not isinstance(stored_email, str) or not isinstance(password_hash, str):
        _verify_dummy(password)
        return False
    try:
        normalized = normalize_email(email)
        stored = normalize_email(stored_email)
        email_matches = secrets.compare_digest(stored.encode(), normalized.encode())
        if not email_matches:
            _verify_dummy(password)
            return False
        return PasswordHasher().verify(password_hash, password)
    except CredentialError:
        return False
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _verify_dummy(password: str) -> None:
    try:
        PasswordHasher().verify(_DUMMY_HASH, password[:128])
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def perform_dummy_verification(password: str = "") -> None:
    """Run an Argon2id verification for enumeration-resistant public responses."""
    _verify_dummy(password)


def _validate_password(email: str, password: str) -> None:
    if len(password) < 12 or len(password) > 128:
        raise CredentialError("Password must be between 12 and 128 characters.")
    if password.casefold() in _COMMON_PASSWORDS:
        raise CredentialError("Choose a less common password.")
    if password.casefold() == email.split("@", 1)[0].casefold():
        raise CredentialError("Password cannot equal the email local part.")


def operator_status(path: Path) -> str:
    if not path.exists():
        return "none"
    try:
        data = _read(path)
    except CredentialError:
        return "needs-migration"
    if data.get("schema_version") != 2:
        return "legacy"
    try:
        normalize_email(str(data.get("email", "")))
        if not isinstance(data.get("password_hash"), str):
            return "needs-migration"
    except CredentialError:
        return "needs-migration"
    return "active"


def issue_reset_token(path: Path, email: str) -> str:
    with _CREDENTIAL_LOCK:
        return _issue_reset_token(path, email)


def _issue_reset_token(path: Path, email: str) -> str:
    """Store a SHA-256 token digest and return the one-time token to the local CLI."""
    normalized = normalize_email(email)
    data = _read(path)
    stored = operator_email(path)
    if stored is None or not secrets.compare_digest(stored.encode(), normalized.encode()):
        raise CredentialError("No matching operator account.")
    now = int(time.time())
    last = data.get("reset_requested_at")
    if isinstance(last, int) and now - last < RESET_RATE_LIMIT_SECONDS:
        raise CredentialError("A reset was requested recently. Wait one minute and try again.")
    token = secrets.token_urlsafe(32)
    data["reset_token_hash"] = hashlib.sha256(token.encode("utf-8")).hexdigest()
    data["reset_token_expires_at"] = now + RESET_TOKEN_TTL_SECONDS
    data["reset_requested_at"] = now
    data.pop("reset_token_used_at", None)
    timestamped_credential_backup(path)
    _write_atomic(path, data)
    return token


def migrate_operator_email_for_reset(path: Path, email: str) -> str:
    with _CREDENTIAL_LOCK:
        return _migrate_operator_email_for_reset(path, email)


def _migrate_operator_email_for_reset(path: Path, email: str) -> str:
    """Replace a legacy identity and issue its reset token in one file update."""
    normalized = normalize_email(email)
    data = _read(path)
    now = int(time.time())
    last = data.get("reset_requested_at")
    if isinstance(last, int) and now - last < RESET_RATE_LIMIT_SECONDS:
        raise CredentialError("A reset was requested recently. Wait one minute and try again.")
    token = secrets.token_urlsafe(32)
    data["email"] = normalized
    data.pop("username", None)
    data.pop("legacy_username", None)
    data.pop("requires_email_recovery", None)
    data["auth_epoch"] = secrets.token_hex(16)
    data["reset_token_hash"] = hashlib.sha256(token.encode("utf-8")).hexdigest()
    data["reset_token_expires_at"] = now + RESET_TOKEN_TTL_SECONDS
    data["reset_requested_at"] = now
    data.pop("reset_token_used_at", None)
    timestamped_credential_backup(path)
    _write_atomic(path, data)
    return token


def reset_operator_password(path: Path, email: str, token: str, password: str) -> bool:
    with _CREDENTIAL_LOCK:
        return _reset_operator_password(path, email, token, password)


def _reset_operator_password(path: Path, email: str, token: str, password: str) -> bool:
    normalized = normalize_email(email)
    _validate_password(normalized, password)
    try:
        data = _read(path)
        stored_email = data.get("email")
        expected_hash = data.get("reset_token_hash")
        expiry = data.get("reset_token_expires_at")
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        valid = (
            isinstance(stored_email, str)
            and secrets.compare_digest(normalize_email(stored_email).encode(), normalized.encode())
            and isinstance(expected_hash, str)
            and hmac.compare_digest(expected_hash, token_hash)
            and isinstance(expiry, int)
            and int(time.time()) < expiry
        )
    except (CredentialError, TypeError):
        return False
    if not valid:
        return False
    timestamped_credential_backup(path)
    data["password_hash"] = PasswordHasher().hash(password)
    data["auth_epoch"] = secrets.token_hex(16)
    for key in ("reset_token_hash", "reset_token_expires_at"):
        data.pop(key, None)
    data["reset_token_used_at"] = int(time.time())
    _write_atomic(path, data)
    return True


def set_operator_password(path: Path, email: str, password: str) -> None:
    """Set the password through the local CLI and invalidate every prior session."""
    normalized = normalize_email(email)
    _validate_password(normalized, password)
    with _CREDENTIAL_LOCK:
        data = _read(path)
        stored = normalize_email(str(data.get("email", "")))
        if not secrets.compare_digest(stored.encode(), normalized.encode()):
            raise CredentialError("Local operator account is unavailable or invalid.")
        timestamped_credential_backup(path)
        data["schema_version"] = 2
        data["password_hash"] = PasswordHasher().hash(password)
        data["auth_epoch"] = secrets.token_hex(16)
        for key in ("reset_token_hash", "reset_token_expires_at"):
            data.pop(key, None)
        _write_atomic(path, data)


def timestamped_credential_backup(path: Path) -> Path:
    if not path.is_file():
        raise CredentialError("Operator credential file does not exist.")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.{stamp}.bak")
    counter = 1
    while backup.exists():
        backup = path.with_name(f"{path.name}.{stamp}.{counter}.bak")
        counter += 1
    descriptor, temporary_name = tempfile.mkstemp(prefix=".operator-backup-", dir=path.parent)
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        data = _read(path)
        email = data.get("email")
        if not isinstance(email, str):
            email = data.get("username", "")
        try:
            normalized = normalize_email(str(email))
            local, _, domain = normalized.partition("@")
            masked_email = f"{local[:1]}***@{domain}"
        except CredentialError:
            masked_email = "unavailable"
        data["_backup_metadata"] = {
            "id": uuid.uuid4().hex,
            "timestamp": datetime.now(UTC).isoformat(),
            "schema_version": data.get("schema_version", "legacy"),
            "email_masked": masked_email,
        }
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(data, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, backup)
    finally:
        temporary.unlink(missing_ok=True)
    try:
        backup.chmod(0o600)
    except OSError:
        pass
    return backup


@dataclass
class Session:
    email: str
    csrf_token: str
    expires_at: float
    auth_epoch: str
    user_id: str | None = None
    created_at: float = 0.0
    last_seen_at: float = 0.0


class SessionStore:
    """Opaque sessions persisted to SQLite when engine is provided."""

    AUTH_CACHE_SECONDS = 30.0
    LAST_SEEN_WRITE_INTERVAL_SECONDS = 60.0
    MAX_CACHED_SESSIONS = 4096

    def __init__(
        self,
        ttl_seconds: int = SESSION_ABSOLUTE_TTL_SECONDS,
        idle_ttl_seconds: int = SESSION_IDLE_TTL_SECONDS,
        *,
        clock: Any = time.time,
        engine: Any = None,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self.idle_ttl_seconds = idle_ttl_seconds
        self._clock = clock
        self._engine = engine
        self._sessions: dict[str, Session] = {}
        self._validated_cache: dict[str, tuple[Session, float]] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create(
        self, email: str, auth_epoch: str, user_id: str | None = None
    ) -> tuple[str, Session]:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        session = Session(
            email,
            secrets.token_urlsafe(32),
            now + self.ttl_seconds,
            auth_epoch,
            user_id=user_id,
            created_at=now,
            last_seen_at=now,
        )
        token_hash = self._key(token)
        with self._lock:
            self._validated_cache.pop(token_hash, None)
        if self._engine is not None and user_id is not None:
            from sqlalchemy import or_

            from chinescan.core.storage.sqlite import user_sessions

            with self._engine.connect() as connection:
                begin_immediate(connection)
                try:
                    connection.execute(
                        user_sessions.delete().where(
                            or_(
                                user_sessions.c.expires_at <= now,
                                user_sessions.c.last_seen_at + self.idle_ttl_seconds <= now,
                                user_sessions.c.revoked_at.is_not(None),
                            )
                        )
                    )
                    connection.execute(
                        user_sessions.insert().values(
                            id=str(uuid.uuid4()),
                            token_hash=token_hash,
                            user_id=user_id,
                            email_normalized=email,
                            csrf_token=session.csrf_token,
                            auth_epoch=auth_epoch,
                            created_at=now,
                            last_seen_at=now,
                            expires_at=session.expires_at,
                            revoked_at=None,
                        )
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
            with self._lock:
                self._remember_validated(token_hash, session, now)
            return token, session
        with self._lock:
            expired = [key for key, value in self._sessions.items() if value.expires_at <= now]
            for key in expired:
                del self._sessions[key]
            if len(self._sessions) >= 128:
                oldest = min(self._sessions, key=lambda key: self._sessions[key].expires_at)
                del self._sessions[oldest]
            self._sessions[token_hash] = session
        return token, session

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        key = self._key(token)
        now = self._clock()
        if self._engine is not None:
            with self._lock:
                cached = self._validated_cache.get(key)
                if cached is not None:
                    session, cached_until = cached
                    if (
                        cached_until > now
                        and session.expires_at > now
                        and session.last_seen_at + self.idle_ttl_seconds > now
                    ):
                        refreshed = replace(session, last_seen_at=now)
                        self._validated_cache[key] = (refreshed, cached_until)
                        return refreshed
                    self._validated_cache.pop(key, None)
            from sqlalchemy import select, update

            from chinescan.core.storage.sqlite import user_sessions

            with self._engine.connect() as connection:
                begin_immediate(connection)
                try:
                    row = connection.execute(
                        select(user_sessions).where(user_sessions.c.token_hash == key)
                    ).first()
                    if row is None:
                        connection.commit()
                        return None
                    if (
                        row.revoked_at is not None
                        or row.expires_at <= now
                        or row.last_seen_at + self.idle_ttl_seconds <= now
                    ):
                        connection.execute(
                            user_sessions.delete().where(user_sessions.c.token_hash == key)
                        )
                        connection.commit()
                        return None
                    should_write_last_seen = (
                        now - row.last_seen_at >= self.LAST_SEEN_WRITE_INTERVAL_SECONDS
                    )
                    if should_write_last_seen:
                        connection.execute(
                            update(user_sessions)
                            .where(user_sessions.c.token_hash == key)
                            .values(last_seen_at=now)
                        )
                    connection.commit()
                    session = Session(
                        email=row.email_normalized,
                        csrf_token=row.csrf_token,
                        expires_at=row.expires_at,
                        auth_epoch=row.auth_epoch,
                        user_id=row.user_id,
                        created_at=row.created_at,
                        last_seen_at=now,
                    )
                    with self._lock:
                        self._remember_validated(key, session, now)
                    return session
                except Exception:
                    connection.rollback()
                    raise
        with self._lock:
            memory_session = self._sessions.get(key)
            if memory_session and (
                memory_session.expires_at <= now
                or memory_session.last_seen_at + self.idle_ttl_seconds <= now
            ):
                del self._sessions[key]
                return None
            if memory_session:
                memory_session.last_seen_at = now
            return memory_session

    def _remember_validated(self, key: str, session: Session, now: float) -> None:
        """Keep the session cache bounded and no older than its configured window."""
        if len(self._validated_cache) >= self.MAX_CACHED_SESSIONS:
            expired = [
                cached_key
                for cached_key, (_cached_session, cached_until) in self._validated_cache.items()
                if cached_until <= now
            ]
            for cached_key in expired:
                self._validated_cache.pop(cached_key, None)
            if len(self._validated_cache) >= self.MAX_CACHED_SESSIONS:
                self._validated_cache.pop(next(iter(self._validated_cache)))
        self._validated_cache[key] = (
            replace(session),
            min(now + self.AUTH_CACHE_SECONDS, session.expires_at),
        )

    def rotate(
        self, old_token: str | None, email: str, auth_epoch: str, user_id: str | None = None
    ) -> tuple[str, Session]:
        self.revoke(old_token)
        return self.create(email, auth_epoch, user_id=user_id)

    def revoke(self, token: str | None) -> None:
        if not token:
            return
        key = self._key(token)
        with self._lock:
            self._validated_cache.pop(key, None)
        if self._engine is not None:
            from sqlalchemy import update

            from chinescan.core.storage.sqlite import user_sessions

            with self._engine.begin() as connection:
                connection.execute(
                    update(user_sessions)
                    .where(user_sessions.c.token_hash == key, user_sessions.c.revoked_at.is_(None))
                    .values(revoked_at=self._clock())
                )
        with self._lock:
            self._sessions.pop(key, None)

    def revoke_user_sessions(self, user_id: str) -> None:
        if self._engine is not None:
            from sqlalchemy import update

            from chinescan.core.storage.sqlite import user_sessions

            with self._engine.begin() as connection:
                connection.execute(
                    update(user_sessions)
                    .where(
                        user_sessions.c.user_id == user_id,
                        user_sessions.c.revoked_at.is_(None),
                    )
                    .values(revoked_at=self._clock())
                )
        with self._lock:
            for key, (session, _expires_at) in list(self._validated_cache.items()):
                if session.user_id == user_id:
                    self._validated_cache.pop(key, None)
            stale = [k for k, v in self._sessions.items() if v.user_id == user_id]
            for k in stale:
                del self._sessions[k]

    def revoke_all(self) -> None:
        if self._engine is not None:
            from sqlalchemy import update

            from chinescan.core.storage.sqlite import user_sessions

            with self._engine.begin() as connection:
                connection.execute(
                    update(user_sessions)
                    .where(user_sessions.c.revoked_at.is_(None))
                    .values(revoked_at=self._clock())
                )
        with self._lock:
            self._validated_cache.clear()
            self._sessions.clear()


def totp_code_at(secret: bytes, timestamp: int | float, *, step: int = 30, digits: int = 6) -> str:
    """Calculate an RFC 6238 code using HMAC-SHA1 and dynamic truncation."""
    counter = int(timestamp) // step
    digest = hmac.new(secret, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def generate_totp_secret() -> str:
    """Return a new 160-bit Base32 authenticator secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def generate_totp_code(secret: str, *, now: int | float | None = None) -> str:
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    decoded = base64.b32decode(padded, casefold=True)
    return totp_code_at(decoded, time.time() if now is None else now)


def _matching_totp_counter(
    secret: str, code: str, now: int | float, last_counter: int
) -> int | None:
    try:
        padded = secret + "=" * ((8 - len(secret) % 8) % 8)
        decoded = base64.b32decode(padded, casefold=True)
    except (ValueError, binascii.Error):
        return None
    current = int(now) // 30
    for counter in range(max(0, current - 1), current + 2):
        expected = totp_code_at(decoded, counter * 30)
        if counter > last_counter and hmac.compare_digest(expected, code):
            return counter
    return None


def start_totp_enrollment(path: Path, *, now: int | float | None = None) -> str:
    """Store a temporary secret for ten minutes; only the local CLI displays it."""
    timestamp = time.time() if now is None else now
    with _CREDENTIAL_LOCK:
        data = _read(path)
        if data.get("totp_enabled"):
            raise CredentialError("Authenticator verification is already enabled.")
        secret = generate_totp_secret()
        data["totp_pending_secret"] = secret
        data["totp_enrollment_expires_at"] = int(timestamp) + TOTP_ENROLLMENT_TTL_SECONDS
        data["totp_last_counter"] = -1
        data["totp_verify_failed_at"] = []
        _write_atomic(path, data)
        return secret


def _totp_rate_limited(data: dict[str, Any], now: int | float) -> tuple[list[int], bool]:
    raw = data.get("totp_verify_failed_at", [])
    failures = (
        [
            int(stamp)
            for stamp in raw
            if isinstance(stamp, (int, float)) and stamp > now - TOTP_VERIFICATION_WINDOW_SECONDS
        ]
        if isinstance(raw, list)
        else []
    )
    return failures, len(failures) >= TOTP_VERIFICATION_MAX_ATTEMPTS


def _verify_totp_in_data(
    data: dict[str, Any], code: str, now: int | float
) -> tuple[bool, int | None]:
    failures, limited = _totp_rate_limited(data, now)
    if limited:
        return False, None
    secret = data.get("totp_secret")
    if not isinstance(secret, str):
        return False, None
    last_counter = int(data.get("totp_last_counter", -1))
    matched = _matching_totp_counter(secret, code.strip(), now, last_counter)
    if matched is not None:
        data["totp_last_counter"] = matched
        data["totp_verify_failed_at"] = []
        return True, matched
    recovery = data.get("totp_recovery_code_hashes", [])
    matched_recovery_index: int | None = None
    if isinstance(recovery, list):
        for index, digest in enumerate(recovery):
            # Legacy unsalted SHA-256 values are rejected; re-enrollment creates
            # fresh Argon2 hashes. Never upgrade old values during verification.
            if not isinstance(digest, str) or not digest.startswith("$argon2id$"):
                continue
            try:
                valid_recovery_code: bool = _TOTP_RECOVERY_HASHER.verify(
                    digest, code.strip().upper()
                )
            except (InvalidHashError, VerificationError):
                valid_recovery_code = False
            if valid_recovery_code:
                matched_recovery_index = index
        if matched_recovery_index is not None:
            recovery.pop(matched_recovery_index)
            data["totp_recovery_code_hashes"] = recovery
            data["totp_verify_failed_at"] = []
            return True, None
    failures.append(int(now))
    data["totp_verify_failed_at"] = failures
    return False, None


def confirm_totp_enrollment(
    path: Path, code: str, *, now: int | float | None = None
) -> list[str] | None:
    """Enable authenticator verification after a live code and return recovery codes once."""
    timestamp = time.time() if now is None else now
    with _CREDENTIAL_LOCK:
        data = _read(path)
        secret = data.get("totp_pending_secret")
        expires = data.get("totp_enrollment_expires_at")
        if data.get("totp_enabled") or not isinstance(secret, str) or not isinstance(expires, int):
            return None
        if int(timestamp) >= expires:
            data.pop("totp_pending_secret", None)
            data.pop("totp_enrollment_expires_at", None)
            _write_atomic(path, data)
            return None
        failures, limited = _totp_rate_limited(data, timestamp)
        if limited:
            return None
        matched = _matching_totp_counter(secret, code.strip(), timestamp, -1)
        if matched is None:
            failures.append(int(timestamp))
            data["totp_verify_failed_at"] = failures
            _write_atomic(path, data)
            return None
        recovery_codes = [secrets.token_hex(5).upper() for _ in range(TOTP_RECOVERY_CODE_COUNT)]
        data["totp_enabled"] = True
        data["totp_secret"] = secret
        data["totp_last_counter"] = matched
        data["totp_recovery_code_hashes"] = [
            _TOTP_RECOVERY_HASHER.hash(value) for value in recovery_codes
        ]
        data["totp_verify_failed_at"] = []
        data.pop("totp_pending_secret", None)
        data.pop("totp_enrollment_expires_at", None)
        _write_atomic(path, data)
        return recovery_codes


def verify_operator_totp(path: Path, code: str, *, now: int | float | None = None) -> bool:
    timestamp = time.time() if now is None else now
    with _CREDENTIAL_LOCK:
        try:
            data = _read(path)
        except CredentialError:
            return False
        if not data.get("totp_enabled"):
            return False
        valid, _counter = _verify_totp_in_data(data, code, timestamp)
        _write_atomic(path, data)
        return valid


def operator_totp_enabled(path: Path) -> bool:
    try:
        return _read(path).get("totp_enabled") is True
    except CredentialError:
        return False


def disable_operator_totp(path: Path, code: str, *, now: int | float | None = None) -> bool:
    timestamp = time.time() if now is None else now
    with _CREDENTIAL_LOCK:
        try:
            data = _read(path)
        except CredentialError:
            return False
        if not data.get("totp_enabled"):
            return False
        valid, _counter = _verify_totp_in_data(data, code, timestamp)
        if not valid:
            _write_atomic(path, data)
            return False
        for key in (
            "totp_enabled",
            "totp_secret",
            "totp_last_counter",
            "totp_recovery_code_hashes",
            "totp_verify_failed_at",
        ):
            data.pop(key, None)
        _write_atomic(path, data)
        return True
