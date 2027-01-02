import hashlib
import hmac
import secrets
from dataclasses import dataclass
from threading import RLock
from typing import Literal

AnalystRole = Literal["analyst", "admin"]


@dataclass(frozen=True, slots=True)
class AuthenticatedAnalyst:
    """Trusted analyst identity resolved by authentication."""

    tenant_id: str
    analyst_id: str
    role: AnalystRole


@dataclass(frozen=True, slots=True)
class AnalystCredential:
    """Hashed credential associated with one authorised analyst."""

    tenant_id: str
    analyst_id: str
    role: AnalystRole
    token_hash: str


class AnalystAuthenticationError(Exception):
    """Raised when analyst authentication fails."""


class AnalystAuthenticator:
    """Development-only, in-memory analyst token authenticator."""

    MAX_ID_LENGTH = 128
    MIN_TOKEN_LENGTH = 32
    VALID_ROLES = ("analyst", "admin")

    def __init__(self) -> None:
        self._credentials: dict[str, AnalystCredential] = {}
        self._lock = RLock()

    @staticmethod
    def generate_token() -> str:
        """Generate a cryptographically secure analyst token."""
        return secrets.token_urlsafe(32)

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def register_analyst(
        self,
        tenant_id: str,
        analyst_id: str,
        role: AnalystRole,
        token: str,
    ) -> None:
        """Register an analyst without storing the plaintext token."""

        for field_name, value in (
            ("tenant_id", tenant_id),
            ("analyst_id", analyst_id),
        ):
            if (
                not isinstance(value, str)
                or not value
                or value != value.strip()
                or len(value) > self.MAX_ID_LENGTH
            ):
                raise ValueError(f"Invalid {field_name}")

        if role not in self.VALID_ROLES:
            raise ValueError("Invalid analyst role")

        if not isinstance(token, str) or len(token) < self.MIN_TOKEN_LENGTH:
            raise ValueError("Invalid analyst token")

        token_hash = self._hash_token(token)

        with self._lock:
            if token_hash in self._credentials:
                raise ValueError("Analyst token is already registered")

            if any(
                credential.tenant_id == tenant_id
                and credential.analyst_id == analyst_id
                for credential in self._credentials.values()
            ):
                raise ValueError("Analyst is already registered")

            self._credentials[token_hash] = AnalystCredential(
                tenant_id=tenant_id,
                analyst_id=analyst_id,
                role=role,
                token_hash=token_hash,
            )

    def authenticate(self, token: str) -> AuthenticatedAnalyst:
        """Authenticate a token and return its trusted analyst identity."""

        if not isinstance(token, str) or not token:
            raise AnalystAuthenticationError("Invalid analyst credentials")

        supplied_hash = self._hash_token(token)

        with self._lock:
            matched_credential = None

            for stored_hash, credential in self._credentials.items():
                if hmac.compare_digest(supplied_hash, stored_hash):
                    matched_credential = credential
                    break

        if matched_credential is None:
            raise AnalystAuthenticationError("Invalid analyst credentials")

        return AuthenticatedAnalyst(
            tenant_id=matched_credential.tenant_id,
            analyst_id=matched_credential.analyst_id,
            role=matched_credential.role,
        )

    def revoke_token(self, token: str) -> bool:
        """Revoke an analyst token. Return False if it is not registered."""

        if not isinstance(token, str) or not token:
            return False

        supplied_hash = self._hash_token(token)

        with self._lock:
            for stored_hash in list(self._credentials):
                if hmac.compare_digest(supplied_hash, stored_hash):
                    del self._credentials[stored_hash]
                    return True

        return False


@dataclass(frozen=True, slots=True)
class AdminCredential:
    """Salted password hash for a development administrator account."""

    tenant_id: str
    username: str
    salt: bytes
    password_hash: bytes


class AdminAuthenticator:
    """Development-only administrator password authentication."""

    ITERATIONS = 600_000

    def __init__(self) -> None:
        self._credentials: dict[str, AdminCredential] = {}
        self._lock = RLock()

    @classmethod
    def _hash_password(cls, password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            cls.ITERATIONS,
        )

    def register_admin(
        self,
        tenant_id: str,
        username: str,
        password: str,
    ) -> None:
        """Register an administrator using a salted password hash."""

        if (
            not isinstance(tenant_id, str)
            or not tenant_id
            or tenant_id != tenant_id.strip()
            or len(tenant_id) > 128
        ):
            raise ValueError("Invalid tenant ID")

        if (
            not isinstance(username, str)
            or not username
            or username != username.strip()
            or len(username) > 128
        ):
            raise ValueError("Invalid administrator username")

        if not isinstance(password, str) or len(password) < 12:
            raise ValueError("Administrator password is too short")

        salt = secrets.token_bytes(16)
        password_hash = self._hash_password(password, salt)

        with self._lock:
            if username in self._credentials:
                raise ValueError("Administrator already registered")

            self._credentials[username] = AdminCredential(
                tenant_id=tenant_id,
                username=username,
                salt=salt,
                password_hash=password_hash,
            )

    def authenticate(
        self,
        username: str,
        password: str,
    ) -> AuthenticatedAnalyst:
        """Authenticate an administrator and return trusted identity."""

        if not isinstance(username, str) or not isinstance(password, str):
            raise AnalystAuthenticationError("Invalid administrator credentials")

        with self._lock:
            credential = self._credentials.get(username)

        if credential is None:
            raise AnalystAuthenticationError("Invalid administrator credentials")

        supplied_hash = self._hash_password(password, credential.salt)

        if not hmac.compare_digest(supplied_hash, credential.password_hash):
            raise AnalystAuthenticationError("Invalid administrator credentials")

        return AuthenticatedAnalyst(
            tenant_id=credential.tenant_id,
            analyst_id=credential.username,
            role="admin",
        )
