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
