import hashlib
import hmac
import secrets
from dataclasses import dataclass
from threading import RLock


@dataclass(frozen=True, slots=True)
class AuthenticatedSource:
    """Trusted identity resolved by the authentication service."""

    tenant_id: str
    source_id: str


@dataclass(frozen=True, slots=True)
class SourceCredential:
    """Hashed credential associated with one authorised source."""

    tenant_id: str
    source_id: str
    api_key_hash: str


class AuthenticationError(Exception):
    """Raised when source authentication fails."""


class MultiTenantAuthenticator:
    """Development-only multi-tenant API-key authenticator."""

    MAX_ID_LENGTH = 128
    MIN_API_KEY_LENGTH = 32

    def __init__(self) -> None:
        self._credentials: dict[str, SourceCredential] = {}
        self._lock = RLock()

    @staticmethod
    def generate_api_key() -> str:
        """Generate a cryptographically secure API key."""
        return secrets.token_urlsafe(32)

    @staticmethod
    def _hash_api_key(api_key: str) -> str:
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    def register_source(
        self,
        tenant_id: str,
        source_id: str,
        api_key: str,
    ) -> None:
        if (
            not isinstance(tenant_id, str)
            or not tenant_id
            or tenant_id != tenant_id.strip()
            or len(tenant_id) > self.MAX_ID_LENGTH
        ):
            raise ValueError("Invalid tenant ID")

        if (
            not isinstance(source_id, str)
            or not source_id
            or source_id != source_id.strip()
            or len(source_id) > self.MAX_ID_LENGTH
        ):
            raise ValueError("Invalid source ID")

        if not isinstance(api_key, str) or len(api_key) < self.MIN_API_KEY_LENGTH:
            raise ValueError("API key must contain at least 32 characters")

        key_hash = self._hash_api_key(api_key)

        with self._lock:
            if any(
                credential.tenant_id == tenant_id and credential.source_id == source_id
                for credential in self._credentials.values()
            ):
                raise ValueError("Source is already registered")

            if key_hash in self._credentials:
                raise ValueError("API key is already registered")

            self._credentials[key_hash] = SourceCredential(
                tenant_id=tenant_id,
                source_id=source_id,
                api_key_hash=key_hash,
            )

    def authenticate(self, api_key: str) -> AuthenticatedSource:
        if not isinstance(api_key, str) or not api_key:
            raise AuthenticationError("Invalid API credentials")

        supplied_hash = self._hash_api_key(api_key)

        with self._lock:
            for stored_hash, credential in self._credentials.items():
                if hmac.compare_digest(supplied_hash, stored_hash):
                    return AuthenticatedSource(
                        tenant_id=credential.tenant_id,
                        source_id=credential.source_id,
                    )

        raise AuthenticationError("Invalid API credentials")
