import pytest

from bankshield.authentication import (
    AuthenticationError,
    MultiTenantAuthenticator,
)


def create_authenticator() -> MultiTenantAuthenticator:
    authenticator = MultiTenantAuthenticator()

    authenticator.register_source(
        tenant_id="bank-test-01",
        source_id="firewall-01",
        api_key="bank01-firewall01-test-key-123456",
    )

    authenticator.register_source(
        tenant_id="bank-test-01",
        source_id="siem-01",
        api_key="bank01-siem01-test-key-123456789",
    )

    authenticator.register_source(
        tenant_id="bank-test-02",
        source_id="firewall-01",
        api_key="bank02-firewall01-test-key-123456",
    )

    authenticator.register_source(
        tenant_id="bank-test-02",
        source_id="siem-01",
        api_key="bank02-siem01-test-key-123456789",
    )

    return authenticator


def test_bank_one_firewall_authenticates():
    authenticator = create_authenticator()

    identity = authenticator.authenticate("bank01-firewall01-test-key-123456")

    assert identity.tenant_id == "bank-test-01"
    assert identity.source_id == "firewall-01"


def test_bank_two_firewall_authenticates_independently():
    authenticator = create_authenticator()

    identity = authenticator.authenticate("bank02-firewall01-test-key-123456")

    assert identity.tenant_id == "bank-test-02"
    assert identity.source_id == "firewall-01"


def test_multiple_sources_can_belong_to_same_bank():
    authenticator = create_authenticator()

    firewall = authenticator.authenticate("bank01-firewall01-test-key-123456")
    siem = authenticator.authenticate("bank01-siem01-test-key-123456789")

    assert firewall.tenant_id == siem.tenant_id
    assert firewall.source_id != siem.source_id


def test_invalid_api_key_is_rejected():
    authenticator = create_authenticator()

    with pytest.raises(AuthenticationError):
        authenticator.authenticate("invalid-test-key")


def test_empty_api_key_is_rejected():
    authenticator = create_authenticator()

    with pytest.raises(AuthenticationError):
        authenticator.authenticate("")


def test_duplicate_source_registration_is_rejected():
    authenticator = create_authenticator()

    with pytest.raises(ValueError, match="already registered"):
        authenticator.register_source(
            tenant_id="bank-test-01",
            source_id="firewall-01",
            api_key="another-bank01-firewall-key-123456",
        )


def test_duplicate_api_key_registration_is_rejected():
    authenticator = create_authenticator()

    with pytest.raises(ValueError, match="already registered"):
        authenticator.register_source(
            tenant_id="bank-test-03",
            source_id="firewall-02",
            api_key="bank01-firewall01-test-key-123456",
        )


def test_short_api_key_is_rejected():
    authenticator = MultiTenantAuthenticator()

    with pytest.raises(ValueError, match="at least 32"):
        authenticator.register_source(
            tenant_id="bank-test-01",
            source_id="firewall-02",
            api_key="short-key",
        )


def test_plaintext_api_keys_are_not_stored():
    authenticator = create_authenticator()

    plaintext_keys = {
        "bank01-firewall01-test-key-123456",
        "bank01-siem01-test-key-123456789",
        "bank02-firewall01-test-key-123456",
        "bank02-siem01-test-key-123456789",
    }

    for credential in authenticator._credentials.values():
        assert credential.api_key_hash not in plaintext_keys
        assert len(credential.api_key_hash) == 64


def test_generate_api_key_is_secure_and_unique():
    authenticator = MultiTenantAuthenticator()

    key_one = authenticator.generate_api_key()
    key_two = authenticator.generate_api_key()

    assert len(key_one) >= 32
    assert len(key_two) >= 32
    assert key_one != key_two
