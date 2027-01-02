import pytest

from bankshield.analyst_authentication import (
    AnalystAuthenticationError,
    AnalystAuthenticator,
)


def test_generate_token_returns_secure_unique_tokens():
    first_token = AnalystAuthenticator.generate_token()
    second_token = AnalystAuthenticator.generate_token()

    assert isinstance(first_token, str)
    assert len(first_token) >= 32
    assert first_token != second_token


def test_register_and_authenticate_analyst():
    authenticator = AnalystAuthenticator()
    token = authenticator.generate_token()

    authenticator.register_analyst(
        tenant_id="bank-one",
        analyst_id="analyst-001",
        role="analyst",
        token=token,
    )

    identity = authenticator.authenticate(token)

    assert identity.tenant_id == "bank-one"
    assert identity.analyst_id == "analyst-001"
    assert identity.role == "analyst"


def test_admin_role_is_preserved():
    authenticator = AnalystAuthenticator()
    token = authenticator.generate_token()

    authenticator.register_analyst("bank-one", "admin-001", "admin", token)

    identity = authenticator.authenticate(token)

    assert identity.role == "admin"


def test_different_tenants_have_independent_analysts():
    authenticator = AnalystAuthenticator()
    first_token = authenticator.generate_token()
    second_token = authenticator.generate_token()

    authenticator.register_analyst("bank-one", "analyst-001", "analyst", first_token)
    authenticator.register_analyst("bank-two", "analyst-001", "analyst", second_token)

    assert authenticator.authenticate(first_token).tenant_id == "bank-one"
    assert authenticator.authenticate(second_token).tenant_id == "bank-two"


def test_duplicate_analyst_registration_is_rejected():
    authenticator = AnalystAuthenticator()
    token = authenticator.generate_token()

    authenticator.register_analyst("bank-one", "analyst-001", "analyst", token)

    with pytest.raises(ValueError):
        authenticator.register_analyst(
            "bank-one",
            "analyst-001",
            "admin",
            authenticator.generate_token(),
        )


def test_duplicate_token_registration_is_rejected():
    authenticator = AnalystAuthenticator()
    token = authenticator.generate_token()

    authenticator.register_analyst("bank-one", "analyst-001", "analyst", token)

    with pytest.raises(ValueError):
        authenticator.register_analyst("bank-two", "analyst-002", "analyst", token)


@pytest.mark.parametrize(
    ("tenant_id", "analyst_id", "role", "token"),
    [
        ("", "analyst-001", "analyst", "a" * 32),
        ("bank-one", "", "analyst", "a" * 32),
        ("bank-one", "analyst-001", "invalid", "a" * 32),
        ("bank-one", "analyst-001", "analyst", "short"),
        (" bank-one", "analyst-001", "analyst", "a" * 32),
    ],
)
def test_invalid_registration_data_is_rejected(tenant_id, analyst_id, role, token):
    authenticator = AnalystAuthenticator()

    with pytest.raises(ValueError):
        authenticator.register_analyst(tenant_id, analyst_id, role, token)


def test_invalid_token_is_rejected():
    authenticator = AnalystAuthenticator()

    with pytest.raises(AnalystAuthenticationError):
        authenticator.authenticate("invalid-token")


def test_plaintext_token_is_not_stored():
    authenticator = AnalystAuthenticator()
    token = authenticator.generate_token()

    authenticator.register_analyst("bank-one", "analyst-001", "analyst", token)

    assert token not in authenticator._credentials
    assert len(authenticator._credentials) == 1


def test_token_revocation_prevents_authentication():
    authenticator = AnalystAuthenticator()
    token = authenticator.generate_token()

    authenticator.register_analyst("bank-one", "analyst-001", "analyst", token)

    assert authenticator.revoke_token(token) is True

    with pytest.raises(AnalystAuthenticationError):
        authenticator.authenticate(token)


def test_revoking_unknown_token_returns_false():
    authenticator = AnalystAuthenticator()

    assert authenticator.revoke_token("unknown-token") is False
