from fastapi.testclient import TestClient

from bankshield.authentication import MultiTenantAuthenticator
from bankshield.event_ingestion import InMemoryEventStore
from bankshield.main import app, create_app

client = TestClient(app)


def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["application"] == "BankShield AI"


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_valid_transaction_request():
    response = client.post(
        "/api/v1/transactions/validate",
        json={
            "transaction_id": "TXN_1001",
            "amount": "250.50",
            "currency": "OMR",
            "description": "Test transaction",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "accepted_for_validation"


def test_negative_amount_rejected():
    response = client.post(
        "/api/v1/transactions/validate",
        json={
            "transaction_id": "TXN_1002",
            "amount": "-100.00",
            "currency": "OMR",
        },
    )

    assert response.status_code == 422


def test_unexpected_field_rejected():
    response = client.post(
        "/api/v1/transactions/validate",
        json={
            "transaction_id": "TXN_1003",
            "amount": "100.00",
            "currency": "OMR",
            "admin": True,
        },
    )

    assert response.status_code == 422


def create_test_client():
    authenticator = MultiTenantAuthenticator()
    event_store = InMemoryEventStore()

    bank_one_key = authenticator.generate_api_key()
    bank_two_key = authenticator.generate_api_key()

    authenticator.register_source(
        tenant_id="bank-test-01",
        source_id="firewall-01",
        api_key=bank_one_key,
    )

    authenticator.register_source(
        tenant_id="bank-test-02",
        source_id="firewall-01",
        api_key=bank_two_key,
    )

    test_app = create_app(
        authenticator=authenticator,
        event_store=event_store,
    )

    return TestClient(test_app), bank_one_key, bank_two_key, event_store, authenticator


def sample_security_event(source_id="firewall-01"):
    return {
        "event_id": "EVT_1001",
        "schema_version": "1.0",
        "event_type": "FIREWALL_BREACH_SUSPECTED",
        "source_id": source_id,
        "observed_at": "2027-01-01T10:00:00Z",
        "received_at": "2027-01-01T10:01:00Z",
        "severity": "high",
        "description": "Synthetic firewall security event",
        "source_asset": "firewall-test-01",
        "target_asset": "server-test-01",
        "correlation_id": "CORR_1001",
        "evidence_refs": ["EVIDENCE_1001"],
        "attributes": {"environment": "synthetic"},
    }


def test_security_event_without_api_key_rejected():
    client, _, _, _, _ = create_test_client()

    response = client.post(
        "/api/v1/security/events",
        json=sample_security_event(),
    )

    assert response.status_code == 401


def test_security_event_with_invalid_api_key_rejected():
    client, _, _, _, _ = create_test_client()

    response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": "invalid-test-api-key"},
        json=sample_security_event(),
    )

    assert response.status_code == 401


def test_authenticated_source_can_submit_security_event():
    client, bank_one_key, _, _, _ = create_test_client()

    response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_one_key},
        json=sample_security_event(),
    )

    assert response.status_code == 202
    assert response.json()["status"] == "accepted"
    assert response.json()["event_id"] == "EVT_1001"


def test_source_cannot_submit_event_for_another_source():
    client, bank_one_key, _, _, _ = create_test_client()

    event = sample_security_event(source_id="siem-01")

    response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_one_key},
        json=event,
    )

    assert response.status_code == 403
    assert response.json()["detail"] == (
        "Event source does not match authenticated source"
    )


def test_duplicate_security_event_is_idempotent():
    client, bank_one_key, _, _, _ = create_test_client()

    headers = {"X-API-Key": bank_one_key}
    event = sample_security_event()

    first_response = client.post(
        "/api/v1/security/events",
        headers=headers,
        json=event,
    )

    second_response = client.post(
        "/api/v1/security/events",
        headers=headers,
        json=event,
    )

    assert first_response.status_code == 202
    assert first_response.json()["status"] == "accepted"

    assert second_response.status_code == 202
    assert second_response.json()["status"] == "duplicate"


def test_reused_event_id_with_different_data_returns_conflict():
    client, bank_one_key, _, _, _ = create_test_client()

    headers = {"X-API-Key": bank_one_key}
    first_event = sample_security_event()
    second_event = sample_security_event()
    second_event["description"] = "Different synthetic security event"

    first_response = client.post(
        "/api/v1/security/events",
        headers=headers,
        json=first_event,
    )

    second_response = client.post(
        "/api/v1/security/events",
        headers=headers,
        json=second_event,
    )

    assert first_response.status_code == 202
    assert second_response.status_code == 409
    assert second_response.json()["detail"] == "Event ID conflict"


def test_different_tenants_can_use_same_event_id():
    client, bank_one_key, bank_two_key, event_store, _ = create_test_client()

    event = sample_security_event()

    bank_one_response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_one_key},
        json=event,
    )

    bank_two_response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_two_key},
        json=event,
    )

    assert bank_one_response.status_code == 202
    assert bank_two_response.status_code == 202
    assert bank_one_response.json()["status"] == "accepted"
    assert bank_two_response.json()["status"] == "accepted"
    assert event_store.count("bank-test-01") == 1
    assert event_store.count("bank-test-02") == 1


def test_default_app_rejects_security_event_without_registered_credentials():
    response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": "synthetic-unregistered-api-key-123456"},
        json=sample_security_event(),
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid API credentials"


def test_authenticated_source_can_retrieve_security_events():
    client, bank_one_key, _, _, _ = create_test_client()

    headers = {"X-API-Key": bank_one_key}

    ingest_response = client.post(
        "/api/v1/security/events",
        headers=headers,
        json=sample_security_event(),
    )

    assert ingest_response.status_code == 202

    response = client.get(
        "/api/v1/security/events",
        headers=headers,
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total"] == 1
    assert data["limit"] == 100
    assert data["offset"] == 0
    assert len(data["events"]) == 1
    assert data["events"][0]["event_id"] == "EVT_1001"
    assert data["events"][0]["source_id"] == "firewall-01"


def test_security_event_retrieval_is_tenant_isolated():
    client, bank_one_key, bank_two_key, _, _ = create_test_client()

    bank_two_response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_two_key},
        json=sample_security_event(),
    )

    assert bank_two_response.status_code == 202

    bank_one_response = client.get(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_one_key},
    )

    assert bank_one_response.status_code == 200
    assert bank_one_response.json()["total"] == 0
    assert bank_one_response.json()["events"] == []


def test_security_event_retrieval_is_source_isolated():
    client, bank_one_key, _, _, authenticator = create_test_client()

    second_source_key = "synthetic-second-source-key-123456"

    authenticator.register_source(
        api_key=second_source_key,
        tenant_id="bank-test-01",
        source_id="server-02",
    )

    event = sample_security_event(source_id="firewall-01")

    ingest_response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_one_key},
        json=event,
    )

    assert ingest_response.status_code == 202

    second_source_response = client.get(
        "/api/v1/security/events",
        headers={"X-API-Key": second_source_key},
    )

    assert second_source_response.status_code == 200
    assert second_source_response.json()["total"] == 0
    assert second_source_response.json()["events"] == []


def test_security_event_retrieval_without_api_key_rejected():
    client, _, _, _, _ = create_test_client()

    response = client.get("/api/v1/security/events")

    assert response.status_code == 401


def test_security_event_retrieval_with_invalid_api_key_rejected():
    client, _, _, _, _ = create_test_client()

    response = client.get(
        "/api/v1/security/events",
        headers={"X-API-Key": "invalid-test-api-key"},
    )

    assert response.status_code == 401


def test_retrieval_query_parameters_cannot_override_authenticated_identity():
    client, bank_one_key, bank_two_key, _, _ = create_test_client()

    bank_one_event = sample_security_event()
    bank_one_event["description"] = "Bank one synthetic event"

    bank_two_event = sample_security_event()
    bank_two_event["description"] = "Bank two synthetic event"

    bank_one_response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_one_key},
        json=bank_one_event,
    )

    bank_two_response = client.post(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_two_key},
        json=bank_two_event,
    )

    assert bank_one_response.status_code == 202
    assert bank_two_response.status_code == 202

    response = client.get(
        "/api/v1/security/events",
        headers={"X-API-Key": bank_one_key},
        params={
            "tenant_id": "bank-test-02",
            "source_id": "server-02",
        },
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["events"][0]["description"] == "Bank one synthetic event"
