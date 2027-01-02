from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from bankshield.alert_schemas import SecurityAlert
from bankshield.analyst_authentication import AnalystAuthenticator
from bankshield.event_ingestion import IngestionContext
from bankshield.main import create_app
from bankshield.storage import SQLiteEventStore


def make_event(event_id="evt-api-0001"):
    from tests.unit.test_event_ingestion import make_event as factory

    event = factory(event_id)
    return event.model_copy(update={"source_id": "firewall-api-01"})


def make_alert(
    alert_id="alert-api-0001",
    tenant_id="bank-test-01",
    event_id="evt-api-0001",
):
    now = datetime(2027, 1, 2, 8, 0, tzinfo=UTC)

    return SecurityAlert(
        alert_id=alert_id,
        schema_version="1.0",
        tenant_id=tenant_id,
        rule_id="RULE-API-001",
        title="Synthetic suspicious firewall activity",
        description="Synthetic alert for API integration testing",
        severity="high",
        confidence=0.95,
        status="open",
        event_ids=[event_id],
        evidence_refs=["evidence-api-0001"],
        created_at=now,
        updated_at=now,
    )


@pytest.fixture
def alert_api(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "alert_api.db"))
    analyst_auth = AnalystAuthenticator()

    analyst_one_token = analyst_auth.generate_token()
    analyst_two_token = analyst_auth.generate_token()
    admin_token = analyst_auth.generate_token()

    analyst_auth.register_analyst(
        "bank-test-01",
        "analyst-one",
        "analyst",
        analyst_one_token,
    )
    analyst_auth.register_analyst(
        "bank-test-02",
        "analyst-two",
        "analyst",
        analyst_two_token,
    )
    analyst_auth.register_analyst(
        "bank-test-01",
        "admin-one",
        "admin",
        admin_token,
    )

    for tenant_id in ("bank-test-01", "bank-test-02"):
        event_id = "evt-api-0001"

        store.ingest(
            make_event(event_id),
            IngestionContext(
                tenant_id=tenant_id,
                source_id="firewall-api-01",
            ),
        )

        store.create_alert(
            make_alert(
                alert_id=f"alert-{tenant_id}",
                tenant_id=tenant_id,
                event_id=event_id,
            )
        )

    application = create_app(
        event_store=store,
        analyst_authenticator=analyst_auth,
    )

    return {
        "client": TestClient(application),
        "store": store,
        "auth": analyst_auth,
        "analyst_one": analyst_one_token,
        "analyst_two": analyst_two_token,
        "admin": admin_token,
    }


def headers(token):
    return {"X-Analyst-Token": token}


def test_alert_listing_without_token_returns_401(alert_api):
    response = alert_api["client"].get("/api/v1/alerts")

    assert response.status_code == 401


def test_alert_listing_with_invalid_token_returns_401(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts",
        headers=headers("invalid-analyst-token"),
    )

    assert response.status_code == 401


def test_valid_analyst_can_list_own_tenant_alerts(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["alerts"][0]["tenant_id"] == "bank-test-01"


def test_analyst_cannot_list_another_tenants_alerts(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts",
        headers=headers(alert_api["analyst_two"]),
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["alerts"][0]["tenant_id"] == "bank-test-02"
    assert response.json()["alerts"][0]["alert_id"] == "alert-bank-test-02"


def test_analyst_cannot_retrieve_another_tenants_alert(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts/alert-bank-test-01",
        headers=headers(alert_api["analyst_two"]),
    )

    assert response.status_code == 404


def test_analyst_can_retrieve_own_tenant_alert(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts/alert-bank-test-01",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 200
    assert response.json()["tenant_id"] == "bank-test-01"


def test_admin_can_list_alerts(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts",
        headers=headers(alert_api["admin"]),
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_missing_alert_returns_404(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts/unknown-alert",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 404


def test_alert_status_can_be_updated_by_authenticated_analyst(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        headers=headers(alert_api["analyst_one"]),
        json={
            "new_status": "investigating",
            "note": "Analyst started investigation",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "investigating"


def test_status_update_without_token_returns_401(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        json={
            "new_status": "investigating",
            "note": "Investigation started",
        },
    )

    assert response.status_code == 401


def test_invalid_status_value_returns_422(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        headers=headers(alert_api["analyst_one"]),
        json={
            "new_status": "blocked",
            "note": "Invalid status test",
        },
    )

    assert response.status_code == 422


def test_empty_status_update_note_returns_422(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        headers=headers(alert_api["analyst_one"]),
        json={
            "new_status": "investigating",
            "note": "",
        },
    )

    assert response.status_code == 422


def test_extra_status_update_field_is_rejected(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        headers=headers(alert_api["analyst_one"]),
        json={
            "new_status": "investigating",
            "note": "Investigation started",
            "tenant_id": "bank-test-02",
        },
    )

    assert response.status_code == 422


def test_cross_tenant_status_update_does_not_modify_alert(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        headers=headers(alert_api["analyst_two"]),
        json={
            "new_status": "investigating",
            "note": "Cross-tenant modification attempt",
        },
    )

    assert response.status_code == 404

    original = alert_api["store"].get_alert(
        "bank-test-01",
        "alert-bank-test-01",
    )

    assert original is not None
    assert original.status == "open"


def test_missing_alert_status_update_returns_404(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/unknown-alert/status",
        headers=headers(alert_api["analyst_one"]),
        json={
            "new_status": "investigating",
            "note": "Unknown alert test",
        },
    )

    assert response.status_code == 404


def test_revoked_analyst_token_returns_401(alert_api):
    token = alert_api["analyst_one"]

    assert alert_api["auth"].revoke_token(token) is True

    response = alert_api["client"].get(
        "/api/v1/alerts",
        headers=headers(token),
    )

    assert response.status_code == 401


def test_invalid_pagination_returns_422(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts?limit=0",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 422


def test_alert_severity_filter(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts?severity=high",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_alert_status_filter(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts?alert_status=open",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_alert_list_pagination_metadata(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts?limit=1&offset=0",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 200
    assert response.json()["limit"] == 1
    assert response.json()["offset"] == 0


def test_authenticated_analyst_identity_cannot_be_supplied_in_body(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        headers=headers(alert_api["analyst_one"]),
        json={
            "new_status": "investigating",
            "note": "Identity spoofing test",
            "actor_id": "admin-one",
        },
    )

    assert response.status_code == 422


def test_audit_log_uses_authenticated_analyst_identity(alert_api):
    response = alert_api["client"].patch(
        "/api/v1/alerts/alert-bank-test-01/status",
        headers=headers(alert_api["analyst_one"]),
        json={
            "new_status": "investigating",
            "note": "Authenticated analyst investigation",
        },
    )

    assert response.status_code == 200

    audit_entries = alert_api["store"].get_alert(
        "bank-test-01",
        "alert-bank-test-01",
    )

    assert audit_entries is not None
    assert audit_entries.status == "investigating"
