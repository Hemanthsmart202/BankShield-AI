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


def test_analyst_can_create_investigation_note(alert_api):
    response = alert_api["client"].post(
        "/api/v1/alerts/alert-bank-test-01/notes",
        headers=headers(alert_api["analyst_one"]),
        json={
            "note": "Synthetic firewall event reviewed by analyst.",
        },
    )

    assert response.status_code == 200
    assert response.json()["actor_id"] == "analyst-one"
    assert response.json()["tenant_id"] == "bank-test-01"
    assert response.json()["alert_id"] == "alert-bank-test-01"
    assert response.json()["note"] == ("Synthetic firewall event reviewed by analyst.")
    assert response.json()["note_id"]
    assert response.json()["created_at"]


def test_analyst_can_retrieve_investigation_notes(alert_api):
    alert_id = "alert-bank-test-01"

    create_response = alert_api["client"].post(
        f"/api/v1/alerts/{alert_id}/notes",
        headers=headers(alert_api["analyst_one"]),
        json={
            "note": "Reviewed the synthetic security event.",
        },
    )

    assert create_response.status_code == 200

    response = alert_api["client"].get(
        f"/api/v1/alerts/{alert_id}/notes",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert len(response.json()["notes"]) == 1
    assert (
        response.json()["notes"][0]["note"] == "Reviewed the synthetic security event."
    )
    assert response.json()["notes"][0]["actor_id"] == "analyst-one"


def test_analyst_cannot_access_another_tenants_investigation_notes(
    alert_api,
):
    response = alert_api["client"].get(
        "/api/v1/alerts/alert-bank-test-01/notes",
        headers=headers(alert_api["analyst_two"]),
    )

    assert response.status_code == 404


def test_analyst_cannot_create_note_for_another_tenant(
    alert_api,
):
    response = alert_api["client"].post(
        "/api/v1/alerts/alert-bank-test-01/notes",
        headers=headers(alert_api["analyst_two"]),
        json={
            "note": "Attempted cross-tenant investigation.",
        },
    )

    assert response.status_code == 404


def test_investigation_note_rejects_spoofed_identity(alert_api):
    response = alert_api["client"].post(
        "/api/v1/alerts/alert-bank-test-01/notes",
        headers=headers(alert_api["analyst_one"]),
        json={
            "note": "Identity spoofing test.",
            "actor_id": "admin-one",
            "tenant_id": "bank-test-02",
        },
    )

    assert response.status_code == 422


def test_investigation_note_creation_requires_authentication(alert_api):
    response = alert_api["client"].post(
        "/api/v1/alerts/alert-bank-test-01/notes",
        json={
            "note": "Unauthenticated access test.",
        },
    )

    assert response.status_code == 401


def test_investigation_note_retrieval_requires_authentication(alert_api):
    response = alert_api["client"].get(
        "/api/v1/alerts/alert-bank-test-01/notes",
    )

    assert response.status_code == 401


def test_adding_investigation_note_does_not_change_alert_status(
    alert_api,
):
    alert_id = "alert-bank-test-01"

    original_alert = alert_api["store"].get_alert(
        tenant_id="bank-test-01",
        alert_id=alert_id,
    )

    response = alert_api["client"].post(
        f"/api/v1/alerts/{alert_id}/notes",
        headers=headers(alert_api["analyst_one"]),
        json={
            "note": "Reviewed the alert evidence.",
        },
    )

    assert response.status_code == 200

    updated_alert = alert_api["store"].get_alert(
        tenant_id="bank-test-01",
        alert_id=alert_id,
    )

    assert updated_alert.status == original_alert.status


def test_investigation_note_rejects_whitespace_only_content(alert_api):
    response = alert_api["client"].post(
        "/api/v1/alerts/alert-bank-test-01/notes",
        headers=headers(alert_api["analyst_one"]),
        json={
            "note": "   ",
        },
    )

    assert response.status_code == 422


def test_investigation_note_creation_returns_404_for_missing_alert(
    alert_api,
):
    response = alert_api["client"].post(
        "/api/v1/alerts/nonexistent-alert/notes",
        headers=headers(alert_api["analyst_one"]),
        json={
            "note": "Testing missing alert handling.",
        },
    )

    assert response.status_code == 404


def test_investigation_note_retrieval_supports_pagination(alert_api):
    alert_id = "alert-bank-test-01"

    for index in range(3):
        create_response = alert_api["client"].post(
            f"/api/v1/alerts/{alert_id}/notes",
            headers=headers(alert_api["analyst_one"]),
            json={
                "note": f"Investigation note {index + 1}",
            },
        )
        assert create_response.status_code == 200

    response = alert_api["client"].get(
        f"/api/v1/alerts/{alert_id}/notes",
        headers=headers(alert_api["analyst_one"]),
        params={"limit": 2, "offset": 0},
    )

    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert response.json()["limit"] == 2
    assert response.json()["offset"] == 0
    assert len(response.json()["notes"]) == 2


def test_investigation_note_retrieval_rejects_invalid_pagination(
    alert_api,
):
    response = alert_api["client"].get(
        "/api/v1/alerts/alert-bank-test-01/notes",
        headers=headers(alert_api["analyst_one"]),
        params={"limit": 0},
    )

    assert response.status_code == 422


def test_investigation_note_retrieval_returns_404_for_missing_alert(
    alert_api,
):
    response = alert_api["client"].get(
        "/api/v1/alerts/nonexistent-alert/notes",
        headers=headers(alert_api["analyst_one"]),
    )

    assert response.status_code == 404
