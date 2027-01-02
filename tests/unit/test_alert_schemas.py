from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from bankshield.alert_schemas import SecurityAlert


def valid_security_alert():
    return SecurityAlert(
        alert_id="alert-test-0001",
        schema_version="1.0",
        tenant_id="bank-test-01",
        rule_id="RULE-FIREWALL-001",
        title="Suspicious firewall activity",
        description="A synthetic firewall security event requires investigation",
        severity="high",
        confidence=0.95,
        status="open",
        event_ids=["evt-test-0001", "evt-test-0002"],
        evidence_refs=["evidence-test-0001"],
        created_at=datetime(2027, 1, 2, 8, 0, 0, tzinfo=UTC),
        updated_at=datetime(2027, 1, 2, 8, 0, 0, tzinfo=UTC),
    )


def test_valid_security_alert():
    alert = valid_security_alert()

    assert alert.alert_id == "alert-test-0001"
    assert alert.tenant_id == "bank-test-01"
    assert alert.severity == "high"
    assert alert.confidence == 0.95
    assert alert.status == "open"
    assert len(alert.event_ids) == 2


def test_default_status_is_open():
    data = valid_security_alert().model_dump()
    data.pop("status")

    alert = SecurityAlert.model_validate(data)

    assert alert.status == "open"


@pytest.mark.parametrize("severity", ["extreme", "unknown", "urgent"])
def test_invalid_severity_rejected(severity):
    data = valid_security_alert().model_dump()
    data["severity"] = severity

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


@pytest.mark.parametrize("alert_status", ["pending", "closed", "unknown"])
def test_invalid_status_rejected(alert_status):
    data = valid_security_alert().model_dump()
    data["status"] = alert_status

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


@pytest.mark.parametrize(
    "confidence",
    [-0.01, 1.01, float("nan"), float("inf"), float("-inf")],
)
def test_invalid_confidence_rejected(confidence):
    data = valid_security_alert().model_dump()
    data["confidence"] = confidence

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


@pytest.mark.parametrize("confidence", [0.0, 0.5, 1.0])
def test_valid_confidence_boundaries_accepted(confidence):
    data = valid_security_alert().model_dump()
    data["confidence"] = confidence

    alert = SecurityAlert.model_validate(data)

    assert alert.confidence == confidence


def test_empty_event_ids_rejected():
    data = valid_security_alert().model_dump()
    data["event_ids"] = []

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_duplicate_event_ids_rejected():
    data = valid_security_alert().model_dump()
    data["event_ids"] = ["evt-test-0001", "evt-test-0001"]

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_duplicate_evidence_refs_rejected():
    data = valid_security_alert().model_dump()
    data["evidence_refs"] = ["evidence-001", "evidence-001"]

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_more_than_100_event_ids_rejected():
    data = valid_security_alert().model_dump()
    data["event_ids"] = [f"evt-{i}" for i in range(101)]

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_more_than_100_evidence_refs_rejected():
    data = valid_security_alert().model_dump()
    data["evidence_refs"] = [f"evidence-{i}" for i in range(101)]

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_naive_timestamp_rejected():
    data = valid_security_alert().model_dump()
    data["created_at"] = datetime(2027, 1, 2, 8, 0, 0)

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_non_utc_timestamp_rejected():
    data = valid_security_alert().model_dump()
    data["created_at"] = datetime(
        2027,
        1,
        2,
        12,
        0,
        0,
        tzinfo=timezone(timedelta(hours=4)),
    )

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_updated_at_before_created_at_rejected():
    data = valid_security_alert().model_dump()
    data["updated_at"] = datetime(2027, 1, 2, 7, 59, 59, tzinfo=UTC)

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_unexpected_fields_rejected():
    data = valid_security_alert().model_dump()
    data["unknown_field"] = "unexpected"

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_invalid_alert_id_rejected():
    data = valid_security_alert().model_dump()
    data["alert_id"] = "alert with spaces"

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_surrounding_tenant_whitespace_rejected():
    data = valid_security_alert().model_dump()
    data["tenant_id"] = " bank-test-01 "

    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)
