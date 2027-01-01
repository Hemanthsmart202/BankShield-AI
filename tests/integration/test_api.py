from fastapi.testclient import TestClient

from bankshield.main import app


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
