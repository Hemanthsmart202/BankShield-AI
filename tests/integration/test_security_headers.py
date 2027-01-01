
from fastapi.testclient import TestClient

from bankshield.main import app


client = TestClient(app)


def test_security_headers_present():
    response = client.get("/health")

    assert response.status_code == 200

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Content-Security-Policy"] == (
        "default-src 'self'; "
        "frame-ancestors 'none'; "
        "object-src 'none'; "
        "base-uri 'self'"
    )
    assert response.headers["Permissions-Policy"] == (
        "camera=(), microphone=(), geolocation=()"
    )


def test_security_headers_on_validation_error():
    response = client.post(
        "/api/v1/transactions/validate",
        json={
            "transaction_id": "TXN_1001",
            "amount": "-100",
            "currency": "OMR",
        },
    )

    assert response.status_code == 422
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
