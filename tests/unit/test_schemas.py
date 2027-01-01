from decimal import Decimal

import pytest
from pydantic import ValidationError

from bankshield.schemas import TransactionRequest


def test_valid_transaction():
    transaction = TransactionRequest(
        transaction_id="TXN_1001",
        amount=Decimal("250.50"),
        currency="OMR",
        description="Test transaction",
    )

    assert transaction.transaction_id == "TXN_1001"
    assert transaction.amount == Decimal("250.50")
    assert transaction.currency == "OMR"


@pytest.mark.parametrize(
    "transaction_id",
    ["", "TXN 1001", "TXN@1001", "A" * 65],
)
def test_invalid_transaction_id(transaction_id):
    with pytest.raises(ValidationError):
        TransactionRequest(
            transaction_id=transaction_id,
            amount=Decimal("100.00"),
            currency="OMR",
        )


@pytest.mark.parametrize(
    "amount",
    [
        Decimal("0"),
        Decimal("-10.00"),
        Decimal("100.999"),
    ],
)
def test_invalid_amount(amount):
    with pytest.raises(ValidationError):
        TransactionRequest(
            transaction_id="TXN_1001",
            amount=amount,
            currency="OMR",
        )


def test_invalid_currency():
    with pytest.raises(ValidationError):
        TransactionRequest(
            transaction_id="TXN_1001",
            amount=Decimal("100.00"),
            currency="omr",
        )


def test_unexpected_fields_rejected():
    with pytest.raises(ValidationError):
        TransactionRequest(
            transaction_id="TXN_1001",
            amount=Decimal("100.00"),
            currency="OMR",
            unknown_field="unexpected",
        )
