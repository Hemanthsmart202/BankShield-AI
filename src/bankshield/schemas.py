from decimal import Decimal
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field


class TransactionRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    transaction_id: Annotated[
        str,
        Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
    ]

    amount: Annotated[
        Decimal,
        Field(
            gt=Decimal("0"),
            max_digits=15,
            decimal_places=2,
            strict=False,
        ),
    ]

    currency: Annotated[
        str,
        Field(pattern=r"^[A-Z]{3}$"),
    ]

    description: Annotated[
        str,
        Field(max_length=250),
    ] = ""
