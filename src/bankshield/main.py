from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import APIKeyHeader
from pydantic import ValidationError

from bankshield.authentication import (
    AuthenticatedSource,
    AuthenticationError,
    MultiTenantAuthenticator,
)
from bankshield.config import get_settings
from bankshield.event_ingestion import (
    EventConflictError,
    EventStoreCapacityError,
    IngestionContext,
    InMemoryEventStore,
    SourceIdentityMismatchError,
)
from bankshield.event_schemas import SecurityEvent
from bankshield.schemas import TransactionRequest
from bankshield.security_middleware import SecurityHeadersMiddleware
from bankshield.storage import SQLiteEventStore

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
)


def create_app(
    authenticator: MultiTenantAuthenticator | None = None,
    event_store: InMemoryEventStore | SQLiteEventStore | None = None,
) -> FastAPI:
    application = FastAPI(
        title="BankShield AI",
        description="AI-powered defensive banking security platform",
        version="0.1.0",
    )

    application.add_middleware(SecurityHeadersMiddleware)

    application.state.authenticator = (
        authenticator if authenticator is not None else MultiTenantAuthenticator()
    )
    settings = get_settings()

    application.state.event_store = (
        event_store
        if event_store is not None
        else SQLiteEventStore(settings.database_path)
    )

    async def authenticate_source(
        api_key: str | None = Depends(api_key_header),
    ) -> AuthenticatedSource:
        if not api_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API credentials",
                headers={"WWW-Authenticate": "APIKey"},
            )

        try:
            return application.state.authenticator.authenticate(api_key)
        except AuthenticationError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API credentials",
                headers={"WWW-Authenticate": "APIKey"},
            ) from None

    @application.get("/")
    async def root():
        return {
            "application": "BankShield AI",
            "version": "0.1.0",
            "status": "operational",
            "purpose": "Defensive banking security",
        }

    @application.get("/health")
    async def health_check():
        return {
            "status": "healthy",
            "service": "bankshield-ai",
        }

    @application.post("/api/v1/transactions/validate")
    async def validate_transaction(transaction: TransactionRequest):
        return {
            "status": "accepted_for_validation",
            "message": "Transaction request passed input validation",
            "transaction_id": transaction.transaction_id,
            "amount": str(transaction.amount),
            "currency": transaction.currency,
        }

    @application.post(
        "/api/v1/security/events",
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def ingest_security_event(
        event_data: dict[str, Any],
        source: Annotated[
            AuthenticatedSource,
            Depends(authenticate_source),
        ],
    ):
        for field in ("observed_at", "received_at"):
            value = event_data.get(field)

            if isinstance(value, str):
                try:
                    event_data[field] = datetime.fromisoformat(
                        value.replace("Z", "+00:00")
                    )
                except ValueError:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"Invalid {field} timestamp",
                    ) from None

        try:
            event = SecurityEvent.model_validate(event_data)
        except ValidationError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid security event",
            ) from None

        context = IngestionContext(
            tenant_id=source.tenant_id,
            source_id=source.source_id,
        )

        try:
            result = application.state.event_store.ingest(
                event=event,
                context=context,
            )
        except SourceIdentityMismatchError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Event source does not match authenticated source",
            ) from None
        except EventConflictError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Event ID conflict",
            ) from None
        except EventStoreCapacityError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Event store capacity reached",
            ) from None

        return {
            "status": result.status,
            "event_id": result.event.event_id,
        }

    @application.get("/api/v1/security/events")
    def retrieve_security_events(
        source: Annotated[
            AuthenticatedSource,
            Depends(authenticate_source),
        ],
        limit: Annotated[int, Query(ge=1, le=100)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
        severity: Literal[
            "informational",
            "low",
            "medium",
            "high",
            "critical",
        ]
        | None = None,
        from_date: datetime | None = None,
        to_date: datetime | None = None,
    ):
        if from_date is not None and (
            from_date.tzinfo is None
            or from_date.utcoffset() != UTC.utcoffset(from_date)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="from_date must use UTC timezone",
            )

        if to_date is not None and (
            to_date.tzinfo is None or to_date.utcoffset() != UTC.utcoffset(to_date)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="to_date must use UTC timezone",
            )

        if from_date is not None and to_date is not None and from_date > to_date:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="from_date cannot be later than to_date",
            )

        events, total = application.state.event_store.list_events(
            tenant_id=source.tenant_id,
            source_id=source.source_id,
            limit=limit,
            offset=offset,
            severity=severity,
            from_date=from_date,
            to_date=to_date,
        )

        return {
            "events": [event.model_dump(mode="json") for event in events],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    return application


app = create_app()
