from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from bankshield.analyst_authentication import (
    AnalystAuthenticationError,
    AnalystAuthenticator,
    AuthenticatedAnalyst,
)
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
from bankshield.permissions import Permission, has_permission
from bankshield.schemas import TransactionRequest
from bankshield.security_middleware import SecurityHeadersMiddleware
from bankshield.storage import SQLiteEventStore

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
)

analyst_token_header = APIKeyHeader(
    name="X-Analyst-Token",
    auto_error=False,
)


class AlertStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    new_status: Literal[
        "open",
        "investigating",
        "resolved",
        "dismissed",
    ]

    note: str = Field(min_length=1, max_length=1000)


class InvestigationNoteCreateRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    note: str = Field(min_length=1, max_length=1000)


def create_app(
    authenticator: MultiTenantAuthenticator | None = None,
    event_store: InMemoryEventStore | SQLiteEventStore | None = None,
    analyst_authenticator: AnalystAuthenticator | None = None,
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

    application.state.analyst_authenticator = (
        analyst_authenticator
        if analyst_authenticator is not None
        else AnalystAuthenticator()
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

    async def authenticate_analyst(
        analyst_token: str | None = Depends(analyst_token_header),
    ) -> AuthenticatedAnalyst:
        if not analyst_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid analyst credentials",
                headers={"WWW-Authenticate": "APIKey"},
            )

        try:
            return application.state.analyst_authenticator.authenticate(analyst_token)
        except AnalystAuthenticationError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid analyst credentials",
                headers={"WWW-Authenticate": "APIKey"},
            ) from None

    def require_permission(permission: Permission):
        async def require_permission_dependency(
            analyst: AuthenticatedAnalyst = Depends(authenticate_analyst),  # noqa: B008
        ) -> AuthenticatedAnalyst:
            if not has_permission(analyst, permission):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions",
                )

            return analyst

        return require_permission_dependency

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
        source: AuthenticatedSource = Depends(authenticate_source),  # noqa: B008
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
        source: AuthenticatedSource = Depends(authenticate_source),  # noqa: B008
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

    @application.get("/api/v1/alerts")
    async def retrieve_alerts(
        analyst: AuthenticatedAnalyst = Depends(  # noqa: B008
            require_permission(Permission.VIEW_ALERTS)  # noqa: B008
        ),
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
        alert_status: Literal[
            "open",
            "investigating",
            "resolved",
            "dismissed",
        ]
        | None = None,
    ):
        alerts, total = application.state.event_store.list_alerts(
            tenant_id=analyst.tenant_id,
            limit=limit,
            offset=offset,
            severity=severity,
            status=alert_status,
        )

        return {
            "alerts": [alert.model_dump(mode="json") for alert in alerts],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @application.get("/api/v1/alerts/{alert_id}")
    async def retrieve_alert(
        alert_id: str,
        analyst: AuthenticatedAnalyst = Depends(  # noqa: B008
            require_permission(Permission.VIEW_INVESTIGATION)  # noqa: B008
        ),
    ):
        alert = application.state.event_store.get_alert(
            tenant_id=analyst.tenant_id,
            alert_id=alert_id,
        )

        if alert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Alert not found",
            )

        return alert.model_dump(mode="json")

    @application.patch("/api/v1/alerts/{alert_id}/status")
    async def update_alert_status(
        alert_id: str,
        request: AlertStatusUpdateRequest,
        analyst: AuthenticatedAnalyst = Depends(  # noqa: B008
            require_permission(Permission.UPDATE_ALERT_STATUS)  # noqa: B008
        ),
    ):
        try:
            alert = application.state.event_store.update_alert_status(
                tenant_id=analyst.tenant_id,
                alert_id=alert_id,
                new_status=request.new_status,
                actor_id=analyst.analyst_id,
                note=request.note,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None

        if alert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Alert not found",
            )

        return alert.model_dump(mode="json")

    @application.post("/api/v1/alerts/{alert_id}/notes")
    async def create_alert_investigation_note(
        alert_id: str,
        request: InvestigationNoteCreateRequest,
        analyst: Annotated[
            AuthenticatedAnalyst,
            Depends(require_permission(Permission.ADD_INVESTIGATION_NOTE)),
        ],
    ):
        try:
            created_note = application.state.event_store.create_investigation_note(
                tenant_id=analyst.tenant_id,
                alert_id=alert_id,
                actor_id=analyst.analyst_id,
                note=request.note,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None

        if created_note is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Alert not found",
            )

        return {
            **created_note,
            "created_at": created_note["created_at"].isoformat(),
        }

    @application.get("/api/v1/alerts/{alert_id}/notes")
    async def retrieve_alert_investigation_notes(
        alert_id: str,
        analyst: Annotated[
            AuthenticatedAnalyst,
            Depends(require_permission(Permission.VIEW_INVESTIGATION)),
        ],
        limit: Annotated[int, Query(ge=1, le=100)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
    ):
        alert = application.state.event_store.get_alert(
            tenant_id=analyst.tenant_id,
            alert_id=alert_id,
        )

        if alert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Alert not found",
            )

        notes, total = application.state.event_store.list_investigation_notes(
            tenant_id=analyst.tenant_id,
            alert_id=alert_id,
            limit=limit,
            offset=offset,
        )

        return {
            "notes": [
                {
                    **note,
                    "created_at": note["created_at"].isoformat(),
                }
                for note in notes
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    return application


app = create_app()
