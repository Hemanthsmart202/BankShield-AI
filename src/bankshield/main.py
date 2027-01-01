from fastapi import FastAPI

from bankshield.schemas import TransactionRequest
from bankshield.security_middleware import SecurityHeadersMiddleware

app = FastAPI(
    title="BankShield AI",
    description="AI-powered defensive banking security platform",
    version="0.1.0",
)

app.add_middleware(SecurityHeadersMiddleware)


@app.get("/")
async def root():
    return {
        "application": "BankShield AI",
        "version": "0.1.0",
        "status": "operational",
        "purpose": "Defensive banking security",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "bankshield-ai",
    }


@app.post("/api/v1/transactions/validate")
async def validate_transaction(transaction: TransactionRequest):
    return {
        "status": "accepted_for_validation",
        "message": "Transaction request passed input validation",
        "transaction_id": transaction.transaction_id,
        "amount": str(transaction.amount),
        "currency": transaction.currency,
    }

