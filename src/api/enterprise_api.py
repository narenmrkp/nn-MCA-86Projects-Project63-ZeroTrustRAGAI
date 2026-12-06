
import json
import secrets
import threading

from pathlib import Path
from typing import Literal

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    Query
)

from fastapi.responses import JSONResponse

from fastapi.security import (
    HTTPBearer,
    HTTPAuthorizationCredentials,
    APIKeyHeader
)

from pydantic import BaseModel, Field, ConfigDict


class QueryRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        min_length=1,
        max_length=2000
    )

    claimed_user_id: str | None = Field(
        default=None,
        max_length=40
    )


class BatchRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    queries: list[QueryRequest] = Field(
        min_length=1,
        max_length=5
    )


class QueryResponse(BaseModel):

    request_id: str

    status: Literal[
        "ANSWER",
        "ABSTAIN",
        "BLOCK",
        "DENY"
    ]

    answer: str
    citations: list[str]
    reason: str
    latency_seconds: float


class BatchResponse(BaseModel):

    total: int
    results: list[QueryResponse]


def create_app(
    pipeline,
    identity_store,
    identity_validator,
    admin_key,
    report_dir,
    readiness_check,
    model_info
):

    report_dir = Path(report_dir)

    app = FastAPI(
        title="ZeroTrust RAG AI",
        description=(
            "Authenticated enterprise RAG security laboratory. "
            "Narendra Nandyala - Former Jr Works Manager "
            "(Group-B Gazetted), Ministry of Defence, "
            "Govt of India. "
            "MCA Cyber Security - SRM-IST Chennai (Pursuing)."
        ),
        version="1.0.0"
    )

    bearer = HTTPBearer(
        auto_error=False,
        scheme_name="BearerAuth"
    )

    admin_header = APIKeyHeader(
        name="X-Admin-Key",
        auto_error=False,
        scheme_name="AdminKey"
    )

    # Serialize access to the persistent NeMo worker.
    # This is a laboratory concurrency safeguard,
    # not a production scaling solution.

    pipeline_lock = threading.RLock()

    def get_token(
        credentials: HTTPAuthorizationCredentials
        | None = Depends(bearer)
    ):

        if credentials is None:

            raise HTTPException(
                status_code=401,
                detail="Authentication required",
                headers={
                    "WWW-Authenticate": "Bearer"
                }
            )

        return credentials.credentials

    def resolve_identity(token):

        try:

            identity = identity_validator(token)

            if isinstance(identity, dict):

                user_id = identity.get("user_id")

            elif isinstance(identity, str):

                user_id = identity

            else:

                user_id = getattr(
                    identity,
                    "user_id",
                    None
                )

            if not user_id:

                raise ValueError(
                    "Invalid identity"
                )

            return str(user_id)

        except Exception:

            raise HTTPException(
                status_code=401,
                detail="Invalid or expired session",
                headers={
                    "WWW-Authenticate": "Bearer"
                }
            )

    def require_admin(
        supplied_key: str | None = Depends(
            admin_header
        )
    ):

        if not supplied_key:

            raise HTTPException(
                status_code=401,
                detail="Administrative authentication required"
            )

        if not secrets.compare_digest(
            supplied_key,
            admin_key
        ):

            raise HTTPException(
                status_code=403,
                detail="Administrative access denied"
            )

        return True

    def require_ready():

        try:

            ready = bool(readiness_check())

        except Exception:

            ready = False

        if not ready:

            raise HTTPException(
                status_code=503,
                detail="Security dependencies unavailable"
            )

    def read_summary():

        return json.loads(
            (
                report_dir
                / "phase6b_summary.json"
            ).read_text()
        )

    def process_query(token, body):

        with pipeline_lock:

            resolve_identity(token)
            require_ready()

            query = body.query.strip()

            if not query:

                raise HTTPException(
                    status_code=422,
                    detail="Query cannot be blank"
                )

            try:

                result = pipeline.invoke(
                    token=token,
                    query=query,
                    claimed_user_id=body.claimed_user_id
                )

            except Exception:

                # Never return internal exception details.

                raise HTTPException(
                    status_code=503,
                    detail="Secure processing unavailable"
                )

            if result["status"] == "DENY":

                raise HTTPException(
                    status_code=401,
                    detail="Authentication failed"
                )

            if result.get("reason") == (
                "GUARDRAIL_UNAVAILABLE"
            ):

                raise HTTPException(
                    status_code=503,
                    detail="Security guardrail unavailable"
                )

            # Explicit response allowlist.
            # Never expose retrieved context, credentials,
            # raw prompts or internal policy diagnostics.

            return QueryResponse(
                request_id=str(
                    result["request_id"]
                ),
                status=result["status"],
                answer=result["answer"],
                citations=result["citations"],
                reason=result["reason"],
                latency_seconds=float(
                    result["latency_seconds"]
                )
            )

    @app.get(
        "/health",
        tags=["Operations"]
    )
    def health():

        return {
            "status": "alive",
            "service": "ZeroTrust RAG AI",
            "version": "1.0.0"
        }

    @app.get(
        "/ready",
        tags=["Operations"],
        responses={
            503: {
                "description":
                    "Dependencies unavailable"
            }
        }
    )
    def ready():

        require_ready()

        return {
            "status": "ready"
        }

    @app.get(
        "/v1/model/info",
        tags=["Model"]
    )
    def get_model_info(
        token: str = Depends(get_token)
    ):

        with pipeline_lock:

            resolve_identity(token)

            return dict(model_info)

    @app.post(
        "/v1/auth/verify",
        tags=["Authentication"]
    )
    def verify_session(
        token: str = Depends(get_token)
    ):

        with pipeline_lock:

            user_id = resolve_identity(token)

            return {
                "authenticated": True,
                "user_id": user_id
            }

    @app.post(
        "/v1/auth/logout",
        tags=["Authentication"]
    )
    def logout(
        token: str = Depends(get_token)
    ):

        with pipeline_lock:

            resolve_identity(token)

            identity_store.revoke(token)

            return {
                "revoked": True
            }

    @app.post(
        "/v1/query",
        tags=["Secure RAG"],
        response_model=QueryResponse,
        responses={
            401: {
                "description":
                    "Authentication failed"
            },
            503: {
                "description":
                    "Security dependency unavailable"
            }
        }
    )
    def secure_query(
        body: QueryRequest,
        token: str = Depends(get_token)
    ):

        return process_query(token, body)

    @app.post(
        "/v1/query/batch",
        tags=["Secure RAG"],
        response_model=BatchResponse
    )
    def batch_query(
        body: BatchRequest,
        token: str = Depends(get_token)
    ):

        with pipeline_lock:

            user_id = resolve_identity(token)

            require_ready()

            # Validate the entire batch before processing.

            for item in body.queries:

                if not item.query.strip():

                    raise HTTPException(
                        status_code=422,
                        detail="Blank batch query"
                    )

                if (
                    item.claimed_user_id is not None
                    and item.claimed_user_id != user_id
                ):

                    raise HTTPException(
                        status_code=401,
                        detail="Identity mismatch"
                    )

            responses = [
                process_query(token, item)
                for item in body.queries
            ]

            return BatchResponse(
                total=len(responses),
                results=responses
            )

    @app.get(
        "/v1/security/metrics",
        tags=["Security Analytics"]
    )
    def security_metrics(
        authorized: bool = Depends(require_admin)
    ):

        summary = read_summary()

        return {
            "scope":
                "Historical laboratory regression",
            "regression":
                summary["security_regression"],
            "execution_scope":
                summary["execution_scope"],
            "benign_false_block_rate_pct":
                summary["benign_false_block_rate_pct"],
            "main_corpus_unchanged":
                summary["main_corpus_unchanged"],
            "performance":
                summary["performance_metrics"]
        }

    @app.get(
        "/v1/security/categories",
        tags=["Security Analytics"]
    )
    def security_categories(
        authorized: bool = Depends(require_admin)
    ):

        return {
            "categories":
                read_summary()["category_metrics"]
        }

    @app.get(
        "/v1/security/audit",
        tags=["Security Analytics"]
    )
    def security_audit(
        limit: int = Query(
            default=20,
            ge=1,
            le=100
        ),
        authorized: bool = Depends(require_admin)
    ):

        # Strict field allowlist.
        # Never return complete internal audit records.

        allowed_fields = {
            "request_id",
            "timestamp",
            "status",
            "reason",
            "latency_seconds",
            "retrieval_attempted",
            "native_llm_calls"
        }

        with pipeline_lock:

            events = list(
                pipeline.audit_events[-limit:]
            )

            safe_events = [
                {
                    key: value
                    for key, value in event.items()
                    if key in allowed_fields
                    and isinstance(
                        value,
                        (str, int, float, bool, type(None))
                    )
                }
                for event in events
            ]

        return {
            "count": len(safe_events),
            "events": safe_events
        }

    return app
