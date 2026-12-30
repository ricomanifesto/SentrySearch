"""Derive liveness and readiness responses from observed service state."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi.responses import JSONResponse


@dataclass(frozen=True, slots=True)
class ServiceProbeResult:
    """HTTP status and payload derived from a service health or readiness probe."""

    status_code: int
    payload: Dict[str, Any]

    def to_response(self) -> Dict[str, Any] | JSONResponse:
        if self.status_code == 200:
            return self.payload
        return JSONResponse(status_code=self.status_code, content=self.payload)


def derive_health_probe(
    *,
    database_connected: bool | None,
    timestamp: datetime | None = None,
) -> ServiceProbeResult:
    """Derive the /api/health response from the database connectivity check."""

    if database_connected is None:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": "unhealthy",
                "error": "Health check failed",
            },
        )
    probe_time = (timestamp or datetime.now(timezone.utc)).isoformat()
    return ServiceProbeResult(
        status_code=200,
        payload={
            "status": "healthy" if database_connected else "degraded",
            "database": "connected" if database_connected else "disconnected",
            "timestamp": probe_time,
        },
    )


def derive_readiness_probe(
    *,
    database_connected: bool | None,
    schema_compatible: bool | None = None,
) -> ServiceProbeResult:
    """Derive the /api/ready response from connectivity and schema compatibility checks."""

    if database_connected is None:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": "unready",
                "error": "Readiness check failed",
            },
        )
    if not database_connected:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": "unready",
                "database": "disconnected",
            },
        )
    if not schema_compatible:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": "unready",
                "schema": "incompatible",
            },
        )
    return ServiceProbeResult(
        status_code=200,
        payload={
            "status": "ready",
            "database": "connected",
            "schema": "compatible",
        },
    )
