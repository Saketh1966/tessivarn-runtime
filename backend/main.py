"""FastAPI application entrypoint for Tessivarn Runtime Security Gateway."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend import __version__
from backend.api.routes import router
from backend.config import settings
from backend.container import AppContainer
from backend.db import init_db


def create_app(container: AppContainer | None = None) -> FastAPI:
    """Construct and configure FastAPI application with OpenAPI metadata."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await init_db()
        if not hasattr(app.state, "container") or app.state.container is None:
            app.state.container = container or AppContainer()
        yield

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description=(
            "Tessivarn — Policy-Driven AI Agent Runtime Security and Observability Gateway. "
            "Intercepts, validates, policy-checks, anomaly-scores, and hash-chain-audits "
            "proposed AI agent tool calls before execution."
        ),
        lifespan=lifespan,
        openapi_tags=[
            {"name": "Observability", "description": "Health, Prometheus metrics, and analytics."},
            {
                "name": "Identity",
                "description": "Agent registration and scoped session management.",
            },
            {
                "name": "Gateway",
                "description": "Pre-execution security evaluation and gated execution.",
            },
            {
                "name": "Audit",
                "description": "Redacted hash-chained audit logs and integrity verification.",
            },
            {"name": "Policies", "description": "Declarative YAML/JSON authorization policies."},
            {
                "name": "Evaluation Lab",
                "description": "Isolated A/B/C security benchmark simulations.",
            },
            {"name": "Benchmarks", "description": "Reproducible performance and ML metrics."},
        ],
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    if container is not None:
        app.state.container = container

    app.include_router(router)
    return app


app = create_app()
