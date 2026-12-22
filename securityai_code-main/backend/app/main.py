from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.routes import analyses, auth, lab, projects, reports, users, vulnerabilities


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.ensure_storage_dirs()
    settings.validate_runtime()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.APP_NAME,
        description="AI-powered defensive cybersecurity static analysis, secret detection, and dependency auditing platform",
        version=settings.APP_VERSION,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/")
    def home():
        return {
            "message": "Welcome to SecureCode-AI API",
            "status": "Running",
            "docs": "/docs",
            "api_prefix": settings.API_V1_PREFIX,
        }

    @app.get("/health")
    def health():
        return {"status": "OK", "service": settings.APP_NAME, "version": settings.APP_VERSION}

    prefix = settings.API_V1_PREFIX
    app.include_router(auth.router, prefix=prefix)
    app.include_router(users.router, prefix=prefix)
    app.include_router(projects.router, prefix=prefix)
    app.include_router(analyses.router, prefix=prefix)
    app.include_router(vulnerabilities.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)
    app.include_router(lab.router, prefix=prefix)
    return app


app = create_app()
