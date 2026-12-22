"""Compatibility entrypoint preserving `uvicorn main:app` alongside `uvicorn app.main:app`."""

from app.main import app

__all__ = ["app"]
