"""FastAPI backend for HeaderGuard."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend import fetcher
from backend.db import Database
from backend.schemas import AnalyzeRequest, ScanRequest
from core.cookies import assess_cookies
from core.fixes import add_fixes
from core.rules import assess

HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DB_PATH_ENV = "HEADERGUARD_DB"
PORT_ENV = "HEADERGUARD_PORT"
ALLOWED_ORIGINS_ENV = "HEADERGUARD_ALLOWED_ORIGINS"
DEFAULT_WEB_ORIGIN = "http://127.0.0.1:5173"
EXTENSION_ID = "odhcdmcnhfhnomjeiaoiaimdooghjlii"
EXTENSION_ORIGIN = f"chrome-extension://{EXTENSION_ID}"
DEFAULT_ALLOWED_ORIGINS = (DEFAULT_WEB_ORIGIN, EXTENSION_ORIGIN)

FETCH_ERROR_STATUS = {
    "invalid_url": 400,
    "blocked_address": 403,
    "too_many_redirects": 409,
    "fetch_failed": 502,
    "tls_error": 502,
    "bad_status": 502,
    "timeout": 504,
}


class ApiError(Exception):
    """Error that becomes the JSON error object from docs/api.md."""

    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message}},
    )


def allowed_origins_from_env() -> list[str]:
    """Return allowed browser origins. A wildcard is never allowed."""
    raw = os.environ.get(ALLOWED_ORIGINS_ENV)
    if not raw:
        return list(DEFAULT_ALLOWED_ORIGINS)
    origins: list[str] = []
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        if not origin or origin == "*":
            continue
        if origin not in origins:
            origins.append(origin)
    return origins or list(DEFAULT_ALLOWED_ORIGINS)


def _clean_allowed_origins(origins) -> list[str]:
    cleaned: list[str] = []
    for item in origins:
        origin = str(item).strip().rstrip("/")
        if origin == "*":
            raise ValueError("Wildcard origins are not allowed.")
        if origin and origin not in cleaned:
            cleaned.append(origin)
    if not cleaned:
        raise ValueError("At least one allowed origin is required.")
    return cleaned


def create_app(
    db_path: str | Path | None = None,
    fetch_settings: fetcher.FetchSettings | None = None,
    allowed_origins: list[str] | None = None,
) -> FastAPI:
    """Create the FastAPI app. Tests can inject a database and fetch settings."""
    if db_path is None:
        db_path = os.environ.get(DB_PATH_ENV) or None
    database = Database(db_path)
    if allowed_origins is None:
        origins = allowed_origins_from_env()
    else:
        origins = _clean_allowed_origins(allowed_origins)

    app = FastAPI(title="HeaderGuard API")
    app.state.db = database
    app.state.fetch_settings = fetch_settings
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError):
        return error_response(exc.status_code, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ):
        errors = exc.errors()
        if errors:
            first = errors[0]
            location = [
                str(part) for part in first.get("loc", ()) if part != "body"
            ]
            message = first.get("msg", "Invalid value.")
            if location:
                message = f"{'.'.join(location)}: {message}"
        else:
            message = "Request does not match the schema."
        return error_response(422, "validation_error", message)

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404:
            return error_response(404, "not_found", "Not found.")
        code = "validation_error" if exc.status_code == 422 else "not_found"
        return error_response(exc.status_code, code, str(exc.detail))

    @app.post("/analyze")
    def analyze(payload: AnalyzeRequest):
        result = add_fixes(assess(payload.headers))
        cookies = assess_cookies(
            [cookie.model_dump() for cookie in payload.cookies]
        )
        report = {
            "id": None,
            "created_at": _utc_now(),
            "source": payload.source,
            "hostname": payload.hostname,
            "score": result["score"],
            "class": result["class"],
            "findings": result["findings"],
            "cookies": cookies,
            "redirects": [],
            "tls": None,
        }
        if payload.source == "manual":
            report["id"] = database.save_assessment(report)
        return report

    @app.post("/scan")
    def scan(payload: ScanRequest, request: Request):
        settings = request.app.state.fetch_settings
        if settings is None:
            settings = fetcher.settings_from_env()
        try:
            fetched = fetcher.fetch(payload.url, settings)
        except fetcher.FetchError as exc:
            status_code = FETCH_ERROR_STATUS.get(exc.code)
            if status_code is None:
                raise ApiError(502, "fetch_failed", exc.message) from exc
            raise ApiError(status_code, exc.code, exc.message) from exc

        result = add_fixes(assess(fetched["headers"]))
        report = {
            "id": None,
            "created_at": _utc_now(),
            "source": "scan",
            "hostname": fetched["hostname"],
            "score": result["score"],
            "class": result["class"],
            "findings": result["findings"],
            "cookies": fetched["cookies"],
            "redirects": fetched["redirects"],
            "tls": fetched["tls"],
        }
        report["id"] = database.save_assessment(report)
        return report

    @app.get("/assessments/{assessment_id}")
    def get_assessment(assessment_id: int):
        report = database.get_assessment(assessment_id)
        if report is None:
            raise ApiError(
                404, "not_found", f"Assessment {assessment_id} not found."
            )
        return report

    @app.get("/stats")
    def get_stats():
        study = database.study_stats()
        return {
            "assessments": database.assessment_stats(),
            "header_presence": study["header_presence"],
            "study": study["study"],
            "dataset": database.dataset_totals(),
        }

    @app.get("/dataset")
    def get_dataset(request: Request):
        params = request.query_params

        source = params.get("source")
        if source is not None and source not in ("dirfast", "coresec"):
            raise ApiError(
                422, "validation_error", "source must be dirfast or coresec."
            )
        score_class = params.get("class")
        if score_class is not None and score_class not in (
            "good",
            "needs_review",
            "weak",
        ):
            raise ApiError(
                422,
                "validation_error",
                "class must be good, needs_review or weak.",
            )

        limit_text = params.get("limit", "50")
        try:
            limit = int(limit_text)
        except (TypeError, ValueError):
            raise ApiError(
                422,
                "validation_error",
                "limit must be between 1 and 200.",
            ) from None
        if not 1 <= limit <= 200:
            raise ApiError(
                422,
                "validation_error",
                "limit must be between 1 and 200.",
            )

        offset_text = params.get("offset", "0")
        try:
            offset = int(offset_text)
        except (TypeError, ValueError):
            raise ApiError(
                422, "validation_error", "offset must be 0 or more."
            ) from None
        if offset < 0:
            raise ApiError(
                422, "validation_error", "offset must be 0 or more."
            )

        total, items = database.dataset_rows(
            source, score_class, limit, offset
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": items,
        }

    return app


app = create_app()


def run() -> None:
    import uvicorn

    port = int(os.environ.get(PORT_ENV, str(DEFAULT_PORT)))
    uvicorn.run(app, host=HOST, port=port)


if __name__ == "__main__":
    run()
