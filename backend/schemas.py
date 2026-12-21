"""Request schemas for the HeaderGuard API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CookieFlags(BaseModel):
    """Cookie flags only. Cookie values are never accepted."""

    model_config = ConfigDict(extra="forbid")

    name: str
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        name = value.strip()
        if not name:
            raise ValueError("Cookie name must not be empty.")
        return name


class AnalyzeRequest(BaseModel):
    """Input for POST /analyze."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["manual", "extension"] = "manual"
    hostname: str | None = None
    headers: list[tuple[str, str]]
    cookies: list[CookieFlags] = Field(default_factory=list)

    @field_validator("hostname")
    @classmethod
    def check_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        hostname = value.strip().lower().rstrip(".")
        if not hostname:
            raise ValueError("hostname must not be empty.")
        if "://" in hostname or any(
            char in hostname for char in "/:?#@ \t\r\n"
        ):
            raise ValueError(
                "hostname must be a hostname only, without scheme, path or port."
            )
        return hostname


class ScanRequest(BaseModel):
    """Input for POST /scan."""

    model_config = ConfigDict(extra="forbid")

    url: str
