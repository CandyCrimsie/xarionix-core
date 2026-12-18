"""Schema and company-boundary validation shared by Custom UI operations."""

from typing import Any
from uuid import UUID

from xarionix_sdk.validation import json_bytes, validate

from app.core.access import fail

from .contracts import CONTEXT_KEYS, FORBIDDEN_KEYS


def check_scope(value: Any, company: UUID | None) -> None:
    if isinstance(value, list):
        for item in value:
            check_scope(item, company)
    if isinstance(value, dict):
        for key, child in value.items():
            if key in FORBIDDEN_KEYS or (company is None and key in CONTEXT_KEYS):
                raise ValueError("reserved_context")
            if key == "company_id" and child != str(company):
                raise ValueError("wrong_company")
            check_scope(child, company)


def checked(body: dict[str, Any], schema: dict[str, Any], *, response_company: UUID | None = None) -> None:
    try:
        json_bytes(body)
        check_scope(body, response_company)
        validate(body, schema)
    except (TypeError, KeyError, ValueError, OverflowError, RecursionError):
        fail(422, "frame_schema_mismatch")
