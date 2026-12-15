"""V1 has three input shapes: no parameters, a row ID, or named form fields."""

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from app.core.access import fail
from app.domains.module_gateway.contracts import json_bytes
from app.domains.module_ui.contracts import FORBIDDEN_KEYS, Page

ROW_ID = re.compile(r"[A-Za-z0-9_-]{1,120}")
ISO_DATE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2}))?"
)


def matches_input(page: Page, body: dict[str, Any]) -> bool:
    if page.type == "table":
        return not body
    if page.type == "details":
        return (
            set(body) == {"id"} and isinstance(body["id"], str) and ROW_ID.fullmatch(body["id"]) is not None
        )
    if set(body) - {f.key for f in page.fields}:
        return False
    return all(f.accepts(body[f.key]) if f.key in body else not f.required for f in page.fields)


def validate_tree(value: Any, company: str) -> None:
    # json_bytes already imposed the global depth, node, byte and finite-number limits.
    if isinstance(value, dict):
        if len(value) > 100 or value.get("company_id", company) != company:
            raise ValueError("invalid_ui_record")
        for key, child in value.items():
            if (
                key in FORBIDDEN_KEYS
                or len(key) > 80
                or any(unicodedata.category(c) in {"Cf", "Cc", "Cs"} for c in key)
            ):
                raise ValueError("invalid_ui_key")
            validate_tree(child, company)
    elif isinstance(value, list):
        if len(value) > 100:
            raise ValueError("invalid_ui_array")
        for item in value:
            validate_tree(item, company)
    elif isinstance(value, str) and (
        len(value) > 4096 or re.search(r"[\x00\u202A-\u202E\u2066-\u2069]", value)
    ):
        raise ValueError("invalid_ui_value")


def validate_row(value: Any, page: Page) -> None:
    if (
        not isinstance(value, dict)
        or len(value) > 40
        or any(
            not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", key) or isinstance(cell, (list, dict))
            for key, cell in value.items()
        )
    ):
        raise ValueError("invalid_ui_row")
    for column in page.columns:
        if column.key not in value:
            raise ValueError("missing_ui_column")
        cell = value[column.key]
        if cell is None:
            continue
        if column.type == "number":
            valid = type(cell) in (int, float)
        elif column.type == "boolean":
            valid = isinstance(cell, bool)
        else:
            valid = isinstance(cell, str)
            if valid and column.type == "date":
                valid = ISO_DATE.fullmatch(cell) is not None
                if valid:
                    datetime.fromisoformat(cell)
        if not valid:
            raise ValueError("invalid_ui_cell")


@dataclass(frozen=True)
class UIOperation:
    revision: str
    sources: tuple[Page, ...]
    actions: tuple[Page, ...]

    @classmethod
    def resolve(cls, revision: str, pages: list[Page], operation: str) -> "UIOperation":
        sources = tuple(page for page in pages if page.source == operation)
        actions = tuple(page for page in pages if any(a.operation == operation for a in page.actions))
        if not sources and not actions:
            fail(403, "module_ui_operation_denied")
        return cls(revision, sources, actions)

    def check_request(self, body: dict[str, Any]) -> None:
        if not any(matches_input(page, body) for page in self.sources + self.actions):
            fail(422, "module_ui_request_invalid")

    def check_response(self, value: dict[str, Any] | None, body: dict[str, Any], company_id: UUID) -> None:
        if value is None:
            raise ValueError("missing_ui_response")
        json_bytes(value, limit=262144)
        validate_tree(value, str(company_id))
        for page in self.sources:
            if page.type == "table":
                items = value.get("items")
                if not isinstance(items, list):
                    raise ValueError("missing_ui_items")
                seen = set()
                for item in items:
                    validate_row(item, page)
                    if page.details_page:
                        identifier = item.get("id")
                        if (
                            not isinstance(identifier, str)
                            or not ROW_ID.fullmatch(identifier)
                            or identifier in seen
                        ):
                            raise ValueError("invalid_ui_identifier")
                        seen.add(identifier)
            else:
                record = value.get("item")
                validate_row(record, page)
                if isinstance(record, dict) and "id" in record and record["id"] != body.get("id"):
                    raise ValueError("wrong_ui_record")
