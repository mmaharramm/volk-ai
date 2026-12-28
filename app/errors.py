"""The error that pages and API answers show to people."""
from __future__ import annotations

from typing import Any


class ServiceError(ValueError):
    def __init__(self, message: str, status_code: int = 400, code: str = "", extra: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code  # for pages that offer a way on, so they need not read the sentence
        self.extra = extra or {}


def case_closed() -> ServiceError:
    return ServiceError("This case is closed, so nothing can be added or changed. Reopen it first.", 409, "case_closed")
