"""Typing base for mixins: what they expect from the composed client."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date, datetime
from typing import TYPE_CHECKING, Any, Optional, Union

if TYPE_CHECKING:
    from mspcore import PagePaginator


def iso(value: Union[datetime, date, str, None]) -> Optional[str]:
    """Format a date filter the way the Portal API expects (ISO 8601)."""
    if value is None or isinstance(value, str):
        return value
    return value.isoformat()


class MixinBase:
    """Declares the client helpers mixins call. Implemented by ``ThreatLockerClient``."""

    if TYPE_CHECKING:

        def get(self, path: str, params: Optional[Mapping[str, Any]] = None, **kw: Any) -> Any: ...

        def post(self, path: str, json: Any = None, **kw: Any) -> Any: ...

        def _search(
            self,
            path: str,
            body: Mapping[str, Any],
            *,
            page_size: Optional[int] = None,
            max_items: Optional[int] = None,
            max_pages: Optional[int] = None,
            headers: Optional[Mapping[str, str]] = None,
        ) -> PagePaginator: ...
