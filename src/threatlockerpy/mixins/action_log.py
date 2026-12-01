"""The unified action log (endpoint events) and the system audit (portal events)."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from datetime import date, datetime
from typing import Any, Optional, Union

from threatlockerpy.mixins._base import MixinBase, iso
from threatlockerpy.models import ActionLogEntry, SystemAuditEntry

DateLike = Union[datetime, date, str]


class ActionLogMixin(MixinBase):
    """Query what endpoints did (action log) and what admins did (system audit)."""

    def list_action_log(
        self,
        start: DateLike,
        end: DateLike,
        *,
        action_id: Optional[int] = None,
        action_types: Optional[Sequence[str]] = None,
        hostname: Optional[str] = None,
        username: Optional[str] = None,
        full_path: Optional[str] = None,
        show_child_organizations: bool = False,
        page_size: Optional[int] = None,
        max_items: Optional[int] = None,
    ) -> Iterator[ActionLogEntry]:
        """Iterate action log entries (``ActionLogGetByParametersV2``).

        Args:
            start, end: Time window (datetimes, dates or ISO strings).
            action_id: 1 Permit, 2 Deny, 3 Deny with option to request, 4 Install mode,
                5 Missing core files, 6 Ringfenced, 7 Any deny.
            action_types: ``execute``, ``install``, ``network``, ``registry``, ``read``,
                ``write``, ``move``, ``delete``, ``baseline``, ``powershell``, ``elevate``,
                ``configuration``, ``dns``.
            hostname, username, full_path: Filters (the portal treats them as "contains").
            show_child_organizations: Include child organizations.
            page_size: Records per request.
            max_items: Stop after this many entries.
        """
        body: dict[str, Any] = {
            "startDate": iso(start),
            "endDate": iso(end),
            "actionId": action_id,
            "actionTypes": list(action_types) if action_types else None,
            "hostname": hostname,
            "username": username,
            "fullPath": full_path,
            "showChildOrganizations": show_child_organizations,
            "sortBy": "dateTime",
            "sortDescending": True,
        }
        for item in self._search(
            "/ActionLog/ActionLogGetByParametersV2",
            body,
            page_size=page_size,
            max_items=max_items,
            headers={"usenewsearch": "true"},
        ):
            yield ActionLogEntry.parse(item)

    def get_action_log_entry(self, action_log_id: Union[int, str]) -> ActionLogEntry:
        """Get one action log entry (``ActionLogGetByIdV2``)."""
        data = self.get("/ActionLog/ActionLogGetByIdV2", params={"actionLogId": action_log_id})
        return ActionLogEntry.parse(data or {})

    def get_file_history(self, **params: Any) -> Any:
        """File history across the estate (``ActionLogGetAllForFileHistoryV2``). Raw JSON.

        Pass the query parameters from the spec as keyword arguments (e.g. ``hash=...``).
        """
        return self.get("/ActionLog/ActionLogGetAllForFileHistoryV2", params=params)

    def list_system_audit(
        self,
        start: DateLike,
        end: DateLike,
        *,
        username: Optional[str] = None,
        action: Optional[str] = None,
        details: Optional[str] = None,
        view_child_organizations: bool = False,
        page_size: Optional[int] = None,
        max_items: Optional[int] = None,
    ) -> Iterator[SystemAuditEntry]:
        """Iterate portal audit records (``SystemAuditGetByParameters``).

        Text filters are wildcard searches: ``*`` is a wildcard, otherwise "contains".
        """
        body: dict[str, Any] = {
            "startDate": iso(start),
            "endDate": iso(end),
            "username": username,
            "action": action,
            "details": details,
            "viewChildOrganizations": view_child_organizations,
        }
        for item in self._search(
            "/SystemAudit/SystemAuditGetByParameters",
            body,
            page_size=page_size,
            max_items=max_items,
        ):
            yield SystemAuditEntry.parse(item)
