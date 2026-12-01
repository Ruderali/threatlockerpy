"""Computers (agent endpoints)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Optional

from threatlockerpy.mixins._base import MixinBase
from threatlockerpy.models import Computer

#: Values accepted by ``list_computers(mode=...)``.
COMPUTER_MODES = ("Secure", "Installation", "Learning", "MonitorOnly")


class ComputerMixin(MixinBase):
    """Computers by organization, agent version, mode and last check-in."""

    def list_computers(
        self,
        *,
        search_text: Optional[str] = None,
        mode: Optional[str] = None,
        computer_group: Optional[str] = None,
        threatlocker_version: Optional[str] = None,
        child_organizations: bool = False,
        order_by: str = "computername",
        ascending: bool = True,
        show_deleted: bool = False,
        page_size: Optional[int] = None,
        max_items: Optional[int] = None,
    ) -> Iterator[Computer]:
        """Iterate computers (``ComputerGetByAllParameters``).

        Args:
            search_text: Free-text filter (computer name and friends).
            mode: ``"Secure"``, ``"Installation"``, ``"Learning"`` or ``"MonitorOnly"``.
                ``None`` returns every mode.
            computer_group: Computer group ID to filter on.
            threatlocker_version: Only computers on this agent version.
            child_organizations: Include computers in child organizations.
            order_by: ``computername``, ``group``, ``action``, ``lastcheckin``,
                ``computerinstalldate``, ``deniedcountthreedays``, ``updatechannel`` or
                ``threatlockerversion``.
            ascending: Sort direction.
            show_deleted: Include deleted computers.
            page_size: Records per request.
            max_items: Stop after this many computers.
        """
        body: dict[str, Any] = {
            "searchText": search_text or "",
            "computerGroup": computer_group,
            "orderBy": order_by,
            "isAscending": ascending,
            "childOrganizations": child_organizations,
            "showLastCheckIn": True,
            "showDeleted": show_deleted,
            "threatlockerVersion": threatlocker_version,
        }
        if mode:
            body["action"] = mode
            body["kindOfAction"] = "Computer Mode"
        for item in self._search(
            "/Computer/ComputerGetByAllParameters", body, page_size=page_size, max_items=max_items
        ):
            yield Computer.parse(item)

    def get_computer(self, computer_id: str) -> Computer:
        """Get one computer's details (``ComputerGetForEditById``)."""
        data = self.get("/Computer/ComputerGetForEditById", params={"computerId": computer_id})
        return Computer.parse(data or {})

    def get_agent_versions(self, include_child_organizations: bool = False) -> Any:
        """Agent versions in use (``ComputerGetThreatlockerVersions``). Returns raw JSON."""
        return self.get(
            "/Computer/ComputerGetThreatlockerVersions",
            params={"includeChildOrganizations": str(include_child_organizations).lower()},
        )

    def list_computer_checkins(
        self,
        computer_id: str,
        *,
        hide_heartbeat: bool = True,
        page_size: Optional[int] = None,
        max_items: Optional[int] = None,
    ) -> Iterator[dict[str, Any]]:
        """Iterate a computer's check-in history (``ComputerCheckinGetByParameters``), raw."""
        body = {"computerId": computer_id, "hideHeartbeat": hide_heartbeat}
        yield from self._search(
            "/ComputerCheckin/ComputerCheckinGetByParameters",
            body,
            page_size=page_size,
            max_items=max_items,
        )
