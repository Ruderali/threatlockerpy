"""Organizations (tenants)."""

from __future__ import annotations

from typing import Any

from threatlockerpy.mixins._base import MixinBase
from threatlockerpy.models import Organization


class OrganizationMixin(MixinBase):
    """Organizations the API user can see.

    The public spec mirror has no dedicated child-organization list. ``list_organizations``
    uses ``OrganizationGetForMoveComputers``, which returns the organizations the user can
    move computers between (in practice, the managed child organizations). Check this
    against the authenticated spec export.

    To act on one organization, use :meth:`ThreatLockerClient.as_organization` or set
    ``client.organization_id``.
    """

    def list_organizations(self, search_text: str = "") -> list[Organization]:
        """List organizations visible to the API user, optionally filtered by name."""
        data = self.get(
            "/Organization/OrganizationGetForMoveComputers",
            params={"searchText": search_text},
        )
        return Organization.parse_list(data)

    def find_organization(self, name: str) -> Organization:
        """Return the one organization whose name matches ``name`` (case-insensitive).

        Raises:
            NotFoundError: No organization, or more than one, has that exact name.
        """
        from threatlockerpy.exceptions import NotFoundError

        wanted = name.strip().lower()
        matches = [o for o in self.list_organizations(name) if (o.name or "").lower() == wanted]
        if len(matches) != 1:
            raise NotFoundError(f"Expected one organization named {name!r}, found {len(matches)}")
        return matches[0]

    def get_organization_auth_key(self) -> Any:
        """Return the current organization's agent install key (``OrganizationGetAuthKeyById``).

        The spec takes no parameters, so the organization is the one in context: wrap the
        call in ``client.as_organization(...)`` to pick a child. The key installs agents
        into the organization, so treat it as a secret.
        """
        return self.get("/Organization/OrganizationGetAuthKeyById")
