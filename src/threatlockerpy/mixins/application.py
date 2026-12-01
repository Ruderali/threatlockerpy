"""Applications and policies, for application-control baselines."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Optional

from threatlockerpy.mixins._base import MixinBase
from threatlockerpy.models import Application


class ApplicationMixin(MixinBase):
    """Look up applications and the policies that reference them."""

    def find_matching_applications(
        self,
        *,
        hash: Optional[str] = None,
        sha256: Optional[str] = None,
        path: Optional[str] = None,
        process_path: Optional[str] = None,
        filename: Optional[str] = None,
        certs: Optional[Sequence[str]] = None,
        organization_ids: Optional[Sequence[str]] = None,
        os_type: int = 0,
    ) -> list[Application]:
        """Applications that match a file (``ApplicationGetMatchingList``).

        Args:
            hash, sha256, path, process_path, filename, certs: File identity to match.
            organization_ids: Organizations to search (default: the one in context).
            os_type: 0 all, 1 Windows, 2 macOS, 3 Linux.
        """
        body: dict[str, Any] = {
            "hash": hash,
            "sha256": sha256,
            "path": path,
            "processPath": process_path,
            "filename": filename,
            "certs": list(certs) if certs else None,
            "organizationIds": list(organization_ids) if organization_ids else None,
            "osType": os_type,
        }
        data = self.post(
            "/Application/ApplicationGetMatchingList",
            json={k: v for k, v in body.items() if v is not None},
        )
        return Application.parse_list(data)

    def get_application(self, application_id: str) -> Application:
        """Get one application (``ApplicationGetById``)."""
        data = self.get("/Application/ApplicationGetById", params={"applicationId": application_id})
        return Application.parse(data or {})

    def get_application_research(self, application_id: str) -> Any:
        """Vendor research details for an application (``ApplicationGetResearchDetailsById``)."""
        return self.get(
            "/Application/ApplicationGetResearchDetailsById",
            params={"applicationId": application_id},
        )

    def get_policy(self, policy_id: str) -> dict[str, Any]:
        """Get one policy (``PolicyGetById``). Returns raw JSON.

        The public spec mirror has no policy list or search. Policy create and edit are out
        of scope for this library.
        """
        return self.get("/Policy/PolicyGetById", params={"policyId": policy_id}) or {}
