"""Application model."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from threatlockerpy.models._base import ThreatLockerModel


@dataclass
class Application(ThreatLockerModel):
    """A software definition (files, certificates, hashes) that policies act on.

    ``os_type``: 1 Windows, 2 macOS, 3 Linux.
    """

    application_id: Optional[str] = None
    name: Optional[str] = None
    application_name: Optional[str] = None
    organization_id: Optional[str] = None
    organization_name: Optional[str] = None
    os_type: Optional[int] = None
    suggested_policy_id: Optional[str] = None
    status: Optional[int] = None
    is_maintained: Optional[bool] = None

    @property
    def display_name(self) -> Optional[str]:
        """``name`` or ``applicationName``, whichever the endpoint filled in."""
        return self.name or self.application_name
