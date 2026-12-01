"""Organization (tenant) model."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from mspcore import model_field

from threatlockerpy.models._base import ThreatLockerModel


@dataclass
class Organization(ThreatLockerModel):
    """A ThreatLocker organization. Parent (MSP) organizations manage child organizations."""

    organization_id: Optional[str] = None
    name: Optional[str] = model_field(alias="displayName", default=None)
