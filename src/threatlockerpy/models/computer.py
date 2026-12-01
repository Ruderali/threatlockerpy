"""Computer (agent endpoint) model."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from mspcore import model_field

from threatlockerpy.models._base import ThreatLockerModel


@dataclass
class Computer(ThreatLockerModel):
    """An endpoint running the ThreatLocker agent.

    The spec mirror declares no response schema for ``ComputerGetByAllParameters``. These
    fields come from its filter and sort options and need checking against real payloads.
    ``mode`` is the computer mode (``Secure``, ``Installation``, ``Learning``, ``MonitorOnly``).
    """

    computer_id: Optional[str] = None
    computer_name: Optional[str] = None
    organization_id: Optional[str] = None
    organization_name: Optional[str] = None
    computer_group_id: Optional[str] = None
    group: Optional[str] = None
    mode: Optional[str] = model_field(alias="action", default=None)
    threatlocker_version: Optional[str] = model_field(alias="threatLockerVersion", default=None)
    update_channel: Optional[str] = None
    os_type: Optional[int] = None
    last_checkin: Optional[datetime] = None
    computer_install_date: Optional[datetime] = None
    denied_count_three_days: Optional[int] = None
