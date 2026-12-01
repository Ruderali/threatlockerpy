"""Action log and system audit models."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from mspcore import model_field

from threatlockerpy.models._base import ThreatLockerModel


@dataclass
class ActionLogEntry(ThreatLockerModel):
    """One endpoint action (execute, install, network, ...) and its policy verdict.

    ``action_id``: 1 Permit, 2 Deny, 3 Deny with option to request, 4 Install mode,
    5 Missing core files, 6 Ringfenced.
    """

    action_log_id: Optional[int] = None
    date_time: Optional[datetime] = None
    organization_id: Optional[str] = None
    organization_name: Optional[str] = None
    computer_id: Optional[str] = None
    hostname: Optional[str] = None
    username: Optional[str] = None
    full_path: Optional[str] = None
    process_path: Optional[str] = None
    hash: Optional[str] = None
    sha256: Optional[str] = model_field(alias="sha256Hash", default=None)
    action_type: Optional[str] = None
    action_id: Optional[int] = None
    action: Optional[str] = None
    policy_id: Optional[str] = None
    policy_name: Optional[str] = None
    application_id: Optional[str] = None
    application_name: Optional[str] = None


@dataclass
class SystemAuditEntry(ThreatLockerModel):
    """One portal administration event (logins, policy changes, approvals)."""

    system_audit_id: Optional[str] = None
    date_time: Optional[datetime] = None
    username: Optional[str] = None
    email_address: Optional[str] = None
    action: Optional[str] = None
    effective_action: Optional[str] = None
    details: Optional[str] = None
    ip_address: Optional[str] = None
    organization_id: Optional[str] = None
    organization_name: Optional[str] = None
