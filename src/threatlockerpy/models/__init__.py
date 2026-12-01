"""Dataclass models for Portal API payloads.

Field names follow the third-party spec mirror. Payloads are parsed tolerantly (unknown keys
are ignored, missing ones default to ``None``) because the mirror has not yet been checked
against the vendor's authenticated export. The full payload is kept on ``raw``.
"""

from threatlockerpy.models.action_log import ActionLogEntry, SystemAuditEntry
from threatlockerpy.models.application import Application
from threatlockerpy.models.approval_request import ApprovalRequest, ApprovalRequestTimer
from threatlockerpy.models.computer import Computer
from threatlockerpy.models.organization import Organization

__all__ = [
    "ActionLogEntry",
    "Application",
    "ApprovalRequest",
    "ApprovalRequestTimer",
    "Computer",
    "Organization",
    "SystemAuditEntry",
]
