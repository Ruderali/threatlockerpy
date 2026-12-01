"""Approval request models."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from mspcore import model_field

from threatlockerpy.models._base import ThreatLockerModel


@dataclass
class ApprovalRequestTimer(ThreatLockerModel):
    """Workflow timestamps for one approval request (``ApprovalRequestTimerDto``)."""

    approval_request_id: Optional[str] = None
    request_date: Optional[datetime] = None
    assigned_date: Optional[datetime] = None
    escalated_date: Optional[datetime] = None
    returned_date: Optional[datetime] = None
    reassigned_date: Optional[datetime] = None
    actioned_date: Optional[datetime] = None
    total_time_in_seconds: Optional[int] = None


@dataclass
class ApprovalRequest(ThreatLockerModel):
    """An end-user request to permit something ThreatLocker blocked.

    ``status_id`` is an integer code. The spec mirror does not document its values.
    """

    approval_request_id: Optional[str] = None
    status_id: Optional[int] = None
    date_time: Optional[datetime] = None
    action_date: Optional[datetime] = None
    organization_id: Optional[str] = None
    organization_name: Optional[str] = None
    computer_id: Optional[str] = None
    hostname: Optional[str] = None
    username: Optional[str] = None
    path: Optional[str] = None
    hash: Optional[str] = None
    requestor: Optional[str] = None
    requestor_reason: Optional[str] = None
    requestor_email_address: Optional[str] = None
    approved_by: Optional[str] = None
    assignee_username: Optional[str] = None
    ticket_id: Optional[str] = None
    comments: Optional[str] = None
    application_id: Optional[str] = None
    policy_id: Optional[str] = None
    timer: Optional[ApprovalRequestTimer] = model_field(
        alias="approvalRequestTimerDto", default=None
    )

    @property
    def requested_at(self) -> Optional[datetime]:
        """When the request was raised (timer ``requestDate``, else ``dateTime``)."""
        if self.timer and self.timer.request_date:
            return self.timer.request_date
        return self.date_time

    @property
    def decided_at(self) -> Optional[datetime]:
        """When the request was actioned (timer ``actionedDate``, else ``actionDate``)."""
        if self.timer and self.timer.actioned_date:
            return self.timer.actioned_date
        return self.action_date

    @property
    def is_decided(self) -> bool:
        """True once the request has an actioned timestamp."""
        return self.decided_at is not None

    @property
    def turnaround(self) -> Optional[timedelta]:
        """Time from request to decision, or ``None`` while the request is undecided.

        Uses the timer's ``totalTimeInSeconds`` when present, otherwise the timestamps.
        """
        if not self.is_decided:
            return None
        if self.timer and self.timer.total_time_in_seconds is not None:
            return timedelta(seconds=self.timer.total_time_in_seconds)
        start, end = self.requested_at, self.decided_at
        if start is None or end is None:
            return None
        return end - start
