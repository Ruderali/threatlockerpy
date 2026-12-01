"""Approval requests: the allow-listing request queue."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any, Optional

from threatlockerpy.exceptions import ValidationError
from threatlockerpy.mixins._base import MixinBase
from threatlockerpy.models import ApprovalRequest


class ApprovalRequestMixin(MixinBase):
    """List and inspect approval requests, and measure their turnaround.

    Read methods are safe. The decision methods (:meth:`approve_approval_request`,
    :meth:`reject_approval_request`) change what endpoints may run and are **high-risk**:
    agent tooling should only *prepare* a decision for a human to confirm.
    """

    def list_approval_requests(
        self,
        *,
        status_id: Optional[int] = None,
        search_text: Optional[str] = None,
        show_child_organizations: bool = True,
        request_type_id: Optional[int] = None,
        order_by: Optional[str] = None,
        ascending: bool = False,
        page_size: Optional[int] = None,
        max_items: Optional[int] = None,
    ) -> Iterator[ApprovalRequest]:
        """Iterate approval requests (``ApprovalRequestGetByParameters``).

        Args:
            status_id: Status code to filter on. The spec mirror does not document the
                values; check them against your portal (``None`` sends no filter).
            search_text: Free-text filter (path, hostname, username).
            show_child_organizations: Include requests from child organizations.
            request_type_id: Request type code (application, storage, ...).
            order_by: Sort field name.
            ascending: Sort direction (newest first by default).
            page_size: Records per request.
            max_items: Stop after this many requests.
        """
        body: dict[str, Any] = {
            "statusId": status_id,
            "searchText": search_text or "",
            "showChildOrganizations": show_child_organizations,
            "requestTypeId": request_type_id,
            "orderBy": order_by,
            "isAscending": ascending,
        }
        for item in self._search(
            "/ApprovalRequest/ApprovalRequestGetByParameters",
            body,
            page_size=page_size,
            max_items=max_items,
        ):
            yield ApprovalRequest.parse(item)

    def get_approval_request(self, approval_request_id: str) -> ApprovalRequest:
        """Get one request with its workflow timestamps (``ApprovalRequestGetById``)."""
        data = self.get(
            "/ApprovalRequest/ApprovalRequestGetById",
            params={"approvalRequestId": approval_request_id},
        )
        return ApprovalRequest.parse(data or {})

    def count_pending_approval_requests(self, include_child_organizations: bool = True) -> int:
        """Number of pending requests (``ApprovalRequestGetCount``)."""
        data = self.get(
            "/ApprovalRequest/ApprovalRequestGetCount",
            params={"includeChildOrganizations": str(include_child_organizations).lower()},
        )
        if isinstance(data, dict):
            data = data.get("count", data.get("pendingCount", 0))
        try:
            return int(data or 0)
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"Unexpected count payload: {data!r}") from exc

    def get_permit_application(self, approval_request_id: str) -> dict[str, Any]:
        """Return the pre-filled permit form for a request (``...GetPermitApplicationById``).

        This is read-only. It is the starting point for preparing an approval: review and
        edit the returned ``PermitApplicationDto``, then hand it to a human (or to
        :meth:`approve_approval_request`).
        """
        data = self.get(
            "/ApprovalRequest/ApprovalRequestGetPermitApplicationById",
            params={"approvalRequestId": approval_request_id},
        )
        return data or {}

    @staticmethod
    def turnaround_seconds(requests: Iterable[ApprovalRequest]) -> list[float]:
        """Turnaround in seconds for each decided request (undecided ones are skipped)."""
        out = []
        for req in requests:
            delta = req.turnaround
            if delta is not None:
                out.append(delta.total_seconds())
        return out

    # ------------------------------------------------------------------ high-risk writes

    def take_ownership_of_approval_request(self, approval_request: dict[str, Any]) -> Any:
        """Assign a request to the API user (``ApprovalRequestUpdateForTakeOwnership``).

        Takes the request payload (``ApprovalRequest.raw``) as the spec sends the whole DTO.
        Changes who the request is assigned to.
        """
        return self.post(
            "/ApprovalRequest/ApprovalRequestUpdateForTakeOwnership", json=approval_request
        )

    def approve_approval_request(self, permit_application: dict[str, Any]) -> Any:
        """**HIGH RISK.** Permit the application (``ApprovalRequestPermitApplication``).

        This creates or changes an allow policy, so software that was blocked will run.
        Build ``permit_application`` from :meth:`get_permit_application`, have a human
        review it, and only then call this. Agent tooling must not call it unattended.
        """
        return self.post(
            "/ApprovalRequest/ApprovalRequestPermitApplication", json=permit_application
        )

    def reject_approval_request(
        self,
        approval_requests: Iterable[dict[str, Any]],
        *,
        reason: str,
        notify: bool = True,
        response_subject: Optional[str] = None,
    ) -> Any:
        """**HIGH RISK.** Reject requests (``ApprovalRequestUpdateForReject``).

        Args:
            approval_requests: Request payloads (``ApprovalRequest.raw``) to reject.
            reason: Rejection reason, shown to the requester when ``notify`` is set.
            notify: Email the requester.
            response_subject: Subject line for the notification.
        """
        body: dict[str, Any] = {
            "approvalRequestDtos": list(approval_requests),
            "rejectReason": reason,
            "responseReason": reason,
            "responseSubject": response_subject,
            "notifyOnResponse": notify,
        }
        return self.post("/ApprovalRequest/ApprovalRequestUpdateForReject", json=body)
