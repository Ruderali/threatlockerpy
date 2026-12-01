"""The ThreatLocker Portal API client."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any, Optional, Union

from mspcore import HeaderAuth, HTTPClient, PagePaginator, SecretString

from threatlockerpy._version import __version__
from threatlockerpy.exceptions import ERROR_MAP, ConfigurationError
from threatlockerpy.mixins import (
    ActionLogMixin,
    ApplicationMixin,
    ApprovalRequestMixin,
    ComputerMixin,
    OrganizationMixin,
)

__all__ = ["ThreatLockerClient", "instance_base_url"]

MANAGED_ORG_HEADER = "ManagedOrganizationId"
OVERRIDE_ORG_HEADER = "OverrideManagedOrganizationId"

#: Keys a list payload has been seen under, tried in order when a response is an object.
_LIST_KEYS = ("items", "data", "results", "records", "value")


def instance_base_url(instance: str) -> str:
    """Return the Portal API root for an instance name, e.g. ``"g"`` or ``"eu1"``.

    The instance is shown in the portal, in brackets next to the "ThreatLocker Access" header.
    """
    instance = instance.strip().lower().strip(".")
    if not instance:
        raise ConfigurationError("instance must not be empty")
    return f"https://portalapi.{instance}.threatlocker.com/portalapi"


def _extract_items(body: Any) -> list[Any]:
    """Pull the record list out of a search response (bare list or wrapped object)."""
    if body is None:
        return []
    if isinstance(body, list):
        return body
    if isinstance(body, Mapping):
        for key in _LIST_KEYS:
            value = body.get(key)
            if isinstance(value, list):
                return value
    return []


class ThreatLockerClient(
    OrganizationMixin,
    ComputerMixin,
    ApprovalRequestMixin,
    ApplicationMixin,
    ActionLogMixin,
    HTTPClient,
):
    """Client for the ThreatLocker Portal API.

    Args:
        api_key: The API user token. It is sent as-is in ``Authorization`` (no ``Bearer``).
        instance: The portal instance name (``"g"``, ``"eu1"``, ...). Builds the host
            ``https://portalapi.<instance>.threatlocker.com/portalapi``.
        base_url: Full API root, instead of ``instance`` (for proxies and tests).
        organization_id: Default ``ManagedOrganizationId`` sent on every request. Leave it
            unset to act on the organization the API user belongs to.
        **kwargs: Passed to :class:`mspcore.HTTPClient` (``timeout``, ``max_retries``, ...).

    Example:
        >>> client = ThreatLockerClient(api_key="...", instance="g")  # doctest: +SKIP
        >>> for req in client.list_approval_requests(status_id=1):  # doctest: +SKIP
        ...     print(req.hostname, req.path)
    """

    error_map = ERROR_MAP
    env_prefix = "THREATLOCKER"
    env_vars = {
        "api_key": "API_KEY",
        "instance": "INSTANCE",
        "base_url": "BASE_URL",
        "organization_id": "ORGANIZATION_ID",
        "timeout": "TIMEOUT",
        "max_retries": "MAX_RETRIES",
    }
    env_required = ("api_key",)
    user_agent = f"threatlockerpy/{__version__}"

    #: Default page size for ``...GetByParameters`` searches.
    page_size: int = 100

    def __init__(
        self,
        api_key: Union[str, SecretString],
        instance: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
        organization_id: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        if not api_key:
            raise ConfigurationError("api_key is required")
        if base_url is None:
            if not instance:
                raise ConfigurationError("Pass instance (e.g. 'g') or base_url")
            base_url = instance_base_url(instance)
        self.api_key = SecretString(api_key)
        self.instance = instance
        super().__init__(base_url, HeaderAuth("Authorization", self.api_key), **kwargs)
        self.organization_id = organization_id

    # ------------------------------------------------------------------ org context

    @property
    def organization_id(self) -> Optional[str]:
        """The ``ManagedOrganizationId`` sent with every request, if any."""
        return self.session.headers.get(MANAGED_ORG_HEADER)  # type: ignore[return-value]

    @organization_id.setter
    def organization_id(self, value: Optional[str]) -> None:
        if value:
            self.session.headers[MANAGED_ORG_HEADER] = str(value)
        else:
            self.session.headers.pop(MANAGED_ORG_HEADER, None)

    @contextmanager
    def as_organization(self, organization_id: str) -> Iterator[ThreatLockerClient]:
        """Temporarily act on a child organization.

        Sends both ``ManagedOrganizationId`` and ``OverrideManagedOrganizationId`` inside the
        block and restores the previous values afterwards. Not thread-safe: use one client
        per thread if threads act on different organizations.

        Example:
            >>> with client.as_organization(child_id):  # doctest: +SKIP
            ...     computers = list(client.list_computers())
        """
        headers = self.session.headers
        saved = {h: headers.get(h) for h in (MANAGED_ORG_HEADER, OVERRIDE_ORG_HEADER)}
        headers[MANAGED_ORG_HEADER] = str(organization_id)
        headers[OVERRIDE_ORG_HEADER] = str(organization_id)
        try:
            yield self
        finally:
            for name, value in saved.items():
                if value is None:
                    headers.pop(name, None)
                else:
                    headers[name] = value

    # ------------------------------------------------------------------ paging

    def _search(
        self,
        path: str,
        body: Mapping[str, Any],
        *,
        page_size: Optional[int] = None,
        max_items: Optional[int] = None,
        max_pages: Optional[int] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> PagePaginator:
        """Page through a ``POST ...GetByParameters`` search.

        ThreatLocker takes ``pageNumber`` / ``pageSize`` in the JSON body, starting at 1, and
        documents no response envelope; paging stops on a short or empty page.
        """
        return PagePaginator(
            self,
            path,
            method="POST",
            json={k: v for k, v in body.items() if v is not None},
            page_param="pageNumber",
            size_param="pageSize",
            page_size=page_size or self.page_size,
            first_page=1,
            location="json",
            items_key=_extract_items,
            max_items=max_items,
            max_pages=max_pages,
            headers=headers,
        )
