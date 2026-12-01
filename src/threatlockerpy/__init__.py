"""Python client for the ThreatLocker Portal API."""

import logging

from threatlockerpy._version import __version__
from threatlockerpy.client import ThreatLockerClient, instance_base_url
from threatlockerpy.exceptions import (
    APIError,
    AuthenticationError,
    ConfigurationError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
    ServerError,
    ThreatLockerError,
    ValidationError,
)
from threatlockerpy.models import (
    ActionLogEntry,
    Application,
    ApprovalRequest,
    ApprovalRequestTimer,
    Computer,
    Organization,
    SystemAuditEntry,
)

logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = [
    "__version__",
    "ThreatLockerClient",
    "instance_base_url",
    # exceptions
    "ThreatLockerError",
    "APIError",
    "AuthenticationError",
    "ForbiddenError",
    "NotFoundError",
    "RateLimitError",
    "ServerError",
    "ValidationError",
    "ConfigurationError",
    # models
    "ActionLogEntry",
    "Application",
    "ApprovalRequest",
    "ApprovalRequestTimer",
    "Computer",
    "Organization",
    "SystemAuditEntry",
]
