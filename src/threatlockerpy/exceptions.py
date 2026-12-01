"""ThreatLocker exception tree.

Every class subclasses both :class:`ThreatLockerError` and the matching ``mspcore`` class, so
callers can catch either ``threatlockerpy.NotFoundError`` or ``mspcore.NotFoundError``.
"""

from __future__ import annotations

import mspcore

__all__ = [
    "ThreatLockerError",
    "AuthenticationError",
    "ForbiddenError",
    "APIError",
    "NotFoundError",
    "RateLimitError",
    "ServerError",
    "ValidationError",
    "ConfigurationError",
    "ERROR_MAP",
]


class ThreatLockerError(mspcore.MSPError):
    """Base class for every error raised by threatlockerpy."""


class APIError(ThreatLockerError, mspcore.APIError):
    """The Portal API returned an error status."""


class AuthenticationError(ThreatLockerError, mspcore.AuthenticationError):
    """401: the API token is missing, wrong or expired (tokens expire after inactivity)."""


class ForbiddenError(ThreatLockerError, mspcore.ForbiddenError):
    """403: the API user's role does not allow this call, or the organization is out of scope."""


class NotFoundError(APIError, mspcore.NotFoundError):
    """404: no such record (or the wrong instance host)."""


class RateLimitError(APIError, mspcore.RateLimitError):
    """429: too many requests, after retries were exhausted."""


class ServerError(APIError, mspcore.ServerError):
    """5xx from the Portal API."""


class ValidationError(ThreatLockerError, mspcore.ValidationError):
    """Bad input caught client-side, or a response that could not be parsed."""


class ConfigurationError(ThreatLockerError, mspcore.ConfigurationError):
    """Missing or invalid client configuration (token, instance, base URL)."""


ERROR_MAP = mspcore.build_error_map(
    ThreatLockerError,
    APIError,
    AuthenticationError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
    ServerError,
    ValidationError,
    ConfigurationError,
)
