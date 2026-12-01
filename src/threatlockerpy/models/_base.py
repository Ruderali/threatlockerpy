"""Shared model base."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, TypeVar

from mspcore import FromDictMixin

T = TypeVar("T", bound="ThreatLockerModel")


@dataclass
class ThreatLockerModel(FromDictMixin):
    """Base for models: tolerant ``from_dict`` that also keeps the original payload on ``raw``.

    ``raw`` is keyword-only so subclasses can declare ordinary defaulted fields.
    """

    @classmethod
    def parse(cls: type[T], data: Mapping[str, Any]) -> T:
        """``from_dict`` plus ``raw`` set to a copy of the payload."""
        obj = cls.from_dict(data)
        object.__setattr__(obj, "raw", dict(data))
        return obj

    @classmethod
    def parse_list(cls: type[T], items: Any) -> list[T]:
        """Parse a list of payloads; ``None`` gives an empty list."""
        return [cls.parse(item) for item in items or [] if isinstance(item, Mapping)]

    @property
    def payload(self) -> dict[str, Any]:
        """The original API payload (empty if built by hand)."""
        return getattr(self, "raw", {})


# ``field`` is re-exported for model modules that need default factories.
__all__ = ["ThreatLockerModel", "field"]
