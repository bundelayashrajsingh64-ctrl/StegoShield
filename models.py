"""
StegoShield / core/models.py
Shared exceptions and the small "Check" record that every security layer reports.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional


class StegoShieldError(Exception):
    """Base class for every StegoShield error."""


class CapacityError(StegoShieldError):
    """The message does not fit inside the chosen image."""


class NoHiddenDataError(StegoShieldError):
    """No StegoShield payload could be found in the image."""


@dataclass
class Check:
    """Result of one security layer. ok: True = passed, False = failed, None = skipped."""
    name: str
    ok: Optional[bool]
    detail: str = ""


class VerificationFailed(StegoShieldError):
    """A security layer rejected the data. Carries every check performed so far."""

    def __init__(self, message: str, checks: List[Check]):
        super().__init__(message)
        self.checks = checks
