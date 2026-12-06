"""Notification command adapter (main/led_ctrl.cpp)."""

from __future__ import annotations

from ..errors import ValidationError
from ..validation import PATTERNS, validate_pattern
from .base import Command, OutboundCommand


class NotificationCommand(Command):
    suffix = "notification"

    def build(self, pattern: str) -> OutboundCommand:
        payload = {"message": validate_pattern(pattern)}
        self.validate(payload)
        return OutboundCommand(self.suffix, payload)

    def validate(self, payload: dict) -> None:
        super().validate(payload)
        message = payload.get("message")
        if not isinstance(message, str) or message not in PATTERNS:
            raise ValidationError(
                "Notification message must be one of: %s" % ", ".join(PATTERNS)
            )
