"""RGB LED command adapter (main/led_ctrl.cpp)."""

from __future__ import annotations

from ..errors import ValidationError
from ..validation import PATTERNS, clamp_int, unknown_keys, validate_color
from .base import Command, OutboundCommand

_ALLOWED = ("enable", "pattern", "color", "brightness")


class RgbCommand(Command):
    suffix = "rgb"

    def build(
        self,
        *,
        enable: bool | None = None,
        pattern: str | None = None,
        color: str | None = None,
        brightness: int | None = None,
    ) -> OutboundCommand:
        payload: dict = {}
        if enable is not None:
            payload["enable"] = bool(enable)
        if pattern is not None:
            payload["pattern"] = pattern
            if enable is None:
                payload["enable"] = True
        if color is not None:
            payload["color"] = color
        if brightness is not None:
            payload["brightness"] = brightness
        if not payload:
            raise ValidationError("Choose at least one RGB setting to send.")
        self.validate(payload)
        return OutboundCommand(self.suffix, payload)

    def validate(self, payload: dict) -> None:
        super().validate(payload)
        if not payload:
            raise ValidationError("rgb command needs at least one field.")
        extra = unknown_keys(payload, _ALLOWED)
        if extra:
            raise ValidationError("Unsupported rgb keys: %s" % ", ".join(extra))
        if "enable" in payload and not isinstance(payload["enable"], bool):
            raise ValidationError("enable must be true or false.")
        if "pattern" in payload and payload["pattern"] not in PATTERNS:
            raise ValidationError(
                "Unknown pattern '%s'; choose one of: %s"
                % (payload["pattern"], ", ".join(PATTERNS))
            )
        if "color" in payload:
            payload["color"] = validate_color(str(payload["color"]))
        if "brightness" in payload:
            payload["brightness"] = clamp_int(
                payload["brightness"], 0, 100, "brightness"
            )
