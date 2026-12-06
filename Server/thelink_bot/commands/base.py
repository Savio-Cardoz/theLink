"""Shared types for command adapters.

Firmware handlers parse root-level JSON fields (see main/led_ctrl.cpp,
main/display_ctrl.cpp), so payloads are flat dictionaries.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..errors import ValidationError


@dataclass
class AssetJob:
    """A binary that must be stored before the MQTT payload is complete."""

    kind: str
    data: bytes
    filename_hint: str = ""
    options: dict = field(default_factory=dict)
    prepared: bytes | None = None


@dataclass
class OutboundCommand:
    suffix: str
    payload: dict
    asset: AssetJob | None = None


class Command:
    suffix: str = ""

    def validate(self, payload: dict) -> None:
        if not isinstance(payload, dict):
            raise ValidationError("Command payload must be an object.")
