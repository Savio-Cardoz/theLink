"""Validation helpers shared by the command adapters and the store."""

from __future__ import annotations

import re
from typing import Iterable

from .errors import ValidationError

# The firmware maps exactly these seven names; anything else falls back to
# solid_color (see components/led_strip/rgb_led_strip.h).
PATTERNS = (
    "off",
    "solid_color",
    "rainbow_cycle",
    "theater_chase",
    "color_wipe",
    "scanner",
    "fade",
)

# Inline-keyboard colour presets, sent as #RRGGBB.
COLOR_PRESETS = {
    "Red": "#FF0000",
    "Green": "#00FF00",
    "Blue": "#0000FF",
    "White": "#FFFFFF",
    "Warm": "#FFA500",
    "Purple": "#8000FF",
}

BRIGHTNESS_PRESETS = (25, 50, 75, 100)

_DEVICE_ID_RE = re.compile(r"[0-9A-Fa-f]{12}")
_FILENAME_RE = re.compile(r"[A-Za-z0-9._-]{1,63}")
_HEX_COLOR_RE = re.compile(r"#?[0-9A-Fa-f]{6}")


def normalize_device_id(value: str) -> str:
    """Return the uppercase 12-hex device ID or raise ValidationError."""
    candidate = (value or "").strip()
    if not _DEVICE_ID_RE.fullmatch(candidate):
        raise ValidationError(
            "Device ID must be the 12-character hex MAC shown in the boot log "
            "(for example 0A1B2C3D4E5F)."
        )
    return candidate.upper()


def validate_filename(value: str) -> str:
    """Validate an SD-card filename safe for /sdcard/<name>."""
    candidate = (value or "").strip()
    if not _FILENAME_RE.fullmatch(candidate):
        raise ValidationError(
            "Filename must be 1-63 characters of letters, digits, dot, "
            "underscore or dash (for example alert.wav)."
        )
    return candidate


def validate_pattern(value: str) -> str:
    candidate = (value or "").strip()
    if candidate not in PATTERNS:
        raise ValidationError(
            "Unknown pattern '%s'. Use one of: %s"
            % (candidate, ", ".join(PATTERNS))
        )
    return candidate


def validate_color(value: str) -> str:
    candidate = (value or "").strip()
    if not _HEX_COLOR_RE.fullmatch(candidate):
        raise ValidationError("Colour must be a hex value such as #FF0000.")
    if not candidate.startswith("#"):
        candidate = "#" + candidate
    return candidate.upper()


def clamp_int(value, low: int, high: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("%s must be an integer." % field)
    if value < low or value > high:
        raise ValidationError(
            "%s must be between %d and %d (got %d)." % (field, low, high, value)
        )
    return value


def unknown_keys(payload: dict, allowed: Iterable[str]) -> list[str]:
    return sorted(set(payload) - set(allowed))
