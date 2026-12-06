"""Command adapters keyed by firmware topic suffix."""

from __future__ import annotations

from .audio import AudioCommand
from .display import DisplayCommand
from .notification import NotificationCommand
from .rgb import RgbCommand
from .status import StatusCommand

__all__ = [
    "AudioCommand",
    "DisplayCommand",
    "NotificationCommand",
    "RgbCommand",
    "StatusCommand",
    "default_commands",
]


def default_commands() -> list:
    return [
        DisplayCommand(),
        RgbCommand(),
        NotificationCommand(),
        AudioCommand(),
        StatusCommand(),
    ]
