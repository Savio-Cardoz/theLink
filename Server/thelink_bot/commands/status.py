"""Status request adapter (main/status_ctrl.cpp)."""

from __future__ import annotations

from .base import Command, OutboundCommand


class StatusCommand(Command):
    suffix = "status"

    def build(self) -> OutboundCommand:
        payload: dict = {}
        self.validate(payload)
        return OutboundCommand(self.suffix, payload)
