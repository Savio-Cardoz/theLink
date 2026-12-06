"""Audio command adapter (main/audio_ctrl.cpp)."""

from __future__ import annotations

from ..errors import ValidationError
from ..validation import clamp_int, validate_filename
from .base import AssetJob, Command, OutboundCommand


class AudioCommand(Command):
    suffix = "audio"

    def build_play(self, filename: str, *, volume: int | None = None) -> OutboundCommand:
        payload = {"download": "", "filename": validate_filename(filename)}
        if volume is not None:
            payload["volume"] = clamp_int(volume, 0, 100, "volume")
        self.validate(payload)
        return OutboundCommand(self.suffix, payload)

    def from_upload(
        self,
        data: bytes,
        filename_hint: str = "telegram",
        *,
        volume: int | None = None,
    ) -> OutboundCommand:
        if not data:
            raise ValidationError("The uploaded audio was empty.")
        payload = {"download": "", "filename": ""}
        if volume is not None:
            payload["volume"] = clamp_int(volume, 0, 100, "volume")
        asset = AssetJob(kind="audio", data=data, filename_hint=filename_hint)
        return OutboundCommand(self.suffix, payload, asset)

    def validate(self, payload: dict) -> None:
        super().validate(payload)
        download = payload.get("download")
        filename = payload.get("filename")
        if not isinstance(download, str) or not isinstance(filename, str):
            raise ValidationError("audio requires string download and filename.")
        if download and not download.startswith("h"):
            raise ValidationError("audio download must be an http(s) URL.")
        if not filename:
            raise ValidationError("audio requires a filename.")
        validate_filename(filename)
        if "volume" in payload:
            payload["volume"] = clamp_int(payload["volume"], 0, 100, "volume")
