"""Display command adapter (main/display_ctrl.cpp)."""

from __future__ import annotations

from ..errors import ValidationError
from .base import AssetJob, Command, OutboundCommand


class DisplayCommand(Command):
    suffix = "display"

    def from_image(
        self,
        data: bytes,
        filename_hint: str = "telegram.jpg",
        *,
        threshold: int = 128,
        invert: bool = False,
        dither: bool = False,
    ) -> OutboundCommand:
        if not data:
            raise ValidationError("The uploaded image was empty.")
        payload = {"download": "", "filename": ""}
        asset = AssetJob(
            kind="image",
            data=data,
            filename_hint=filename_hint,
            options={
                "threshold": threshold,
                "invert": invert,
                "dither": dither,
            },
        )
        return OutboundCommand(self.suffix, payload, asset)

    def validate(self, payload: dict) -> None:
        super().validate(payload)
        download = payload.get("download")
        filename = payload.get("filename")
        if not isinstance(download, str) or not isinstance(filename, str):
            raise ValidationError("display requires string download and filename.")
        if download and not download.startswith("h"):
            raise ValidationError("display download must be an http(s) URL.")
        if not filename:
            raise ValidationError("display requires a filename.")
