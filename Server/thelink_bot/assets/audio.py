"""Audio asset handling.

The firmware streams raw PCM straight into the codec (16 kHz, 2 channels,
16-bit signed little-endian) and never parses WAV headers, so v1 keeps upload
conversion disabled. To enable it, transcode the Telegram file to those exact
parameters before storing the bytes, e.g.:

    ffmpeg -i input.ogg -f s16le -ac 2 -ar 16000 -acodec pcm_s16le out.pcm

Then return the transcoded bytes from ``prepare`` and register the ``.pcm``
suffix with ``AssetStore``/Nginx.
"""

from __future__ import annotations

from ..errors import CommandUnavailable


class AudioAssetProcessor:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def prepare(self, data: bytes, *, filename_hint: str = "") -> bytes:
        if not self.enabled or not data:
            raise CommandUnavailable(
                "Audio upload conversion is not enabled yet. "
                "Use Audio -> Play a file already on the SD card."
            )
        raise CommandUnavailable(
            "Audio upload conversion is not implemented yet; "
            "use Audio -> Play an SD-card file."
        )
