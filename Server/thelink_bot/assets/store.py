"""Filesystem storage for binaries served by Nginx."""

from __future__ import annotations

import logging
import os
import re
import secrets
import time
from pathlib import Path
from urllib.parse import quote

from ..errors import AssetError

logger = logging.getLogger(__name__)

_SAFE_PREFIX_RE = re.compile(r"[A-Za-z0-9_-]{1,12}")


class AssetStore:
    """Writes unique filenames; the device caches by name and never re-fetches."""

    def __init__(self, directory: Path | str, base_url: str) -> None:
        self.directory = Path(directory)
        self.base_url = base_url.rstrip("/")

    def ensure(self) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise AssetError(
                "Cannot create image directory %s: %s" % (self.directory, exc)
            ) from exc
        if not os.access(self.directory, os.W_OK):
            raise AssetError("Image directory %s is not writable" % self.directory)

    def write(self, data: bytes, extension: str, prefix: str = "tg") -> str:
        if not data:
            raise AssetError("Refusing to store an empty file.")
        suffix = extension if extension.startswith(".") else "." + extension
        safe_prefix = prefix if _SAFE_PREFIX_RE.fullmatch(prefix) else "tg"
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        filename = "%s-%s-%s%s" % (
            safe_prefix,
            stamp,
            secrets.token_hex(8),
            suffix,
        )
        target = self.directory / filename
        temporary = self.directory / (filename + ".part")
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            with open(temporary, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, target)
        except OSError as exc:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise AssetError("Could not save uploaded file: %s" % exc) from exc
        logger.info("Stored asset %s (%d bytes)", target, len(data))
        return filename

    def public_url(self, filename: str) -> str:
        return "%s/%s" % (self.base_url, quote(filename))

    def cleanup(
        self, max_age_days: int, suffixes: tuple[str, ...] = (".bin", ".pcm")
    ) -> int:
        cutoff = time.time() - max_age_days * 86400
        removed = 0
        if not self.directory.is_dir():
            return 0
        for entry in self.directory.iterdir():
            if not entry.is_file() or entry.suffix.lower() not in suffixes:
                continue
            if not entry.name.startswith("tg-"):
                continue
            try:
                if entry.stat().st_mtime < cutoff:
                    entry.unlink()
                    removed += 1
            except OSError:
                logger.warning("Could not remove old asset %s", entry)
        if removed:
            logger.info("Removed %d expired assets", removed)
        return removed
