"""Turn uploaded images into the 41,036-byte e-paper binary the device expects."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from types import ModuleType

from ..errors import AssetError, CommandUnavailable

EXPECTED_SIZE = 41036
_REPO_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_CONVERTER = _REPO_ROOT / "scripts" / "png_to_epaper.py"


def _load_converter() -> ModuleType:
    env_path = os.environ.get("EPAPER_CONVERTER")
    path = Path(env_path).expanduser() if env_path else _DEFAULT_CONVERTER
    if not path.is_file():
        raise CommandUnavailable(
            "Image converter not found at %s (set EPAPER_CONVERTER)." % path
        )
    name = "thelink_epaper_converter"
    module = sys.modules.get(name)
    if module is not None:
        return module
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise CommandUnavailable("Could not load image converter from %s." % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # pragma: no cover - depends on Pillow install
        sys.modules.pop(name, None)
        raise CommandUnavailable(
            "Image converter failed to load (is Pillow installed?): %s" % exc
        ) from exc
    return module


class ImageAssetProcessor:
    expected_size = EXPECTED_SIZE

    def prepare(
        self,
        data: bytes,
        *,
        threshold: int = 128,
        invert: bool = False,
        dither: bool = False,
    ) -> bytes:
        if not data:
            raise AssetError("The uploaded image was empty.")
        module = _load_converter()
        validation_error = getattr(module, "ImageValidationError", None)
        try:
            binary = module.convert_image_bytes(
                data, threshold=threshold, invert=invert, dither=dither
            )
        except Exception as exc:
            if validation_error is not None and isinstance(exc, validation_error):
                raise AssetError(str(exc)) from exc
            raise AssetError("Could not convert image: %s" % exc) from exc
        if len(binary) != EXPECTED_SIZE:
            raise AssetError(
                "Converter produced %d bytes, expected %d."
                % (len(binary), EXPECTED_SIZE)
            )
        return binary

    def preview_png(self, binary: bytes) -> bytes:
        module = _load_converter()
        render = getattr(module, "render_preview_png", None)
        if render is None:
            raise CommandUnavailable(
                "The image converter does not support previews."
            )
        validation_error = getattr(module, "ImageValidationError", None)
        try:
            return render(binary)
        except Exception as exc:
            if validation_error is not None and isinstance(exc, validation_error):
                raise AssetError(str(exc)) from exc
            raise AssetError("Could not render preview: %s" % exc) from exc
