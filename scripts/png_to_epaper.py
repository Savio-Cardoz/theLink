#!/usr/bin/env python3
"""
Convert an image to a 200x200 black-and-white .bin file compatible with the
TheLink e-paper display (LVGL I8 format).

Output format:
  - 12-byte LVGL image header
  - 1024-byte palette (256 BGRA entries, only index 0 and 1 used)
  - 40000 bytes of pixel indices (200 * 200)

The conversion functions are importable so the Telegram bot can reuse them
without shelling out:

    from png_to_epaper import convert_image_bytes
    blob = convert_image_bytes(image_bytes, threshold=128, invert=False)

Usage:
    python png_to_epaper.py input.png [output.bin] [--threshold 128] [--invert]
                            [--dither]
"""

import argparse
import io
import struct
import sys
from pathlib import Path

try:
    from PIL import Image, ImageOps
except ImportError:  # Keep this module importable without Pillow.
    Image = None
    ImageOps = None

WIDTH = 200
HEIGHT = 200
PALETTE_SIZE = 256 * 4   # 256 entries, 4 bytes each (BGRA)
HEADER_SIZE = 12
PIXEL_COUNT = WIDTH * HEIGHT
EXPECTED_FILE_SIZE = HEADER_SIZE + PALETTE_SIZE + PIXEL_COUNT  # 41036 bytes

# LVGL 9.x I8 color format
LV_IMG_CF_I8 = 0x07
LV_IMAGE_HEADER_MAGIC = 0x0019


def _require_pillow() -> None:
    if Image is None:
        raise RuntimeError(
            "Pillow is required for image conversion. Install it with: "
            "pip install Pillow"
        )


def _lanczos_filter():
    # Pillow 9.1+ moved the constants under Image.Resampling.
    return getattr(getattr(Image, "Resampling", Image), "LANCZOS")


def build_header(width: int, height: int) -> bytes:
    """Build a 12-byte LVGL image header for I8 format."""
    return struct.pack(
        "<HHHHH",
        LV_IMAGE_HEADER_MAGIC,  # magic
        LV_IMG_CF_I8,           # cf (color format)
        0,                      # flags
        width,                  # w
        height,                 # h
    ) + struct.pack("<H", 0)   # reserved_2 (2 bytes to make 12 total)


def build_palette() -> bytes:
    """
    Build a 1024-byte BGRA palette.
    Index 0 = black (0,0,0,255), Index 1 = white (255,255,255,255).
    All other indices are zeroed (unused).
    """
    palette = bytearray(PALETTE_SIZE)
    # Index 0: black  (B=0, G=0, R=0, A=255)
    palette[0:4] = bytes([0x00, 0x00, 0x00, 0xFF])
    # Index 1: white  (B=255, G=255, R=255, A=255)
    palette[4:8] = bytes([0xFF, 0xFF, 0xFF, 0xFF])
    return bytes(palette)


def _prepare_image(img):
    """Apply EXIF orientation, if the image carries one."""
    _require_pillow()
    if ImageOps is not None:
        try:
            img = ImageOps.exif_transpose(img)
        except Exception:
            pass
    return img


def _to_gray(img):
    _require_pillow()
    img = _prepare_image(img)
    img = img.resize((WIDTH, HEIGHT), _lanczos_filter())
    return img.convert("L")


def _indices_threshold(gray, threshold: int, invert: bool) -> bytearray:
    pixels = gray.load()
    indices = bytearray(PIXEL_COUNT)
    for y in range(HEIGHT):
        for x in range(WIDTH):
            is_white = pixels[x, y] >= threshold
            if invert:
                is_white = not is_white
            indices[y * WIDTH + x] = 1 if is_white else 0
    return indices


def _indices_dither(gray, threshold: int, invert: bool) -> bytearray:
    """Floyd-Steinberg error diffusion, emitted as 0/1 palette indices."""
    values = [[float(gray.getpixel((x, y))) for x in range(WIDTH)]
              for y in range(HEIGHT)]
    indices = bytearray(PIXEL_COUNT)

    for y in range(HEIGHT):
        for x in range(WIDTH):
            old = values[y][x]
            new = 255.0 if old >= threshold else 0.0
            idx = 1 if new >= 128.0 else 0
            if invert:
                idx = 1 - idx
            indices[y * WIDTH + x] = idx

            err = old - new
            if x + 1 < WIDTH:
                values[y][x + 1] += err * 7.0 / 16.0
            if y + 1 < HEIGHT:
                if x > 0:
                    values[y + 1][x - 1] += err * 3.0 / 16.0
                values[y + 1][x] += err * 5.0 / 16.0
                if x + 1 < WIDTH:
                    values[y + 1][x + 1] += err * 1.0 / 16.0
    return indices


def convert_pil_image(img, threshold: int = 128, invert: bool = False,
                      dither: bool = False) -> bytes:
    """Convert an already-open PIL image to the 41,036-byte I8 binary."""
    _require_pillow()
    threshold = max(0, min(255, int(threshold)))
    gray = _to_gray(img)
    if dither:
        indices = _indices_dither(gray, threshold, invert)
    else:
        indices = _indices_threshold(gray, threshold, invert)
    return build_header(WIDTH, HEIGHT) + build_palette() + bytes(indices)


def convert_image_bytes(data: bytes, threshold: int = 128,
                        invert: bool = False, dither: bool = False) -> bytes:
    """Convert encoded image bytes (PNG/JPEG/...) to the I8 binary."""
    _require_pillow()
    with Image.open(io.BytesIO(data)) as img:
        img.load()
        return convert_pil_image(img, threshold, invert, dither)


def convert_image(input_path: str, threshold: int = 128,
                  invert: bool = False, dither: bool = False) -> bytes:
    """Load an image file, resize to 200x200, return I8 binary."""
    _require_pillow()
    with Image.open(input_path) as img:
        img.load()
        return convert_pil_image(img, threshold, invert, dither)


def main():
    if Image is None:
        print("Error: Pillow is required. Install it with:")
        print("  pip install Pillow")
        sys.exit(1)

    parser = argparse.ArgumentParser(
        description="Convert an image to a 200x200 B&W .bin for the TheLink "
                    "e-paper display."
    )
    parser.add_argument("input", help="Input image path (PNG, JPEG, ...)")
    parser.add_argument("output", nargs="?", default=None,
                        help="Output .bin path (default: <input_stem>.bin)")
    parser.add_argument("--threshold", type=int, default=128,
                        help="Brightness threshold 0-255 (default: 128). "
                             "Pixels above this become white, below become black.")
    parser.add_argument("--invert", action="store_true",
                        help="Invert black and white")
    parser.add_argument("--dither", action="store_true",
                        help="Use Floyd-Steinberg error diffusion instead of a "
                             "hard threshold")
    parser.add_argument("--preview", action="store_true",
                        help="Save a preview PNG showing the thresholded result")

    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}")
        sys.exit(1)

    output_path = Path(args.output) if args.output else input_path.with_suffix(".bin")

    print(f"Input:   {input_path}")
    print(f"Output:  {output_path}")
    print(f"Size:    {WIDTH}x{HEIGHT}")
    print(f"Threshold: {args.threshold}")
    print(f"Invert:  {args.invert}")
    print(f"Dither:  {args.dither}")

    binary = convert_image(str(input_path), args.threshold, args.invert, args.dither)

    output_path.write_bytes(binary)
    print(f"Wrote {len(binary)} bytes (expected {EXPECTED_FILE_SIZE})")

    if args.preview:
        preview_path = input_path.with_name(input_path.stem + "_preview.png")
        # Re-read the indices from the binary and render as a preview
        indices = binary[HEADER_SIZE + PALETTE_SIZE:]
        preview = Image.new("L", (WIDTH, HEIGHT))
        px = preview.load()
        for i, idx in enumerate(indices):
            # Index 0 = black (0), Index 1 = white (255)
            px[i % WIDTH, i // WIDTH] = 0 if idx == 0 else 255
        preview.save(str(preview_path))
        print(f"Preview: {preview_path}")

    print("Done.")


if __name__ == "__main__":
    main()
