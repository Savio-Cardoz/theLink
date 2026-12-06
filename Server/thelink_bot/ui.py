"""Telegram texts and inline keyboards."""

from __future__ import annotations

from dataclasses import dataclass

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from .store import Registration
from .validation import BRIGHTNESS_PRESETS, COLOR_PRESETS, PATTERNS

_NOTIFY_PATTERNS = tuple(name for name in PATTERNS if name != "off")


@dataclass
class RgbDraft:
    enable: bool = True
    pattern: str = "solid_color"
    color: str = "#FFFFFF"
    brightness: int = 100


def _pretty(name: str) -> str:
    return name.replace("_", " ").capitalize()


def _button(text: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text, callback_data=data)


def main_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [_button("RGB LED", "menu:rgb"), _button("Notification", "menu:notify")],
            [_button("Audio", "menu:audio"), _button("Status", "menu:status")],
            [_button("Device", "menu:device"), _button("Help", "menu:help")],
        ]
    )


def back_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[_button("Home", "home")]])


def rgb_keyboard(draft: RgbDraft) -> InlineKeyboardMarkup:
    rows = [
        [_button("On", "rgb:on"), _button("Off", "rgb:off")],
    ]
    patterns = [name for name in PATTERNS if name != "off"]
    for index in range(0, len(patterns), 2):
        rows.append(
            [
                _button(_pretty(name), "rgb:pat:%s" % name)
                for name in patterns[index : index + 2]
            ]
        )
    colours = list(COLOR_PRESETS.items())
    for index in range(0, len(colours), 3):
        rows.append(
            [
                _button(label, "rgb:col:%s" % value.lstrip("#"))
                for label, value in colours[index : index + 3]
            ]
        )
    rows.append(
        [
            _button("%d%%" % value, "rgb:br:%d" % value)
            for value in BRIGHTNESS_PRESETS
        ]
    )
    rows.append([_button("Home", "home")])
    return InlineKeyboardMarkup(rows)


def notification_keyboard() -> InlineKeyboardMarkup:
    rows = []
    for index in range(0, len(_NOTIFY_PATTERNS), 2):
        rows.append(
            [
                _button(_pretty(name), "notify:%s" % name)
                for name in _NOTIFY_PATTERNS[index : index + 2]
            ]
        )
    rows.append([_button("Home", "home")])
    return InlineKeyboardMarkup(rows)


def audio_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [_button("Boot sound", "audio:boot")],
            [_button("Play a file on the SD card", "audio:play")],
            [_button("Upload audio (not enabled yet)", "audio:soon")],
            [_button("Home", "home")],
        ]
    )


def status_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[_button("Refresh", "status:refresh")], [_button("Home", "home")]]
    )


def welcome_text() -> str:
    return (
        "Welcome to the theLink bot.\n\n"
        "Register this chat to a device using the 12-character hex device ID "
        "printed in the device boot log:\n\n"
        "/register <device_id> <pairing_code>\n\n"
        "After that, send a photo to update the e-paper display, or use the "
        "menus for RGB, notifications, audio and status. /help lists commands."
    )


def help_text() -> str:
    return (
        "Commands\n"
        "/start - open the control panel\n"
        "/register <device_id> <pairing_code> - bind this chat to a device\n"
        "/device - show the bound device\n"
        "/unregister - remove the binding\n"
        "/rgb - RGB LED controls\n"
        "/notify - notification patterns\n"
        "/audio - play audio from the SD card\n"
        "/status - ask the device for a status report\n"
        "/help - this message\n\n"
        "Send a photo (or an image file) to display it on the e-paper."
    )


def main_text(registration: Registration | None) -> str:
    if registration is None:
        return (
            "theLink control panel\n\n"
            "This chat is not registered yet. Use /register <device_id> "
            "<pairing_code>."
        )
    return (
        "theLink control panel\n\n"
        "Device: %s\n\n"
        "Send a photo to update the e-paper display, or pick an option below."
        % registration.device_id
    )


def device_text(registration: Registration) -> str:
    return (
        "Device: %s\n"
        "Display threshold: %d\n"
        "Invert image: %s\n"
        "Audio volume: %d%%\n"
        "Registered: %s"
        % (
            registration.device_id,
            registration.threshold,
            "yes" if registration.invert else "no",
            registration.volume,
            registration.updated_at,
        )
    )


def rgb_text(draft: RgbDraft) -> str:
    return (
        "RGB LED\n\n"
        "State: %s\n"
        "Pattern: %s\n"
        "Colour: %s\n"
        "Brightness: %d%%\n\n"
        "Tap a button to apply it immediately."
        % (
            "on" if draft.enable else "off",
            draft.pattern,
            draft.color,
            draft.brightness,
        )
    )


def notification_text() -> str:
    return (
        "Notification\n\n"
        "Choose a pattern to flash briefly on the RGB LED."
    )


def audio_text(upload_enabled: bool) -> str:
    upload = (
        "Upload conversion is enabled."
        if upload_enabled
        else "Upload conversion is not enabled yet; use a file already on the SD card."
    )
    return (
        "Audio\n\n"
        "Play a raw PCM file that already exists on the device SD card "
        "(16 kHz, 2 channels, 16-bit). Use 'boot' for the built-in sound.\n\n"
        "%s" % upload
    )


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _bytes(value: float) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return "%.1f %s" % (size, unit) if unit != "B" else "%d B" % size
        size /= 1024
    return "%.1f TB" % size


def status_text(payload: dict | None) -> str:
    if not payload:
        return (
            "No status reply arrived.\n\n"
            "The device may be offline or still connecting to the MQTT broker."
        )

    lines = ["Status"]
    device_id = payload.get("device_id")
    if isinstance(device_id, str):
        lines.append("Device: %s" % device_id)
    if isinstance(payload.get("version"), str):
        lines.append("Firmware: %s" % payload["version"])
    if isinstance(payload.get("partition"), str):
        lines.append("Partition: %s" % payload["partition"])
    if isinstance(payload.get("rgb_pattern"), str):
        lines.append("RGB pattern: %s" % payload["rgb_pattern"])

    image = payload.get("image")
    if isinstance(image, str) and image:
        lines.append("Image: %s" % image)
    else:
        lines.append("Image: none rendered yet")

    sensor = payload.get("sensor")
    if isinstance(sensor, dict):
        temperature = _number(sensor.get("temperature_c"))
        humidity = _number(sensor.get("humidity_pct"))
        if temperature is not None:
            lines.append("Temperature: %.1f C" % temperature)
        if humidity is not None:
            lines.append("Humidity: %.1f %%" % humidity)
        if temperature is None and humidity is None:
            lines.append("Sensor: no valid reading yet")

    clock = payload.get("time")
    if isinstance(clock, dict):
        local = clock.get("local")
        utc = clock.get("utc")
        if isinstance(local, str) and local:
            lines.append("Time: %s" % local)
        elif isinstance(utc, str) and utc:
            lines.append("Time: %s UTC" % utc)
        else:
            lines.append("Time: not synced")

    sdcard = payload.get("sdcard")
    if isinstance(sdcard, dict):
        total = _number(sdcard.get("total_bytes"))
        free = _number(sdcard.get("free_bytes"))
        if total is not None and free is not None:
            lines.append("SD card: %s free of %s" % (_bytes(free), _bytes(total)))
        else:
            lines.append("SD card: mounted")
    else:
        lines.append("SD card: not available")

    uptime = _number(payload.get("uptime_ms"))
    if uptime is not None:
        seconds = int(uptime / 1000)
        days, seconds = divmod(seconds, 86400)
        hours, seconds = divmod(seconds, 3600)
        minutes, seconds = divmod(seconds, 60)
        parts = []
        if days:
            parts.append("%dd" % days)
        if hours or days:
            parts.append("%dh" % hours)
        parts.append("%dm" % minutes)
        parts.append("%ds" % seconds)
        lines.append("Uptime: %s" % " ".join(parts))

    free_heap = _number(payload.get("free_heap"))
    if free_heap is not None:
        line = "Heap free: %s" % _bytes(free_heap)
        minimum = _number(payload.get("min_free_heap"))
        if minimum is not None:
            line += " (min %s)" % _bytes(minimum)
        lines.append(line)

    return "\n".join(lines)
