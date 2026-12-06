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
            [_button("Recipient", "tgt:menu"), _button("Device", "menu:device")],
            [_button("Help", "menu:help")],
        ]
    )


def target_keyboard(
    own_device_id: str,
    entries: list[tuple[int, str, str]],
    active_chat_id: int | None = None,
) -> InlineKeyboardMarkup:
    me = "Me — %s" % own_device_id
    if active_chat_id is None:
        me = "• " + me
    rows = [[_button(me, "tgt:me")]]
    for chat_id, label, device_id in entries:
        text = "%s — %s" % (label, device_id) if label != device_id else device_id
        if active_chat_id == chat_id:
            text = "• " + text
        rows.append([_button(text, "tgt:%d" % chat_id)])
    if not entries:
        rows.append([_button("Pair a user", "pair:new")])
    rows.append([_button("Home", "home")])
    return InlineKeyboardMarkup(rows)


def unpair_keyboard(token: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[_button("Remove link", "unpair:ok:" + token), _button("Keep", "unpair:no")]]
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
        [_button("%d%%" % value, "rgb:br:%d" % value) for value in BRIGHTNESS_PRESETS]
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


def status_keyboard(
    entries: list[tuple[int, str, str]] = (), target_chat_id: int | None = None
) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [_button("My device", "status:me")],
            *[
                [_button(label + " — " + device, "status:%d" % chat)]
                for chat, label, device in entries
            ],
            [
                _button(
                    "Refresh",
                    "status:%d" % target_chat_id
                    if target_chat_id is not None
                    else "status:refresh",
                )
            ],
            [_button("Recipient", "tgt:menu"), _button("Home", "home")],
        ]
    )


def preview_keyboard(token: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                _button("Send to device", "pv:ok:%s" % token),
                _button("Cancel", "pv:no:%s" % token),
            ]
        ]
    )


def _target_label(device_id: str, label: str | None) -> str:
    if label and label != device_id:
        return "%s — %s" % (label, device_id)
    return device_id


def preview_caption(
    device_id: str,
    threshold: int,
    invert: bool,
    label: str | None = None,
) -> str:
    return (
        "Preview for %s\n\n"
        "200x200, 1-bit\n"
        "Threshold: %d\n"
        "Invert: %s\n\n"
        "Send this image to the device?"
        % (_target_label(device_id, label), threshold, "yes" if invert else "no")
    )


def preview_sent_text(device_id: str, filename: str, label: str | None = None) -> str:
    return "Image sent to %s.\n\nFile: %s" % (
        _target_label(device_id, label),
        filename,
    )


def image_sent_text(
    device_id: str, filename: str, url: str | None, label: str | None = None
) -> str:
    text = "Image sent to %s.\n\nFile: %s" % (_target_label(device_id, label), filename)
    if url:
        text += "\nURL: %s" % url
    return text


def preview_cancelled_text() -> str:
    return "Cancelled. Nothing was sent to the device."


def preview_expired_text() -> str:
    return "This preview expired. Send the image again."


def target_text(
    own_device_id: str,
    active_label: str | None = None,
    active_device_id: str | None = None,
) -> str:
    if active_label is None:
        return (
            "Recipient\n\n"
            "Images and previews go to your own device: %s.\n\n"
            "Pick a linked user below, or use /invite and /pair to link one."
            % own_device_id
        )
    return (
        "Recipient\n\n"
        "Images go to %s.\n\n"
        "Switch to Me to control your own device, or use /unpair to remove "
        "the link." % _target_label(active_device_id or "?", active_label)
    )


def peer_blocked_text(label: str, device_id: str) -> str:
    return (
        "Recipient is set to %s.\n\n"
        "Switch to Me with /me to control your own device, or send a photo to "
        "that recipient." % _target_label(device_id, label)
    )


def invite_text(code: str, minutes: int) -> str:
    return (
        "Share this invite code with the other user:\n\n"
        "%s\n\n"
        "Valid for %d minutes, single use. They should send:\n"
        "/pair %s" % (code, minutes, code)
    )


def paired_text(inviter_device_id: str) -> str:
    return (
        "Paired with the device %s.\n\n"
        "Use /to to choose who receives your images, or /me to switch back "
        "to your own device." % inviter_device_id
    )


def pair_help_text() -> str:
    return (
        "Pairing\n\n"
        "1. One user sends /invite and shares the code.\n"
        "2. The other user sends /pair <code>.\n\n"
        "Both chats need a registered device first."
    )


def unpair_confirm_text(entries: list[tuple[int, str, str]]) -> str:
    lines = ["Remove the link with:" if len(entries) == 1 else "Remove links with:"]
    for _chat_id, label, device_id in entries:
        lines.append("• %s" % _target_label(device_id, label))
    lines.append("")
    lines.append("You will no longer be able to send images to them.")
    return "\n".join(lines)


def unpair_done_text() -> str:
    return "Unlinked. You will only send to your own device now."


def welcome_text() -> str:
    return (
        "Welcome to the theLink bot.\n\n"
        "Register this chat to a device using the 12-character hex device ID "
        "printed in the device boot log:\n\n"
        "/register <device_id> <pairing_code>\n\n"
        "After that, send a photo to preview it, confirm, and it will update "
        "the e-paper display. Use the menus for RGB, notifications, audio and "
        "status. /help lists commands."
    )


def help_text(active_recipient: str | None = None) -> str:
    text = (
        "Commands\n"
        "/start - open the control panel\n"
        "/register <device_id> <pairing_code> - bind this chat to a device\n"
        "/device - show the bound device\n"
        "/unregister - remove the binding\n"
        "/rgb - RGB LED controls\n"
        "/notify - notification patterns\n"
        "/audio - play audio from the SD card\n"
        "/status - ask the device for a status report\n"
        "/invite - create a code to link another user\n"
        "/pair <code> - link with another user\n"
        "/unpair - remove the link\n"
        "/to - choose which device receives your images\n"
        "/me - send to your own device\n"
        "/help - this message\n\n"
        "Send a square (1:1) photo or image file to preview it, then confirm "
        "to display it on the e-paper. To send to a linked user, pick a "
        "recipient with /to first. RGB, notifications and audio always control "
        "your own device."
    )
    if active_recipient:
        text += "\n\nActive recipient: " + active_recipient
    return text


def main_text(
    registration: Registration | None,
    active_label: str | None = None,
    active_device_id: str | None = None,
) -> str:
    if registration is None:
        return (
            "theLink control panel\n\n"
            "This chat is not registered yet. Use /register <device_id> "
            "<pairing_code>."
        )
    target = (
        _target_label(active_device_id or "?", active_label)
        if active_label
        else ("Me — " + registration.device_id)
    )
    return (
        "theLink control panel\n\n"
        "Device: %s\n"
        "Images go to: %s\n\n"
        "Send a square photo to preview it, then confirm, or pick an option "
        "below." % (registration.device_id, target)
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
    return "Notification\n\nChoose a pattern to flash briefly on the RGB LED."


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
    return (
        value
        if isinstance(value, (int, float)) and not isinstance(value, bool)
        else None
    )


def _bytes(value: float) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return "%.1f %s" % (size, unit) if unit != "B" else "%d B" % size
        size /= 1024
    return "%.1f TB" % size


def status_text(payload: dict | None, target_label: str | None = None) -> str:
    if not payload:
        prefix = "Status of %s\n\n" % target_label if target_label else ""
        return prefix + (
            "No status reply arrived.\n\n"
            "The device may be offline or still connecting to the MQTT broker."
        )

    lines = ["Status"]
    if target_label:
        lines.append("Target: %s" % target_label)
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
