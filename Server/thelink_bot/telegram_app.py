"""Telegram wiring: commands, menus, photo/audio uploads, registration."""

from __future__ import annotations

import asyncio
import logging
import secrets

from telegram import ForceReply, InputFile, Update
from telegram.constants import ChatAction
from telegram.error import BadRequest
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from .config import Config
from .dispatcher import Dispatcher
from .errors import BotError, CommandUnavailable, ValidationError
from .pairing import PairAttemptLimiter
from .previews import PreviewStore
from .store import RegistrationStore
from .validation import normalize_device_id, validate_color
from . import ui

logger = logging.getLogger(__name__)

_AWAITING_AUDIO = "audio_filename"


def _config(context: ContextTypes.DEFAULT_TYPE) -> Config:
    return context.bot_data["config"]


def _store(context: ContextTypes.DEFAULT_TYPE) -> RegistrationStore:
    return context.bot_data["store"]


def _dispatcher(context: ContextTypes.DEFAULT_TYPE) -> Dispatcher:
    return context.bot_data["dispatcher"]


def _previews(context: ContextTypes.DEFAULT_TYPE) -> PreviewStore:
    return context.bot_data["previews"]


def _registration(chat_id: int, context: ContextTypes.DEFAULT_TYPE):
    return _store(context).get(chat_id)


def _draft(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> ui.RgbDraft:
    drafts = context.bot_data.setdefault("rgb_drafts", {})
    draft = drafts.get(chat_id)
    if draft is None:
        draft = ui.RgbDraft()
        drafts[chat_id] = draft
    return draft


async def _safe_answer(query, text: str | None = None, alert: bool = False) -> None:
    try:
        await query.answer(text=text, show_alert=alert)
    except Exception:  # pragma: no cover - best effort UI hygiene
        logger.debug("Could not answer callback query", exc_info=True)


async def _edit(query, text: str, keyboard=None) -> None:
    try:
        await query.edit_message_text(text, reply_markup=keyboard)
    except BadRequest as exc:
        if "not modified" in str(exc).lower():
            return
        if query.message is not None:
            await query.message.reply_text(text, reply_markup=keyboard)
        else:
            raise


async def _edit_caption(query, text: str) -> None:
    try:
        await query.edit_message_caption(caption=text, reply_markup=None)
    except BadRequest as exc:
        if "not modified" in str(exc).lower():
            return
        if query.message is not None:
            await query.message.reply_text(text)
        else:
            raise


def _need_registration(chat_id: int, context: ContextTypes.DEFAULT_TYPE):
    registration = _registration(chat_id, context)
    if registration is None:
        raise ValidationError(
            "This chat is not registered. Use /register <device_id> <pairing_code>."
        )
    return registration


def _user_label(user) -> str:
    if user is None:
        return ""
    name = (user.first_name or "").strip()
    if name:
        return name
    username = (user.username or "").strip()
    return "@" + username if username else ""


def _target_chat_id(chat_id: int, context: ContextTypes.DEFAULT_TYPE) -> int:
    """Resolve the active recipient, falling back to the sender's own chat."""
    user_data = context.user_data
    target = user_data.get("target_chat_id") if user_data is not None else None
    if target is None or target == chat_id:
        return chat_id
    if _store(context).is_peer(chat_id, target) and _registration(target, context):
        return target
    if user_data is not None:
        user_data.pop("target_chat_id", None)
        user_data["target_fallback_notice"] = True
    return chat_id


async def _announce_target_fallback(message, context) -> None:
    if context.user_data.pop("target_fallback_notice", False):
        await message.reply_text(
            "The selected recipient is no longer available. Switched to Me."
        )


def _recipient_text(chat_id: int, context) -> str:
    target = _target_chat_id(chat_id, context)
    registration = _registration(target, context)
    label = _active_label(chat_id, target, context) or "Me"
    return "%s — %s" % (label, registration.device_id if registration else "no device")


def _peer_entries(
    chat_id: int, context: ContextTypes.DEFAULT_TYPE
) -> list[tuple[int, str, str]]:
    store = _store(context)
    entries = []
    for peer in store.list_peers(chat_id):
        registration = store.get(peer.peer_chat_id)
        if registration is not None:
            entries.append((peer.peer_chat_id, peer.label, registration.device_id))
    return entries


def _active_label(
    chat_id: int, target_chat_id: int, context: ContextTypes.DEFAULT_TYPE
) -> str | None:
    if target_chat_id == chat_id:
        return None
    for peer in _store(context).list_peers(chat_id):
        if peer.peer_chat_id == target_chat_id:
            return peer.label
    return None


def _block_if_peer(chat_id: int, context: ContextTypes.DEFAULT_TYPE) -> None:
    target = _target_chat_id(chat_id, context)
    if target == chat_id:
        return
    label = _active_label(chat_id, target, context) or str(target)
    registration = _store(context).get(target)
    device = registration.device_id if registration else "(no device)"
    raise ValidationError(ui.peer_blocked_text(label, device))


# -- command handlers -----------------------------------------------------
async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id
    registration = _registration(chat_id, context)
    if registration is None:
        await update.effective_message.reply_text(ui.welcome_text())
        return
    target = _target_chat_id(chat_id, context)
    label = _active_label(chat_id, target, context)
    await _announce_target_fallback(update.effective_message, context)
    await update.effective_message.reply_text(
        ui.main_text(registration, label, _registration(target, context).device_id),
        reply_markup=ui.main_menu_keyboard(),
    )


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    recipient = _recipient_text(update.effective_chat.id, context)
    await _announce_target_fallback(update.effective_message, context)
    await update.effective_message.reply_text(ui.help_text(recipient))


async def cmd_register(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    args = context.args or []
    if len(args) != 2:
        await update.effective_message.reply_text(
            "Usage: /register <12-hex-device-id> <pairing-code>\n"
            "The device ID is printed in the boot log."
        )
        return
    try:
        device_id = normalize_device_id(args[0])
    except ValidationError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    if not secrets.compare_digest(args[1], _config(context).pairing_code):
        await update.effective_message.reply_text("Invalid pairing code.")
        return
    registration = _store(context).register(update.effective_chat.id, device_id)
    context.user_data.clear()
    _previews(context).drop_chat(update.effective_chat.id)
    context.bot_data.setdefault("awaiting", {}).pop(update.effective_chat.id, None)
    await update.effective_message.reply_text(
        "Registered this chat to %s.\n\nSend a photo to update the display, "
        "or use the menu below." % registration.device_id,
        reply_markup=ui.main_menu_keyboard(),
    )


async def cmd_unregister(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    removed = _store(context).unregister(update.effective_chat.id)
    context.user_data.clear()
    _previews(context).drop_chat(update.effective_chat.id)
    context.bot_data.setdefault("awaiting", {}).pop(update.effective_chat.id, None)
    await update.effective_message.reply_text(
        "This chat is no longer bound to a device."
        if removed
        else "This chat was not registered."
    )


async def cmd_device(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    registration = _registration(update.effective_chat.id, context)
    if registration is None:
        await update.effective_message.reply_text(
            "No device bound. Use /register <device_id> <pairing_code>."
        )
        return
    await update.effective_message.reply_text(
        ui.device_text(registration), reply_markup=ui.back_keyboard()
    )


async def cmd_invite(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id
    try:
        _need_registration(chat_id, context)
        ttl = _config(context).pair_invite_ttl_s
        code = _store(context).create_invite(
            chat_id,
            ttl,
            label=_user_label(update.effective_user),
            max_peers=_config(context).max_peers,
        )
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(
        ui.invite_text(code, max(1, int(round(ttl / 60))))
    )


async def cmd_pair(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    args = context.args or []
    if len(args) != 1:
        await update.effective_message.reply_text("Usage: /pair <invite-code>")
        return
    chat_id = update.effective_chat.id
    try:
        _need_registration(chat_id, context)
        context.bot_data.setdefault("pair_attempts", PairAttemptLimiter()).check(
            chat_id
        )
        inviter, _redeemer = _store(context).redeem_invite(
            args[0],
            chat_id,
            redeemer_label=_user_label(update.effective_user),
            max_peers=_config(context).max_peers,
        )
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(ui.paired_text(inviter.device_id))


async def cmd_unpair(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id
    try:
        _need_registration(chat_id, context)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    entries = _peer_entries(chat_id, context)
    if not entries:
        await update.effective_message.reply_text(
            "You have no linked users. Use /invite and /pair to link one."
        )
        return
    token = secrets.token_hex(6)
    context.user_data["pending_unpair"] = (
        token,
        [
            (peer.peer_chat_id, peer.created_at)
            for peer in _store(context).list_peers(chat_id)
        ],
    )
    await update.effective_message.reply_text(
        ui.unpair_confirm_text(entries), reply_markup=ui.unpair_keyboard(token)
    )


async def cmd_to(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id
    try:
        registration = _need_registration(chat_id, context)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    target = _target_chat_id(chat_id, context)
    label = _active_label(chat_id, target, context)
    store = _store(context)
    target_registration = store.get(target)
    await _announce_target_fallback(update.effective_message, context)
    await update.effective_message.reply_text(
        ui.target_text(
            registration.device_id,
            label,
            target_registration.device_id if target_registration else None,
        ),
        reply_markup=ui.target_keyboard(
            registration.device_id,
            _peer_entries(chat_id, context),
            None if target == chat_id else target,
        ),
    )


async def cmd_me(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id
    if context.user_data is not None:
        context.user_data.pop("target_chat_id", None)
    registration = _registration(chat_id, context)
    if registration is None:
        await update.effective_message.reply_text(
            "Your own device is selected. Register one with /register."
        )
        return
    await update.effective_message.reply_text(
        "Sending images to your own device: %s." % registration.device_id,
        reply_markup=ui.main_menu_keyboard(),
    )


async def cmd_rgb(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        _need_registration(update.effective_chat.id, context)
        _block_if_peer(update.effective_chat.id, context)
        await _announce_target_fallback(update.effective_message, context)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    draft = _draft(context, update.effective_chat.id)
    await update.effective_message.reply_text(
        ui.rgb_text(draft), reply_markup=ui.rgb_keyboard(draft)
    )


async def cmd_notify(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        _need_registration(update.effective_chat.id, context)
        _block_if_peer(update.effective_chat.id, context)
        await _announce_target_fallback(update.effective_message, context)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(
        ui.notification_text(), reply_markup=ui.notification_keyboard()
    )


async def cmd_audio(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        _need_registration(update.effective_chat.id, context)
        _block_if_peer(update.effective_chat.id, context)
        await _announce_target_fallback(update.effective_message, context)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(
        ui.audio_text(_config(context).audio_upload_enabled),
        reply_markup=ui.audio_keyboard(),
    )


async def cmd_play(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    args = context.args or []
    if len(args) != 1:
        await update.effective_message.reply_text(
            "Usage: /play <filename-on-sdcard>  (for example /play boot)"
        )
        return
    chat_id = update.effective_chat.id
    try:
        registration = _need_registration(chat_id, context)
        _block_if_peer(chat_id, context)
        await _announce_target_fallback(update.effective_message, context)
        command = (
            _dispatcher(context)
            .command_for("audio")
            .build_play(args[0], volume=registration.volume)
        )
        await _dispatcher(context).send(chat_id, command)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(
        "Playing %s on %s." % (args[0], registration.device_id)
    )


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id
    try:
        _need_registration(chat_id, context)
        target = _target_chat_id(chat_id, context)
        await _announce_target_fallback(update.effective_message, context)
        payload = await _dispatcher(context).request_status_for(target)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    label = _active_label(chat_id, target, context)
    await update.effective_message.reply_text(
        ui.status_text(payload, target_label=label),
        reply_markup=ui.status_keyboard(_peer_entries(chat_id, context), target),
    )


# -- media handlers -------------------------------------------------------
async def on_image(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat_id = update.effective_chat.id
    try:
        _need_registration(chat_id, context)
    except BotError as exc:
        await message.reply_text(str(exc))
        return

    document = message.document
    if message.photo:
        telegram_file = message.photo[-1]
        filename = "telegram.jpg"
    elif document is not None:
        telegram_file = document
        filename = document.file_name or "telegram.jpg"
        if document.mime_type and not document.mime_type.startswith("image/"):
            await message.reply_text("That file does not look like an image.")
            return
    else:
        await message.reply_text("Send a photo or an image file.")
        return

    limit = _config(context).max_image_mb * 1024 * 1024
    if telegram_file.file_size and telegram_file.file_size > limit:
        await message.reply_text(
            "That image is larger than the %d MB limit." % _config(context).max_image_mb
        )
        return

    target = _target_chat_id(chat_id, context)
    label = _active_label(chat_id, target, context)
    await _announce_target_fallback(message, context)
    try:
        await update.effective_chat.send_action(ChatAction.UPLOAD_PHOTO)
        remote = await telegram_file.get_file()
        data = bytes(await remote.download_as_bytearray())
        if len(data) > limit:
            await message.reply_text(
                "That image is larger than the %d MB limit."
                % _config(context).max_image_mb
            )
            return
        dispatcher = _dispatcher(context)
        registration, command, binary = await dispatcher.prepare_display(
            target, data, filename
        )
        # Confirmation is mandatory, including when an old deployment has
        # IMAGE_PREVIEW=false. Prepared bytes are held only in memory until Send.
        preview = await asyncio.to_thread(dispatcher.images.preview_png, binary)
        user = update.effective_user
        pending = _previews(context).put(
            chat_id=chat_id,
            user_id=user.id if user is not None else chat_id,
            target_chat_id=target,
            device_id=registration.device_id,
            command=command,
        )
        await message.reply_photo(
            photo=InputFile(preview, filename="preview.png"),
            caption=ui.preview_caption(
                registration.device_id,
                registration.threshold,
                registration.invert,
                label=label,
            ),
            reply_markup=ui.preview_keyboard(pending.token),
        )
    except BotError as exc:
        await message.reply_text(str(exc))
        return
    except Exception:
        logger.exception("Image preview failed for actor chat %s", chat_id)
        _previews(context).drop_chat(chat_id)
        await message.reply_text("Could not prepare that image. Send it again.")


async def on_audio(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat_id = update.effective_chat.id
    try:
        _need_registration(chat_id, context)
        _block_if_peer(chat_id, context)
        await _announce_target_fallback(message, context)
    except BotError as exc:
        await message.reply_text(str(exc))
        return

    if not _config(context).audio_upload_enabled:
        await message.reply_text(
            "Audio upload conversion is not enabled yet.\n\n"
            "Use /audio -> 'Play a file on the SD card', or /play <filename>."
        )
        return

    if message.audio is not None:
        source = message.audio
    elif message.voice is not None:
        source = message.voice
    elif message.document is not None:
        source = message.document
    else:
        await message.reply_text("Could not find an audio file on that message.")
        return

    try:
        await update.effective_chat.send_action(ChatAction.UPLOAD_VOICE)
        remote = await source.get_file()
        data = bytes(await remote.download_as_bytearray())
        command = _dispatcher(context).command_for("audio").from_upload(data)
        await _dispatcher(context).send(chat_id, command)
    except BotError as exc:
        await message.reply_text(str(exc))
        return
    except Exception:
        logger.exception("Audio upload failed")
        await message.reply_text("Could not process that audio file.")
        return

    await message.reply_text("Audio sent to the device.")


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat_id = update.effective_chat.id
    awaiting = context.bot_data.setdefault("awaiting", {})
    if awaiting.get(chat_id) == _AWAITING_AUDIO:
        awaiting.pop(chat_id, None)
        filename = (message.text or "").strip()
        try:
            registration = _need_registration(chat_id, context)
            _block_if_peer(chat_id, context)
            await _announce_target_fallback(message, context)
            command = (
                _dispatcher(context)
                .command_for("audio")
                .build_play(filename, volume=registration.volume)
            )
            await _dispatcher(context).send(chat_id, command)
        except BotError as exc:
            await message.reply_text(str(exc))
            return
        await message.reply_text(
            "Playing %s on %s." % (filename, registration.device_id)
        )
        return
    await message.reply_text(
        "Send a square photo to preview it, then confirm, or use /help for commands."
    )


# -- inline callback handler ---------------------------------------------
def _apply_rgb_draft(data: str, draft: ui.RgbDraft) -> None:
    if data == "rgb:on":
        draft.enable = True
    elif data == "rgb:off":
        draft.enable = False
    elif data.startswith("rgb:pat:"):
        draft.pattern = data.split(":", 2)[2]
        draft.enable = True
    elif data.startswith("rgb:col:"):
        draft.color = validate_color(data.split(":", 2)[2])
    elif data.startswith("rgb:br:"):
        try:
            draft.brightness = int(data.split(":", 2)[2])
        except ValueError as exc:
            raise ValidationError("Invalid brightness.") from exc
    else:
        raise ValidationError("Unknown RGB action.")


async def _handle_preview_callback(query, context, data: str) -> None:
    try:
        parts = data.split(":", 2)
        if len(parts) != 3:
            await _safe_answer(query, "Invalid preview action.", alert=True)
            return
        _, action, token = parts
        previews = _previews(context)
        user = query.from_user
        user_id = user.id if user is not None else None
        if action not in ("ok", "no"):
            await _safe_answer(query, "Invalid preview action.", alert=True)
            return

        if user_id is None:
            await _safe_answer(query, "Could not identify the sender.", alert=True)
            return

        pending = previews.get(token)
        if pending is None:
            await _safe_answer(query, ui.preview_expired_text(), alert=True)
            return
        if pending.user_id != user_id:
            await _safe_answer(
                query, "This preview belongs to another user.", alert=True
            )
            return
        if query.message is None or query.message.chat_id != pending.chat_id:
            await _safe_answer(
                query, "This preview is not valid in this chat.", alert=True
            )
            return

        if action == "no":
            previews.pop(token, user_id=user_id)
            await _safe_answer(query, "Cancelled.")
            await _edit_caption(query, ui.preview_cancelled_text())
            return

        store = _store(context)
        target = pending.target_chat_id
        _need_registration(pending.chat_id, context)
        if target != pending.chat_id and not store.is_peer(pending.chat_id, target):
            previews.pop(token, user_id=user_id)
            await _safe_answer(
                query,
                "The recipient is no longer linked. Send the image again.",
                alert=True,
            )
            await _edit_caption(query, "Recipient unlinked. Nothing was sent.")
            return
        target_registration = store.get(target)
        if (
            target_registration is None
            or target_registration.device_id != pending.device_id
        ):
            previews.pop(token, user_id=user_id)
            await _safe_answer(
                query,
                "The recipient device changed since this preview. "
                "Send the image again.",
                alert=True,
            )
            await _edit_caption(query, "Device changed. Nothing was sent.")
            return

        pending = previews.pop(token, user_id=user_id)
        if pending is None:
            await _safe_answer(query, ui.preview_expired_text(), alert=True)
            return

        label = _active_label(pending.chat_id, target, context)

        def check_target(registration):
            _need_registration(pending.chat_id, context)
            if target != pending.chat_id and not store.is_peer(pending.chat_id, target):
                raise ValidationError(
                    "The recipient is no longer linked. Nothing was sent."
                )
            if registration.device_id != pending.device_id:
                raise ValidationError(
                    "The recipient device changed. Send the image again."
                )

        await _safe_answer(query, "Sending image...")
        result = await _dispatcher(context).send_to(
            target, pending.command, check_target=check_target
        )
        logger.info(
            "Image actor_chat=%s target_chat=%s device=%s filename=%s",
            pending.chat_id,
            target,
            pending.device_id,
            result.filename,
        )
        await _safe_answer(query, "Image sent.")
        await _edit_caption(
            query, ui.preview_sent_text(pending.device_id, result.filename, label)
        )
    except BotError as exc:
        await _safe_answer(query, str(exc), alert=True)
    except Exception:
        logger.exception("Preview callback failed for %r", data)
        await _safe_answer(query, "Something went wrong.", alert=True)


async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None or query.message is None:
        return
    if (
        query.message.chat.type != "private"
        or query.from_user.id != query.message.chat_id
    ):
        await _safe_answer(query, "Use this bot in your private chat.", alert=True)
        return
    data = query.data or ""
    if data.startswith("pv:"):
        await _handle_preview_callback(query, context, data)
        return
    chat_id = query.message.chat_id
    store = _store(context)
    dispatcher = _dispatcher(context)

    try:
        registration = store.get(chat_id)
        if data == "home":
            target = _target_chat_id(chat_id, context)
            label = _active_label(chat_id, target, context)
            await _edit(
                query,
                ui.main_text(
                    registration,
                    label,
                    _registration(target, context).device_id if registration else None,
                ),
                ui.main_menu_keyboard(),
            )
        elif data == "menu:help":
            await _edit(
                query,
                ui.help_text(_recipient_text(chat_id, context)),
                ui.main_menu_keyboard(),
            )
        elif registration is None:
            raise ValidationError(
                "This chat is not registered. Use /register <device_id> <pairing_code>."
            )
        elif data == "tgt:menu":
            target = _target_chat_id(chat_id, context)
            target_registration = store.get(target)
            await _edit(
                query,
                ui.target_text(
                    registration.device_id,
                    _active_label(chat_id, target, context),
                    target_registration.device_id if target_registration else None,
                ),
                ui.target_keyboard(
                    registration.device_id,
                    _peer_entries(chat_id, context),
                    None if target == chat_id else target,
                ),
            )
        elif data == "tgt:me":
            if context.user_data is not None:
                context.user_data.pop("target_chat_id", None)
            await _edit(
                query,
                ui.target_text(registration.device_id),
                ui.target_keyboard(
                    registration.device_id, _peer_entries(chat_id, context)
                ),
            )
            await _safe_answer(query, "Sending to your device.")
            return
        elif data.startswith("tgt:"):
            try:
                peer_chat_id = int(data.split(":", 1)[1])
            except ValueError as exc:
                raise ValidationError("Unknown recipient.") from exc
            if not store.is_peer(chat_id, peer_chat_id):
                raise ValidationError("That user is not linked. Use /pair <code>.")
            if context.user_data is not None:
                context.user_data["target_chat_id"] = peer_chat_id
            target_registration = store.get(peer_chat_id)
            await _edit(
                query,
                ui.target_text(
                    registration.device_id,
                    _active_label(chat_id, peer_chat_id, context),
                    target_registration.device_id if target_registration else None,
                ),
                ui.target_keyboard(
                    registration.device_id,
                    _peer_entries(chat_id, context),
                    peer_chat_id,
                ),
            )
            await _safe_answer(query, "Recipient updated.")
            return
        elif data == "pair:new":
            await _edit(query, ui.pair_help_text(), ui.back_keyboard())
        elif data.startswith("unpair:ok:"):
            confirmation = context.user_data.get("pending_unpair")
            peers = [
                (peer.peer_chat_id, peer.created_at)
                for peer in store.list_peers(chat_id)
            ]
            if (
                not confirmation
                or confirmation[0] != data.split(":", 2)[2]
                or confirmation[1] != peers
            ):
                raise ValidationError("This confirmation expired. Use /unpair again.")
            context.user_data.pop("pending_unpair", None)
            removed = 0
            for peer in store.list_peers(chat_id):
                if store.remove_peer(chat_id, peer.peer_chat_id):
                    removed += 1
                    _previews(context).drop_chat(peer.peer_chat_id)
            _previews(context).drop_chat(chat_id)
            if context.user_data is not None:
                context.user_data.pop("target_chat_id", None)
            await _edit(
                query,
                ui.unpair_done_text() if removed else "There were no links to remove.",
                ui.main_menu_keyboard(),
            )
            await _safe_answer(query, "Unlinked." if removed else None)
            return
        elif data == "unpair:no":
            context.user_data.pop("pending_unpair", None)
            await _edit(query, ui.main_text(registration), ui.main_menu_keyboard())
            await _safe_answer(query, "Link kept.")
            return
        elif data == "menu:device":
            await _edit(query, ui.device_text(registration), ui.back_keyboard())
        elif data == "menu:rgb":
            _block_if_peer(chat_id, context)
            draft = _draft(context, chat_id)
            await _edit(query, ui.rgb_text(draft), ui.rgb_keyboard(draft))
        elif data.startswith("rgb:"):
            _block_if_peer(chat_id, context)
            draft = _draft(context, chat_id)
            _apply_rgb_draft(data, draft)
            command = dispatcher.command_for("rgb").build(
                enable=draft.enable,
                pattern=draft.pattern,
                color=draft.color,
                brightness=draft.brightness,
            )
            await dispatcher.send(chat_id, command)
            await _edit(query, ui.rgb_text(draft), ui.rgb_keyboard(draft))
        elif data == "menu:notify":
            _block_if_peer(chat_id, context)
            await _edit(query, ui.notification_text(), ui.notification_keyboard())
        elif data.startswith("notify:"):
            _block_if_peer(chat_id, context)
            pattern = data.split(":", 1)[1]
            command = dispatcher.command_for("notification").build(pattern)
            await dispatcher.send(chat_id, command)
            await _edit(
                query,
                "Notification sent: %s" % pattern,
                ui.notification_keyboard(),
            )
        elif data == "menu:audio":
            _block_if_peer(chat_id, context)
            await _edit(
                query,
                ui.audio_text(_config(context).audio_upload_enabled),
                ui.audio_keyboard(),
            )
        elif data == "audio:soon":
            _block_if_peer(chat_id, context)
            raise CommandUnavailable(
                "Audio upload conversion is not enabled yet. "
                "Use 'Play a file on the SD card'."
            )
        elif data == "audio:boot":
            _block_if_peer(chat_id, context)
            command = dispatcher.command_for("audio").build_play(
                "boot", volume=registration.volume
            )
            await dispatcher.send(chat_id, command)
            await _edit(
                query,
                "Boot sound playing on %s." % registration.device_id,
                ui.audio_keyboard(),
            )
        elif data == "audio:play":
            _block_if_peer(chat_id, context)
            context.bot_data.setdefault("awaiting", {})[chat_id] = _AWAITING_AUDIO
            await query.message.reply_text(
                "Send the SD-card filename to play (for example alert.wav or boot).",
                reply_markup=ForceReply(selective=True),
            )
            await _safe_answer(query)
            return
        elif data == "menu:status" or data.startswith("status:"):
            await _safe_answer(query, "Requesting status...")
            target = _target_chat_id(chat_id, context)
            if data == "status:me":
                target = chat_id
            elif data not in ("menu:status", "status:refresh"):
                try:
                    target = int(data.split(":", 1)[1])
                except ValueError as exc:
                    raise ValidationError("Unknown recipient.") from exc
                if target != chat_id and not store.is_peer(chat_id, target):
                    raise ValidationError("That recipient is no longer linked.")
            payload = await dispatcher.request_status_for(target)
            label = _active_label(chat_id, target, context)
            await _edit(
                query,
                ui.status_text(payload, target_label=label),
                ui.status_keyboard(_peer_entries(chat_id, context), target),
            )
        else:
            raise ValidationError("Unknown menu action.")
        await _safe_answer(query)
    except BotError as exc:
        await _safe_answer(query, str(exc), alert=True)
    except Exception:
        logger.exception("Inline callback failed for %r", data)
        await _safe_answer(query, "Something went wrong.", alert=True)
    finally:
        await _announce_target_fallback(query.message, context)


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logger.error("Unhandled Telegram update error", exc_info=context.error)
    if isinstance(update, Update) and update.effective_message is not None:
        try:
            await update.effective_message.reply_text(
                "Something went wrong while handling that request."
            )
        except Exception:  # pragma: no cover
            pass


def build_application(
    config: Config,
    store: RegistrationStore,
    dispatcher: Dispatcher,
) -> Application:
    application = Application.builder().token(config.telegram_bot_token).build()
    application.bot_data["config"] = config
    application.bot_data["store"] = store
    application.bot_data["dispatcher"] = dispatcher
    application.bot_data["rgb_drafts"] = {}
    application.bot_data["awaiting"] = {}
    application.bot_data["previews"] = PreviewStore(config.preview_ttl_s)

    for name, handler in (
        ("start", cmd_start),
        ("help", cmd_help),
        ("register", cmd_register),
        ("unregister", cmd_unregister),
        ("device", cmd_device),
        ("rgb", cmd_rgb),
        ("notify", cmd_notify),
        ("notification", cmd_notify),
        ("audio", cmd_audio),
        ("play", cmd_play),
        ("status", cmd_status),
        ("invite", cmd_invite),
        ("pair", cmd_pair),
        ("unpair", cmd_unpair),
        ("to", cmd_to),
        ("me", cmd_me),
    ):
        application.add_handler(
            CommandHandler(name, handler, filters=filters.ChatType.PRIVATE)
        )

    application.add_handler(CallbackQueryHandler(on_callback))
    application.add_handler(
        MessageHandler(
            filters.ChatType.PRIVATE & (filters.PHOTO | filters.Document.IMAGE),
            on_image,
        )
    )
    application.add_handler(
        MessageHandler(
            filters.ChatType.PRIVATE
            & (filters.AUDIO | filters.VOICE | filters.Document.AUDIO),
            on_audio,
        )
    )
    application.add_handler(
        MessageHandler(
            filters.ChatType.PRIVATE & filters.TEXT & ~filters.COMMAND, on_text
        )
    )
    application.add_error_handler(on_error)
    return application
