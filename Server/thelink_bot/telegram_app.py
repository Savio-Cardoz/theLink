"""Telegram wiring: commands, menus, photo/audio uploads, registration."""

from __future__ import annotations

import logging
import secrets

from telegram import ForceReply, Update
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


def _need_registration(chat_id: int, context: ContextTypes.DEFAULT_TYPE):
    registration = _registration(chat_id, context)
    if registration is None:
        raise ValidationError(
            "This chat is not registered. Use /register <device_id> <pairing_code>."
        )
    return registration


# -- command handlers -----------------------------------------------------
async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    registration = _registration(update.effective_chat.id, context)
    if registration is None:
        await update.effective_message.reply_text(ui.welcome_text())
        return
    await update.effective_message.reply_text(
        ui.main_text(registration), reply_markup=ui.main_menu_keyboard()
    )


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(ui.help_text())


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
    await update.effective_message.reply_text(
        "Registered this chat to %s.\n\nSend a photo to update the display, "
        "or use the menu below." % registration.device_id,
        reply_markup=ui.main_menu_keyboard(),
    )


async def cmd_unregister(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    removed = _store(context).unregister(update.effective_chat.id)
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


async def cmd_rgb(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        _need_registration(update.effective_chat.id, context)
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
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(
        ui.notification_text(), reply_markup=ui.notification_keyboard()
    )


async def cmd_audio(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        _need_registration(update.effective_chat.id, context)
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
    try:
        registration = _need_registration(update.effective_chat.id, context)
        command = _dispatcher(context).command_for("audio").build_play(
            args[0], volume=registration.volume
        )
        await _dispatcher(context).send(update.effective_chat.id, command)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(
        "Playing %s on %s." % (args[0], registration.device_id)
    )


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        _need_registration(update.effective_chat.id, context)
        payload = await _dispatcher(context).request_status(update.effective_chat.id)
    except BotError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text(
        ui.status_text(payload), reply_markup=ui.status_keyboard()
    )


# -- media handlers -------------------------------------------------------
async def on_image(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat_id = update.effective_chat.id
    try:
        registration = _need_registration(chat_id, context)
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
            "That image is larger than the %d MB limit."
            % _config(context).max_image_mb
        )
        return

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
        command = _dispatcher(context).command_for("display").from_image(
            data, filename
        )
        result = await _dispatcher(context).send(chat_id, command)
    except BotError as exc:
        await message.reply_text(str(exc))
        return

    await message.reply_text(
        "Image sent to %s.\n\nFile: %s\nURL: %s"
        % (registration.device_id, result.filename, result.download_url)
    )


async def on_audio(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat_id = update.effective_chat.id
    try:
        _need_registration(chat_id, context)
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
            command = _dispatcher(context).command_for("audio").build_play(
                filename, volume=registration.volume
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
        "Send a photo to update the e-paper display, or use /help for commands."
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


async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None or query.message is None:
        return
    data = query.data or ""
    chat_id = query.message.chat_id
    store = _store(context)
    dispatcher = _dispatcher(context)

    try:
        registration = store.get(chat_id)
        if data == "home":
            await _edit(
                query, ui.main_text(registration), ui.main_menu_keyboard()
            )
        elif data == "menu:help":
            await _edit(query, ui.help_text(), ui.main_menu_keyboard())
        elif registration is None:
            raise ValidationError(
                "This chat is not registered. Use /register <device_id> <pairing_code>."
            )
        elif data == "menu:device":
            await _edit(query, ui.device_text(registration), ui.back_keyboard())
        elif data == "menu:rgb":
            draft = _draft(context, chat_id)
            await _edit(query, ui.rgb_text(draft), ui.rgb_keyboard(draft))
        elif data.startswith("rgb:"):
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
            await _edit(
                query, ui.notification_text(), ui.notification_keyboard()
            )
        elif data.startswith("notify:"):
            pattern = data.split(":", 1)[1]
            command = dispatcher.command_for("notification").build(pattern)
            await dispatcher.send(chat_id, command)
            await _edit(
                query,
                "Notification sent: %s" % pattern,
                ui.notification_keyboard(),
            )
        elif data == "menu:audio":
            await _edit(
                query,
                ui.audio_text(_config(context).audio_upload_enabled),
                ui.audio_keyboard(),
            )
        elif data == "audio:soon":
            raise CommandUnavailable(
                "Audio upload conversion is not enabled yet. "
                "Use 'Play a file on the SD card'."
            )
        elif data == "audio:boot":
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
            context.bot_data.setdefault("awaiting", {})[chat_id] = _AWAITING_AUDIO
            await query.message.reply_text(
                "Send the SD-card filename to play (for example alert.wav or boot).",
                reply_markup=ForceReply(selective=True),
            )
            await _safe_answer(query)
            return
        elif data in ("menu:status", "status:refresh"):
            await _safe_answer(query, "Requesting status...")
            payload = await dispatcher.request_status(chat_id)
            await _edit(query, ui.status_text(payload), ui.status_keyboard())
        else:
            raise ValidationError("Unknown menu action.")
        await _safe_answer(query)
    except BotError as exc:
        await _safe_answer(query, str(exc), alert=True)
    except Exception:
        logger.exception("Inline callback failed for %r", data)
        await _safe_answer(query, "Something went wrong.", alert=True)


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

    application.add_handler(CommandHandler("start", cmd_start))
    application.add_handler(CommandHandler("help", cmd_help))
    application.add_handler(CommandHandler("register", cmd_register))
    application.add_handler(CommandHandler("unregister", cmd_unregister))
    application.add_handler(CommandHandler("device", cmd_device))
    application.add_handler(CommandHandler("rgb", cmd_rgb))
    application.add_handler(CommandHandler("notify", cmd_notify))
    application.add_handler(CommandHandler("notification", cmd_notify))
    application.add_handler(CommandHandler("audio", cmd_audio))
    application.add_handler(CommandHandler("play", cmd_play))
    application.add_handler(CommandHandler("status", cmd_status))

    application.add_handler(CallbackQueryHandler(on_callback))
    application.add_handler(
        MessageHandler(filters.PHOTO | filters.Document.IMAGE, on_image)
    )
    application.add_handler(
        MessageHandler(
            filters.AUDIO | filters.VOICE | filters.Document.AUDIO, on_audio
        )
    )
    application.add_handler(
        MessageHandler(filters.TEXT & ~filters.COMMAND, on_text)
    )
    application.add_error_handler(on_error)
    return application
