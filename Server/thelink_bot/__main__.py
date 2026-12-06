"""Entry point: python -m thelink_bot"""

from __future__ import annotations

import logging
import sys

from .assets.audio import AudioAssetProcessor
from .assets.images import ImageAssetProcessor
from .assets.store import AssetStore
from .config import Config
from .dispatcher import Dispatcher
from .errors import BotError, ConfigError
from .mqtt_pub import MqttPublisher
from .store import RegistrationStore
from .telegram_app import build_application

logger = logging.getLogger("thelink_bot")


def main() -> int:
    try:
        config = Config.from_env()
    except ConfigError as exc:
        print("Configuration error: %s" % exc, file=sys.stderr)
        return 2

    logging.basicConfig(
        level=getattr(logging, config.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # HTTP request URLs contain the Telegram bot token, including at INFO level.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    store = RegistrationStore(config.registration_db)
    store.init()
    try:
        for a_chat_id, b_chat_id in config.seed_pairs:
            store.link_peers(a_chat_id, b_chat_id, max_peers=config.max_peers)
    except BotError as exc:
        logger.error("Could not apply THELINK_PAIRS: %s", exc)
        return 2

    assets = AssetStore(config.image_dir, config.image_base_url)
    assets.ensure()
    removed = assets.cleanup(max_age_days=config.asset_max_age_days)
    if removed:
        logger.info("Removed %d expired assets", removed)

    publisher = MqttPublisher(
        config.mqtt_host,
        config.mqtt_port,
        config.mqtt_username,
        config.mqtt_password,
    )
    dispatcher = Dispatcher(
        store,
        publisher,
        assets,
        ImageAssetProcessor(),
        AudioAssetProcessor(config.audio_upload_enabled),
        status_timeout=config.status_timeout_s,
    )
    application = build_application(config, store, dispatcher)

    logger.info(
        "Starting bot (images=%s, broker=%s:%d, audio_upload=%s)",
        config.image_dir,
        config.mqtt_host,
        config.mqtt_port,
        config.audio_upload_enabled,
    )
    publisher.start()
    try:
        application.run_polling(drop_pending_updates=True)
    finally:
        publisher.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
