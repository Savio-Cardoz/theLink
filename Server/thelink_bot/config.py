"""Environment-driven configuration for the Telegram bot."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path

from .errors import ConfigError

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


def _env(name: str, default: str | None = None, required: bool = False) -> str:
    value = os.environ.get(name, default)
    if required and (value is None or not value.strip()):
        raise ConfigError("Missing required environment variable %s" % name)
    return (value or "").strip()


def _env_int(name: str, default: int, required: bool = False) -> int:
    raw = _env(name, str(default), required=required)
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError("%s must be an integer (got %r)" % (name, raw)) from exc


def _env_float(name: str, default: float) -> float:
    raw = _env(name, str(default))
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError("%s must be a number (got %r)" % (name, raw)) from exc


def _env_bool(name: str, default: bool = False) -> bool:
    raw = _env(name, "true" if default else "false").lower()
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    raise ConfigError("%s must be true/false (got %r)" % (name, raw))


def _env_pairs(name: str) -> tuple[tuple[int, int], ...]:
    raw = _env(name, "")
    if not raw:
        return ()
    pairs: list[tuple[int, int]] = []
    for item in raw.split(","):
        entry = item.strip()
        if not entry:
            continue
        parts = entry.split(":")
        if len(parts) != 2:
            raise ConfigError(
                "%s entries must be <chat_a>:<chat_b> (got %r)" % (name, entry)
            )
        try:
            a_chat = int(parts[0])
            b_chat = int(parts[1])
        except ValueError as exc:
            raise ConfigError(
                "%s entries must be numeric chat IDs (got %r)" % (name, entry)
            ) from exc
        if a_chat <= 0 or b_chat <= 0:
            raise ConfigError("%s requires positive private-chat IDs" % name)
        if a_chat == b_chat:
            raise ConfigError("%s cannot pair a chat with itself (%r)" % (name, entry))
        pairs.append((a_chat, b_chat))
    return tuple(pairs)


@dataclass(frozen=True)
class Config:
    telegram_bot_token: str
    mqtt_host: str
    mqtt_port: int
    mqtt_username: str
    mqtt_password: str
    image_dir: Path
    image_base_url: str
    pairing_code: str
    registration_db: Path
    audio_upload_enabled: bool
    image_preview: bool
    max_image_mb: int
    preview_ttl_s: float
    max_peers: int
    pair_invite_ttl_s: float
    seed_pairs: tuple[tuple[int, int], ...]
    asset_max_age_days: int
    status_timeout_s: float
    default_volume: int
    log_level: str

    @classmethod
    def from_env(cls) -> "Config":
        token = _env("TELEGRAM_BOT_TOKEN", required=True)
        pairing_code = _env("PAIRING_CODE", required=True)

        image_base_url = _env(
            "IMAGE_BASE_URL", "http://80.225.207.106/esp32_images"
        ).rstrip("/")
        if not image_base_url.startswith(("http://", "https://")):
            raise ConfigError(
                "IMAGE_BASE_URL must start with http:// or https:// (got %r)"
                % image_base_url
            )

        cfg = cls(
            telegram_bot_token=token,
            mqtt_host=_env("MQTT_HOST", "127.0.0.1"),
            mqtt_port=_env_int("MQTT_PORT", 1883),
            mqtt_username=_env("MQTT_USERNAME", ""),
            mqtt_password=_env("MQTT_PASSWORD", ""),
            image_dir=Path(
                _env("IMAGE_DIR", "/var/www/thelink/esp32_images")
            ).expanduser(),
            image_base_url=image_base_url,
            pairing_code=pairing_code,
            registration_db=Path(
                _env("REGISTRATION_DB", "/var/lib/thelink-bot/registrations.db")
            ).expanduser(),
            audio_upload_enabled=_env_bool("AUDIO_UPLOAD_ENABLED", False),
            image_preview=_env_bool("IMAGE_PREVIEW", True),
            max_image_mb=_env_int("MAX_IMAGE_MB", 10),
            preview_ttl_s=_env_float("PREVIEW_TTL_S", 300.0),
            max_peers=_env_int("THELINK_MAX_PEERS", 1),
            pair_invite_ttl_s=_env_float("PAIR_INVITE_TTL_S", 600.0),
            seed_pairs=_env_pairs("THELINK_PAIRS"),
            asset_max_age_days=_env_int("ASSET_MAX_AGE_DAYS", 7),
            status_timeout_s=_env_float("STATUS_TIMEOUT_S", 8.0),
            default_volume=_env_int("DEFAULT_VOLUME", 80),
            log_level=_env("LOG_LEVEL", "INFO").upper(),
        )

        if not (1 <= cfg.mqtt_port <= 65535):
            raise ConfigError("MQTT_PORT must be between 1 and 65535")
        if not (1 <= cfg.max_image_mb <= 50):
            raise ConfigError("MAX_IMAGE_MB must be between 1 and 50")
        if not math.isfinite(cfg.preview_ttl_s) or cfg.preview_ttl_s <= 0:
            raise ConfigError("PREVIEW_TTL_S must be positive")
        if not (0 <= cfg.max_peers <= 100):
            raise ConfigError("THELINK_MAX_PEERS must be between 0 and 100")
        if not math.isfinite(cfg.pair_invite_ttl_s) or cfg.pair_invite_ttl_s <= 0:
            raise ConfigError("PAIR_INVITE_TTL_S must be positive")
        if not (0 <= cfg.asset_max_age_days <= 3650):
            raise ConfigError("ASSET_MAX_AGE_DAYS must be between 0 and 3650")
        if not (0 <= cfg.default_volume <= 100):
            raise ConfigError("DEFAULT_VOLUME must be between 0 and 100")
        if not math.isfinite(cfg.status_timeout_s) or cfg.status_timeout_s <= 0:
            raise ConfigError("STATUS_TIMEOUT_S must be positive")
        return cfg
