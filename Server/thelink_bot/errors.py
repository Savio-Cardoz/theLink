"""Shared exception types for the bot."""


class BotError(Exception):
    """Base class for expected, user-reportable failures."""


class ConfigError(BotError):
    """Configuration is missing or invalid."""


class ValidationError(BotError):
    """A command payload or user input is invalid."""


class CommandUnavailable(BotError):
    """The requested command is intentionally not enabled yet."""


class NotRegistered(BotError):
    """The Telegram chat is not bound to a device."""


class AssetError(BotError):
    """An uploaded asset could not be processed or stored."""


class PublishFailed(BotError):
    """The MQTT publish did not succeed."""
