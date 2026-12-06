"""Turn validated commands into stored assets and MQTT publishes."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from .assets.audio import AudioAssetProcessor
from .assets.images import ImageAssetProcessor
from .assets.store import AssetStore
from .commands import default_commands
from .commands.base import AssetJob, OutboundCommand
from .errors import AssetError, CommandUnavailable, NotRegistered, ValidationError
from .mqtt_pub import MqttPublisher
from .store import Registration, RegistrationStore

logger = logging.getLogger(__name__)

_FILENAME_LIMIT = 63
_URL_LIMIT = 255


@dataclass
class DispatchResult:
    suffix: str
    topic: str
    payload: dict
    filename: str | None = None
    download_url: str | None = None


class Dispatcher:
    def __init__(
        self,
        registrations: RegistrationStore,
        publisher: MqttPublisher,
        assets: AssetStore,
        images: ImageAssetProcessor,
        audio: AudioAssetProcessor,
        *,
        status_timeout: float = 8.0,
        min_asset_interval: float = 1.0,
    ) -> None:
        self.registrations = registrations
        self.publisher = publisher
        self.assets = assets
        self.images = images
        self.audio = audio
        self.status_timeout = status_timeout
        self.min_asset_interval = min_asset_interval
        self._commands = {cmd.suffix: cmd for cmd in default_commands()}
        self._locks: dict[str, asyncio.Lock] = {}
        self._asset_last: dict[str, float] = {}

    def command_for(self, suffix: str):
        try:
            return self._commands[suffix]
        except KeyError as exc:
            raise ValidationError("Unknown command '%s'." % suffix) from exc

    def _registration(self, chat_id: int) -> Registration:
        registration = self.registrations.get(chat_id)
        if registration is None:
            raise NotRegistered(
                "This chat is not registered. Use /register <device_id> <pairing_code>."
            )
        return registration

    def _lock(self, device_id: str) -> asyncio.Lock:
        lock = self._locks.get(device_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[device_id] = lock
        return lock

    async def send(self, chat_id: int, command: OutboundCommand) -> DispatchResult:
        registration = self._registration(chat_id)
        adapter = self.command_for(command.suffix)
        if command.asset is None:
            adapter.validate(command.payload)
        async with self._lock(registration.device_id):
            payload = dict(command.payload)
            filename = None
            url = None
            if command.asset is not None:
                await self._throttle_asset(registration.device_id)
                payload, filename, url = await self._materialize(
                    registration, command.asset, payload
                )
            adapter.validate(payload)
            topic = await asyncio.to_thread(
                self.publisher.publish,
                registration.device_id,
                command.suffix,
                payload,
            )
        logger.info(
            "Command %s sent to %s (chat %s)",
            command.suffix,
            registration.device_id,
            chat_id,
        )
        return DispatchResult(
            suffix=command.suffix,
            topic=topic,
            payload=payload,
            filename=filename,
            download_url=url,
        )

    async def request_status(self, chat_id: int) -> dict | None:
        registration = self._registration(chat_id)
        return await asyncio.to_thread(
            self.publisher.publish_and_wait_status,
            registration.device_id,
            self.status_timeout,
        )

    async def _throttle_asset(self, device_id: str) -> None:
        last = self._asset_last.get(device_id)
        if last is None:
            return
        remaining = self.min_asset_interval - (time.monotonic() - last)
        if remaining > 0:
            await asyncio.sleep(remaining)

    async def _materialize(
        self,
        registration: Registration,
        asset: AssetJob,
        payload: dict,
    ) -> tuple[dict, str, str]:
        if asset.kind == "image":
            binary = await asyncio.to_thread(
                self.images.prepare,
                asset.data,
                threshold=registration.threshold,
                invert=registration.invert,
            )
            extension = ".bin"
        elif asset.kind == "audio":
            binary = await asyncio.to_thread(
                self.audio.prepare,
                asset.data,
                filename_hint=asset.filename_hint,
            )
            extension = ".pcm"
        else:
            raise CommandUnavailable("Unsupported asset kind '%s'." % asset.kind)

        filename = await asyncio.to_thread(
            self.assets.write, binary, extension, "tg"
        )
        url = self.assets.public_url(filename)

        if len(filename) > _FILENAME_LIMIT:
            raise AssetError("Generated filename is too long for the device.")
        if len(url) > _URL_LIMIT:
            raise AssetError(
                "Generated URL is longer than the device limit (%d chars)."
                % _URL_LIMIT
            )

        payload["download"] = url
        payload["filename"] = filename
        self._asset_last[registration.device_id] = time.monotonic()
        return payload, filename, url
