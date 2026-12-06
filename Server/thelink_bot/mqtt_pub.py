"""Thin paho-mqtt wrapper that publishes commands and waits for status replies."""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass

import paho.mqtt.client as mqtt

from .errors import PublishFailed

logger = logging.getLogger(__name__)

_QOS = 1


def cmd_topic(device_id: str, suffix: str) -> str:
    return "thelink/%s/cmd/%s" % (device_id, suffix)


def _parse_status(topic: str) -> str | None:
    parts = topic.split("/")
    if len(parts) == 4 and parts[0] == "thelink" and parts[2] == "evt":
        if parts[3] == "status":
            return parts[1].upper()
    return None


@dataclass
class _Waiter:
    event: threading.Event
    payload: dict | None = None


class MqttPublisher:
    """Owns one MQTT client for the whole bot process."""

    def __init__(
        self,
        host: str,
        port: int,
        username: str = "",
        password: str = "",
    ) -> None:
        self.host = host
        self.port = port
        self._client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id="thelink-telegram-bot",
            clean_session=True,
        )
        if username:
            self._client.username_pw_set(username, password or None)
        self._client.on_connect = self._on_connect
        self._client.on_disconnect = self._on_disconnect
        self._client.on_message = self._on_message
        self._connected = threading.Event()
        self._lock = threading.Lock()
        self._waiters: dict[str, list[_Waiter]] = {}
        self._started = False

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._client.connect_async(self.host, self.port, keepalive=30)
        self._client.loop_start()
        logger.info("MQTT client connecting to %s:%s", self.host, self.port)

    def stop(self) -> None:
        if not self._started:
            return
        self._started = False
        try:
            self._client.disconnect()
        finally:
            self._client.loop_stop()
            self._connected.clear()
        logger.info("MQTT client stopped")

    @property
    def is_connected(self) -> bool:
        return self._connected.is_set()

    # -- paho callbacks ----------------------------------------------------
    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code == 0:
            self._connected.set()
            client.subscribe("thelink/+/evt/status", qos=_QOS)
            logger.info("MQTT connected to %s:%s; subscribed to evt/status", self.host, self.port)
        else:
            self._connected.clear()
            logger.warning("MQTT connection refused: %s", reason_code)

    def _on_disconnect(self, client, userdata, flags, reason_code, properties):
        self._connected.clear()
        logger.warning("MQTT disconnected: %s", reason_code)

    def _on_message(self, client, userdata, message):
        device_id = _parse_status(message.topic)
        if device_id is None:
            return
        try:
            payload = json.loads(message.payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            logger.warning("Ignoring non-JSON status from %s", device_id)
            return
        if not isinstance(payload, dict):
            return
        with self._lock:
            waiters = self._waiters.get(device_id)
            if waiters:
                for waiter in waiters:
                    waiter.payload = payload
                    waiter.event.set()

    # -- publishing --------------------------------------------------------
    def publish(self, device_id: str, suffix: str, payload: dict) -> str:
        if not self._connected.wait(timeout=2.0):
            raise PublishFailed(
                "MQTT broker is not reachable; cannot reach the device right now."
            )
        topic = cmd_topic(device_id, suffix)
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        info = self._client.publish(topic, data, qos=_QOS, retain=False)
        if info.rc != mqtt.MQTT_ERR_SUCCESS:
            raise PublishFailed("MQTT publish failed: %s" % mqtt.error_string(info.rc))
        try:
            info.wait_for_publish(timeout=3.0)
        except (RuntimeError, ValueError) as exc:
            raise PublishFailed("MQTT publish was not acknowledged.") from exc
        if not info.is_published():
            raise PublishFailed("MQTT publish was not acknowledged in time.")
        logger.info("Published %s to %s", suffix, topic)
        return topic

    def publish_and_wait_status(self, device_id: str, timeout: float) -> dict | None:
        waiter = _Waiter(threading.Event())
        with self._lock:
            self._waiters.setdefault(device_id, []).append(waiter)
        try:
            self.publish(device_id, "status", {})
            if waiter.event.wait(timeout):
                return waiter.payload
            return None
        finally:
            with self._lock:
                waiters = self._waiters.get(device_id)
                if waiters is not None:
                    try:
                        waiters.remove(waiter)
                    except ValueError:
                        pass
                    if not waiters:
                        self._waiters.pop(device_id, None)
