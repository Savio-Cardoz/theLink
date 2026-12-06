"""Unit tests that avoid Telegram, MQTT and network access."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER_DIR))

from thelink_bot.assets.images import EXPECTED_SIZE, ImageAssetProcessor  # noqa: E402
from thelink_bot.assets.store import AssetStore  # noqa: E402
from thelink_bot.commands import default_commands  # noqa: E402
from thelink_bot.commands.audio import AudioCommand  # noqa: E402
from thelink_bot.commands.display import DisplayCommand  # noqa: E402
from thelink_bot.commands.notification import NotificationCommand  # noqa: E402
from thelink_bot.commands.rgb import RgbCommand  # noqa: E402
from thelink_bot.commands.status import StatusCommand  # noqa: E402
from thelink_bot.errors import ValidationError  # noqa: E402
from thelink_bot.store import RegistrationStore  # noqa: E402
from thelink_bot.validation import (  # noqa: E402
    normalize_device_id,
    validate_color,
    validate_filename,
)

try:
    from PIL import Image
except ImportError:  # pragma: no cover - optional at test time
    Image = None

try:
    import paho.mqtt  # noqa: F401

    HAVE_PAHO = True
except ImportError:  # pragma: no cover - optional at test time
    HAVE_PAHO = False


class ValidationTests(unittest.TestCase):
    def test_device_id_is_normalized(self):
        self.assertEqual(normalize_device_id("0a1b2c3d4e5f"), "0A1B2C3D4E5F")

    def test_device_id_rejects_bad_values(self):
        for bad in ("", "abc", "0A1B2C3D4E5G", "0A1B2C3D4E5F00"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    normalize_device_id(bad)

    def test_filename(self):
        self.assertEqual(validate_filename(" alert.wav "), "alert.wav")
        for bad in ("", "../x", "a" * 64, "with space"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_filename(bad)

    def test_colour(self):
        self.assertEqual(validate_color("ff0000"), "#FF0000")
        with self.assertRaises(ValidationError):
            validate_color("#GG0000")


class CommandTests(unittest.TestCase):
    def test_registry_has_all_suffixes(self):
        suffixes = {command.suffix for command in default_commands()}
        self.assertEqual(
            suffixes, {"display", "rgb", "notification", "audio", "status"}
        )

    def test_display_requires_bytes(self):
        with self.assertRaises(ValidationError):
            DisplayCommand().from_image(b"")

    def test_display_builds_asset(self):
        command = DisplayCommand().from_image(b"not-an-image")
        self.assertEqual(command.suffix, "display")
        self.assertEqual(command.payload, {"download": "", "filename": ""})
        self.assertIsNotNone(command.asset)
        self.assertEqual(command.asset.kind, "image")

    def test_rgb_single_field(self):
        command = RgbCommand().build(enable=False)
        self.assertEqual(command.payload, {"enable": False})

    def test_rgb_pattern_enables(self):
        command = RgbCommand().build(pattern="fade")
        self.assertEqual(command.payload, {"pattern": "fade", "enable": True})

    def test_rgb_normalizes_colour_and_validates_brightness(self):
        command = RgbCommand().build(color="00ff00", brightness=50)
        self.assertEqual(command.payload["color"], "#00FF00")
        with self.assertRaises(ValidationError):
            RgbCommand().build(brightness=101)
        with self.assertRaises(ValidationError):
            RgbCommand().build(brightness=True)

    def test_rgb_rejects_unknown_keys_and_empty(self):
        with self.assertRaises(ValidationError):
            RgbCommand().build()
        with self.assertRaises(ValidationError):
            RgbCommand().validate({"pixels": []})

    def test_notification(self):
        command = NotificationCommand().build("rainbow_cycle")
        self.assertEqual(command.payload, {"message": "rainbow_cycle"})
        with self.assertRaises(ValidationError):
            NotificationCommand().build("nope")

    def test_audio_play(self):
        command = AudioCommand().build_play("boot", volume=80)
        self.assertEqual(
            command.payload,
            {"download": "", "filename": "boot", "volume": 80},
        )
        with self.assertRaises(ValidationError):
            AudioCommand().build_play("../boot")

    def test_audio_upload_requires_data(self):
        with self.assertRaises(ValidationError):
            AudioCommand().from_upload(b"")

    def test_status_is_empty(self):
        self.assertEqual(StatusCommand().build().payload, {})


class StoreTests(unittest.TestCase):
    def test_registration_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = RegistrationStore(Path(tmp) / "reg.db")
            store.init()
            self.assertIsNone(store.get(1))
            registration = store.register(1, "0a1b2c3d4e5f")
            self.assertEqual(registration.device_id, "0A1B2C3D4E5F")
            updated = store.update_settings(1, threshold=90, invert=True, volume=40)
            self.assertEqual(updated.threshold, 90)
            self.assertTrue(updated.invert)
            self.assertEqual(updated.volume, 40)
            self.assertTrue(store.unregister(1))
            self.assertIsNone(store.get(1))
            self.assertFalse(store.unregister(1))

    def test_asset_store_uses_unique_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssetStore(tmp, "http://host/esp32_images/")
            name_a = store.write(b"aaa", ".bin")
            name_b = store.write(b"bbb", ".bin")
            self.assertNotEqual(name_a, name_b)
            self.assertTrue((Path(tmp) / name_a).is_file())
            self.assertEqual(
                store.public_url(name_a), "http://host/esp32_images/" + name_a
            )
            removed = store.cleanup(max_age_days=0)
            self.assertEqual(removed, 2)


@unittest.skipIf(Image is None, "Pillow is not installed")
class ConversionTests(unittest.TestCase):
    def test_converts_to_expected_size(self):
        import io
        import struct

        image = Image.new("RGB", (320, 240), "white")
        buffer = io.BytesIO()
        image.save(buffer, format="PNG")
        binary = ImageAssetProcessor().prepare(buffer.getvalue())
        self.assertEqual(len(binary), EXPECTED_SIZE)
        self.assertEqual(len(binary), 41036)
        magic, color_format, _flags, width, height, _reserved = struct.unpack(
            "<HHHHHH", binary[:12]
        )
        self.assertEqual(magic, 0x0019)
        self.assertEqual(color_format, 0x07)
        self.assertEqual((width, height), (200, 200))


@unittest.skipUnless(HAVE_PAHO, "paho-mqtt is not installed")
class MqttPublisherTests(unittest.TestCase):
    def test_connect_subscribes_to_status_events(self):
        from thelink_bot.mqtt_pub import MqttPublisher

        publisher = MqttPublisher("127.0.0.1", 1883)
        calls = []

        class FakeClient:
            def subscribe(self, topic, qos=0):
                calls.append((topic, qos))

        publisher._on_connect(FakeClient(), None, {}, 0, None)
        self.assertEqual(calls, [("thelink/+/evt/status", 1)])
        self.assertTrue(publisher.is_connected)


if __name__ == "__main__":
    unittest.main()
