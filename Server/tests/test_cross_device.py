"""Cross-device consent, routing and preview tests, with no external services."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PIL import Image  # noqa: E402
from telegram import Chat, Message, Update  # noqa: E402
from telegram.ext import CommandHandler, MessageHandler  # noqa: E402

from thelink_bot import telegram_app as app  # noqa: E402
from thelink_bot.assets.audio import AudioAssetProcessor  # noqa: E402
from thelink_bot.assets.images import ImageAssetProcessor  # noqa: E402
from thelink_bot.assets.store import AssetStore  # noqa: E402
from thelink_bot.config import Config  # noqa: E402
from thelink_bot.dispatcher import Dispatcher  # noqa: E402
from thelink_bot.errors import (
    ConfigError,
    NotRegistered,
    PublishFailed,
    ValidationError,
)  # noqa: E402
from thelink_bot.mqtt_pub import MqttPublisher  # noqa: E402
from thelink_bot.pairing import PairAttemptLimiter  # noqa: E402
from thelink_bot.previews import PreviewStore  # noqa: E402
from thelink_bot.store import RegistrationStore  # noqa: E402

A_DEVICE = "AABBCCDDEE01"
B_DEVICE = "AABBCCDDEE02"
C_DEVICE = "AABBCCDDEE03"


def configuration(directory):
    with patch.dict(
        "os.environ",
        {
            "TELEGRAM_BOT_TOKEN": "123456:ABC",
            "PAIRING_CODE": "device-code",
            "REGISTRATION_DB": str(Path(directory) / "reg.db"),
            "IMAGE_DIR": str(Path(directory) / "assets"),
            "IMAGE_BASE_URL": "http://host/esp32_images",
        },
        clear=True,
    ):
        return Config.from_env()


def image_bytes():
    buffer = io.BytesIO()
    Image.new("RGB", (64, 64), (100, 100, 100)).save(buffer, format="PNG")
    return buffer.getvalue()


class FakePublisher:
    def __init__(self):
        self.calls = []
        self.status_calls = []

    def publish(self, device, suffix, payload):
        self.calls.append((device, suffix, dict(payload)))
        return "thelink/%s/cmd/%s" % (device, suffix)

    def publish_and_wait_status(self, device, timeout):
        self.status_calls.append(device)
        return {"device_id": device, "image": "test.bin"}


class PeerStoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = RegistrationStore(Path(self.directory.name) / "reg.db")
        self.store.init()
        for chat, device in ((1, A_DEVICE), (2, B_DEVICE), (3, C_DEVICE)):
            self.store.register(chat, device)

    def pair(self):
        code = self.store.create_invite(1, 600, label="Alice")
        self.store.redeem_invite(code, 2, redeemer_label="Bob")
        return code

    def test_pair_is_mutual_and_uses_each_users_label(self):
        self.pair()
        self.assertTrue(self.store.is_peer(1, 2))
        self.assertTrue(self.store.is_peer(2, 1))
        self.assertEqual(self.store.list_peers(1)[0].label, "Bob")
        self.assertEqual(self.store.list_peers(2)[0].label, "Alice")
        self.assertFalse(self.store.is_peer(3, 1))

    def test_code_is_unambiguous_case_insensitive_and_single_use(self):
        code = self.store.create_invite(1, 600)
        self.assertRegex(code, r"^[A-HJ-NP-Z2-9]{6}$")
        self.store.redeem_invite(code.lower(), 2)
        with self.assertRaisesRegex(ValidationError, "already used"):
            self.store.redeem_invite(code, 3)

    def test_cannot_pair_with_self(self):
        code = self.store.create_invite(1, 600)
        with self.assertRaisesRegex(ValidationError, "yourself"):
            self.store.redeem_invite(code, 1)
        self.assertEqual(self.store.list_peers(1), [])
        self.store.redeem_invite(code, 2)

    def test_expired_invite_is_rejected(self):
        code = self.store.create_invite(1, 600)
        with self.store._connection() as connection:
            connection.execute(
                "UPDATE pair_invites SET expires_at = ?", ("2000-01-01T00:00:00+00:00",)
            )
        with self.assertRaisesRegex(ValidationError, "expired"):
            self.store.redeem_invite(code, 2)

    def test_both_users_must_be_registered(self):
        with self.assertRaises(NotRegistered):
            self.store.create_invite(4, 600)
        code = self.store.create_invite(1, 600)
        with self.assertRaises(NotRegistered):
            self.store.redeem_invite(code, 4)
        self.store.unregister(1)
        with self.assertRaises(ValidationError):
            self.store.redeem_invite(code, 2)

    def test_limit_applies_to_both_sides_without_consuming_failed_invite(self):
        self.pair()
        with self.assertRaisesRegex(ValidationError, "limit"):
            self.store.create_invite(1, 600)
        for redeemer in (1, 2):
            code = self.store.create_invite(3, 600)
            with self.assertRaisesRegex(ValidationError, "maximum"):
                self.store.redeem_invite(code, redeemer)
            self.assertFalse(self.store.is_peer(3, redeemer))
        self.store.remove_peer(1, 2)
        self.store.redeem_invite(code, 2)

    def test_only_latest_invite_can_be_redeemed(self):
        old = self.store.create_invite(1, 600)
        new = self.store.create_invite(1, 600)
        with self.assertRaises(ValidationError):
            self.store.redeem_invite(old, 2)
        self.store.redeem_invite(new, 2)

    def test_unpair_removes_both_directions_and_revokes_both_invites(self):
        self.pair()
        codes = [self.store.create_invite(chat, 600, max_peers=2) for chat in (1, 2)]
        self.assertTrue(self.store.remove_peer(2, 1))
        self.assertFalse(self.store.is_peer(1, 2))
        self.assertEqual(self.store.list_peers(2), [])
        self.assertFalse(self.store.remove_peer(1, 2))
        for code in codes:
            with self.assertRaises(ValidationError):
                self.store.redeem_invite(code, 3)

    def test_unregister_removes_links_and_revokes_participants_invites(self):
        self.pair()
        code = self.store.create_invite(2, 600, max_peers=2)
        self.store.unregister(1)
        self.assertEqual(self.store.list_peers(2), [])
        with self.assertRaises(ValidationError):
            self.store.redeem_invite(code, 3)

    def test_one_direction_does_not_authorize_sending(self):
        self.pair()
        with self.store._connection() as connection:
            connection.execute("DELETE FROM peer_links WHERE owner_chat_id = 2")
        self.assertFalse(self.store.is_peer(1, 2))
        self.assertEqual(self.store.list_peers(1), [])

    def test_shared_device_lookup_preserves_registrations(self):
        self.store.register(2, A_DEVICE.lower())
        self.assertEqual(
            [row.chat_id for row in self.store.get_by_device(A_DEVICE)], [1, 2]
        )

    def test_concurrent_redemptions_across_store_instances_have_one_winner(self):
        code = self.store.create_invite(1, 600)
        barrier = threading.Barrier(2)

        def redeem(chat):
            store = RegistrationStore(self.store.path)
            barrier.wait(timeout=2)
            try:
                store.redeem_invite(code, chat)
                return True
            except ValidationError:
                return False

        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(redeem, (2, 3)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(len(self.store.list_peers(1)), 1)

    def test_schema_upgrade_preserves_existing_registration_and_invite(self):
        with self.store._connection() as connection:
            connection.execute("DROP TABLE pair_invites")
            connection.execute("""CREATE TABLE pair_invites (code TEXT PRIMARY KEY,
                inviter_chat_id INTEGER, created_at TEXT, expires_at TEXT, used_at TEXT)""")
            connection.execute("""INSERT INTO pair_invites VALUES
                ('ABC234', 1, '2026-01-01', '2099-01-01T00:00:00+00:00', NULL)""")
        self.store.init()
        self.store.init()
        self.store.redeem_invite("ABC234", 2)
        self.assertEqual(self.store.get(1).device_id, A_DEVICE)
        self.assertEqual(self.store.list_peers(2)[0].label, A_DEVICE)

    def test_seed_pairs_are_idempotent_and_respect_limits(self):
        self.store.link_peers(1, 2)
        self.store.link_peers(1, 2)
        with self.assertRaises(ValidationError):
            self.store.link_peers(1, 3)
        with self.assertRaises(ValidationError):
            self.store.link_peers(1, 1)
        self.assertEqual(len(self.store.list_peers(1)), 1)


class MqttWaiterTests(unittest.TestCase):
    def message(self, publisher, device=A_DEVICE):
        publisher._on_message(
            None,
            None,
            SimpleNamespace(
                topic="thelink/%s/evt/status" % device,
                payload=json.dumps({"device_id": device}).encode(),
            ),
        )

    def test_same_device_reply_reaches_both_concurrent_waiters(self):
        publisher = MqttPublisher("127.0.0.1", 1883)
        barrier = threading.Barrier(2)

        def publish(*args):
            index = barrier.wait(timeout=2)
            if index == 0:
                self.message(publisher)

        publisher.publish = publish
        with ThreadPoolExecutor(2) as pool:
            results = list(
                pool.map(
                    lambda _: publisher.publish_and_wait_status(A_DEVICE, 2), range(2)
                )
            )
        self.assertEqual(results, [{"device_id": A_DEVICE}] * 2)
        self.assertEqual(publisher._waiters, {})

    def test_timeout_removes_only_its_own_waiter(self):
        publisher = MqttPublisher("127.0.0.1", 1883)
        barrier = threading.Barrier(2)
        publisher.publish = lambda *args: barrier.wait(timeout=2)
        with ThreadPoolExecutor(2) as pool:
            short = pool.submit(publisher.publish_and_wait_status, A_DEVICE, 0.01)
            long = pool.submit(publisher.publish_and_wait_status, A_DEVICE, 2)
            self.assertIsNone(short.result(timeout=2))
            self.assertEqual(len(publisher._waiters[A_DEVICE]), 1)
            self.message(publisher, B_DEVICE)
            self.assertFalse(long.done())
            self.message(publisher)
            self.assertEqual(long.result(timeout=2), {"device_id": A_DEVICE})
        self.assertEqual(publisher._waiters, {})

    def test_publish_failure_cleans_up_waiter(self):
        publisher = MqttPublisher("127.0.0.1", 1883)
        publisher.publish = Mock(side_effect=PublishFailed("offline"))
        with self.assertRaises(PublishFailed):
            publisher.publish_and_wait_status(A_DEVICE, 1)
        self.assertEqual(publisher._waiters, {})


class CrossDeviceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = configuration(self.directory.name)
        self.store = RegistrationStore(self.config.registration_db)
        self.store.init()
        for chat, device in ((1, A_DEVICE), (2, B_DEVICE), (3, C_DEVICE)):
            self.store.register(chat, device)
        self.store.update_settings(2, threshold=40, invert=True, volume=25)
        self.store.link_peers(1, 2, a_label="Alice", b_label="Bob")
        self.publisher = FakePublisher()
        self.images = ImageAssetProcessor()
        self.images.prepare = Mock(wraps=self.images.prepare)
        self.dispatcher = Dispatcher(
            self.store,
            self.publisher,
            AssetStore(self.config.image_dir, self.config.image_base_url),
            self.images,
            AudioAssetProcessor(False),
            min_asset_interval=0,
        )
        self.context = SimpleNamespace(
            bot_data={
                "config": self.config,
                "store": self.store,
                "dispatcher": self.dispatcher,
                "previews": PreviewStore(),
            },
            user_data={"target_chat_id": 2},
            args=[],
        )
        remote = SimpleNamespace(
            download_as_bytearray=AsyncMock(return_value=bytearray(image_bytes()))
        )
        source = SimpleNamespace(file_size=100, get_file=AsyncMock(return_value=remote))
        self.message = SimpleNamespace(
            chat_id=1,
            chat=SimpleNamespace(id=1, type="private"),
            photo=[source],
            document=None,
            text="boot",
            reply_text=AsyncMock(),
            reply_photo=AsyncMock(),
        )
        self.update = SimpleNamespace(
            effective_chat=SimpleNamespace(id=1, send_action=AsyncMock()),
            effective_user=SimpleNamespace(id=1, first_name="Alice", username=None),
            effective_message=self.message,
        )

    async def upload(self):
        await app.on_image(self.update, self.context)
        self.message.reply_photo.assert_awaited_once()
        keyboard = self.message.reply_photo.call_args.kwargs["reply_markup"]
        return keyboard.inline_keyboard[0][0].callback_data

    async def callback(self, data, user_id=1, chat_id=1, chat_type="private"):
        query = SimpleNamespace(
            data=data,
            from_user=SimpleNamespace(id=user_id),
            message=self.message
            if chat_id == 1
            else SimpleNamespace(
                chat_id=chat_id,
                chat=SimpleNamespace(type=chat_type),
                reply_text=AsyncMock(),
            ),
            answer=AsyncMock(),
            edit_message_text=AsyncMock(),
            edit_message_caption=AsyncMock(),
        )
        await app.on_callback(SimpleNamespace(callback_query=query), self.context)
        return query

    def assert_no_delivery(self):
        self.assertEqual(self.publisher.calls, [])
        self.assertEqual(list(self.config.image_dir.glob("*.bin")), [])

    async def test_preview_is_exact_and_requires_confirmation_even_with_legacy_flag_disabled(
        self,
    ):
        self.context.bot_data["config"] = replace(self.config, image_preview=False)
        data = await self.upload()
        pending = self.context.bot_data["previews"].get(data.split(":")[2])
        preview = self.message.reply_photo.call_args.kwargs["photo"].input_file_content
        self.assertEqual(
            preview, self.images.preview_png(pending.command.asset.prepared)
        )
        with Image.open(io.BytesIO(preview)) as rendered:
            self.assertEqual(rendered.size, (200, 200))
        self.assertEqual(pending.target_chat_id, 2)
        self.assert_no_delivery()

    async def test_confirmation_routes_to_peer_once_and_stores_the_previewed_bytes(
        self,
    ):
        data = await self.upload()
        pending = self.context.bot_data["previews"].get(data.split(":")[2])
        query = await self.callback(data)
        self.assertEqual(self.publisher.calls[0][:2], (B_DEVICE, "display"))
        payload = self.publisher.calls[0][2]
        self.assertEqual(
            (self.config.image_dir / payload["filename"]).read_bytes(),
            pending.command.asset.prepared,
        )
        self.images.prepare.assert_called_once_with(
            image_bytes(), threshold=40, invert=True
        )
        caption = query.edit_message_caption.call_args.kwargs["caption"]
        self.assertIn("Bob", caption)
        self.assertIn(B_DEVICE, caption)
        self.assertNotIn("http://", caption)
        self.assertLess(len(payload["filename"]), 63)
        self.assertLessEqual(len(payload["download"]), 255)
        self.assertRegex(payload["filename"], r"^tg-\d{8}-\d{6}-[0-9a-f]{16}\.bin$")
        repeated = await self.callback(data)
        repeated.edit_message_caption.assert_not_awaited()
        self.assertEqual(len(self.publisher.calls), 1)

    async def test_cancel_does_not_create_asset_or_publish(self):
        data = await self.upload()
        await self.callback(data.replace("pv:ok:", "pv:no:"))
        await self.callback(data)
        self.assert_no_delivery()

    async def test_another_user_or_chat_cannot_confirm_or_cancel(self):
        data = await self.upload()
        for action in (data, data.replace("pv:ok:", "pv:no:")):
            await self.callback(action, user_id=3)
            await self.callback(action, user_id=3, chat_id=3)
        self.assert_no_delivery()
        await self.callback(data)
        self.assertEqual(len(self.publisher.calls), 1)

    async def test_missing_callback_sender_cannot_cancel(self):
        data = await self.upload()
        query = SimpleNamespace(
            from_user=None, message=self.message, answer=AsyncMock()
        )
        await app._handle_preview_callback(
            query, self.context, data.replace("pv:ok:", "pv:no:")
        )
        self.assertIsNotNone(self.context.bot_data["previews"].get(data.split(":")[2]))

    async def test_expired_preview_cannot_publish(self):
        now = [0.0]
        self.context.bot_data["previews"] = PreviewStore(10, clock=lambda: now[0])
        data = await self.upload()
        now[0] = 10
        await self.callback(data)
        self.assert_no_delivery()

    async def test_unpair_revokes_pending_preview(self):
        data = await self.upload()
        self.store.remove_peer(2, 1)
        await self.callback(data)
        self.assert_no_delivery()

    async def test_device_change_revokes_preview(self):
        data = await self.upload()
        self.store.register(2, C_DEVICE)
        await self.callback(data)
        self.assert_no_delivery()

    async def test_target_unregister_revokes_preview(self):
        data = await self.upload()
        self.store.unregister(2)
        await self.callback(data)
        self.assert_no_delivery()

    async def test_unregistered_photo_is_rejected_before_download(self):
        self.store.unregister(1)
        await app.on_image(self.update, self.context)
        self.message.photo[0].get_file.assert_not_awaited()
        self.message.reply_photo.assert_not_awaited()
        self.assert_no_delivery()

    async def test_actor_unregister_revokes_preview(self):
        data = await self.upload()
        self.store.unregister(1)
        await self.callback(data)
        self.assert_no_delivery()

    async def test_own_device_send_is_unchanged(self):
        self.context.user_data.clear()
        await self.callback(await self.upload())
        self.assertEqual(self.publisher.calls[0][0], A_DEVICE)
        self.images.prepare.assert_called_once_with(
            image_bytes(), threshold=128, invert=False
        )

    async def test_stale_target_falls_back_to_me_with_one_notice(self):
        self.store.unregister(2)
        await app.cmd_status(self.update, self.context)
        await app.cmd_status(self.update, self.context)
        self.assertEqual(self.publisher.status_calls, [A_DEVICE, A_DEVICE])
        notices = [
            call.args[0]
            for call in self.message.reply_text.call_args_list
            if "Switched to Me" in call.args[0]
        ]
        self.assertEqual(len(notices), 1)
        self.assertNotIn("target_chat_id", self.context.user_data)

    async def test_peer_target_blocks_control_commands_and_callbacks(self):
        self.context.args = ["boot"]
        self.context.bot_data["awaiting"] = {1: app._AWAITING_AUDIO}
        for handler in (
            app.cmd_rgb,
            app.cmd_notify,
            app.cmd_audio,
            app.cmd_play,
            app.on_audio,
            app.on_text,
        ):
            await handler(self.update, self.context)
            self.assertIn("Switch to Me", self.message.reply_text.call_args.args[0])
        for data in (
            "rgb:on",
            "notify:fade",
            "audio:boot",
            "audio:play",
            "menu:rgb",
            "menu:notify",
            "menu:audio",
        ):
            query = await self.callback(data)
            self.assertIn("Switch to Me", query.answer.call_args.kwargs["text"])
        self.assert_no_delivery()

    async def test_switching_to_me_restores_audio_control(self):
        await app.cmd_me(self.update, self.context)
        self.context.args = ["boot"]
        await app.cmd_play(self.update, self.context)
        self.assertEqual(
            self.publisher.calls,
            [(A_DEVICE, "audio", {"download": "", "filename": "boot", "volume": 80})],
        )

    async def test_status_selection_is_authorized_and_independent_of_image_target(self):
        await app.cmd_status(self.update, self.context)
        await self.callback("status:me")
        await self.callback("status:2")
        await self.callback("status:3")
        self.assertEqual(self.publisher.status_calls, [B_DEVICE, A_DEVICE, B_DEVICE])
        self.assertEqual(self.context.user_data["target_chat_id"], 2)

    async def test_forged_recipient_is_rejected(self):
        await self.callback("tgt:3")
        self.assertEqual(self.context.user_data["target_chat_id"], 2)
        self.context.user_data["target_chat_id"] = 3
        self.assertEqual(app._target_chat_id(1, self.context), 1)

    async def test_help_and_start_show_current_recipient_and_device(self):
        for handler in (app.cmd_help, app.cmd_start):
            await handler(self.update, self.context)
            text = self.message.reply_text.call_args.args[0]
            self.assertIn("Bob", text)
            self.assertIn(B_DEVICE, text)

    async def test_unpair_requires_confirmation_and_clears_both_previews(self):
        self.context.bot_data["previews"].put(
            chat_id=2,
            user_id=2,
            device_id=A_DEVICE,
            command=self.dispatcher.command_for("display").from_image(b"image"),
        )
        await self.upload()
        await self.callback("unpair:ok:forged")
        self.assertTrue(self.store.is_peer(1, 2))
        await app.cmd_unpair(self.update, self.context)
        self.assertTrue(self.store.is_peer(1, 2))
        keyboard = self.message.reply_text.call_args.kwargs["reply_markup"]
        await self.callback(keyboard.inline_keyboard[0][0].callback_data)
        self.assertFalse(self.store.is_peer(1, 2))
        self.assertFalse(self.store.is_peer(2, 1))
        self.assertEqual(len(self.context.bot_data["previews"]), 0)
        self.assert_no_delivery()

    async def test_pair_attempts_are_rate_limited(self):
        self.context.args = ["BAD234"]
        with patch.object(
            self.store, "redeem_invite", wraps=self.store.redeem_invite
        ) as redeem:
            for _ in range(6):
                await app.cmd_pair(self.update, self.context)
            self.assertEqual(redeem.call_count, 5)
        self.assertIn("Too many", self.message.reply_text.call_args.args[0])

    async def test_old_unpair_confirmation_cannot_remove_a_new_link(self):
        await app.cmd_unpair(self.update, self.context)
        keyboard = self.message.reply_text.call_args.kwargs["reply_markup"]
        data = keyboard.inline_keyboard[0][0].callback_data
        self.store.remove_peer(1, 2)
        self.store.link_peers(1, 3)
        await self.callback(data)
        self.assertTrue(self.store.is_peer(1, 3))

    async def test_publish_failure_is_reported_without_claiming_success(self):
        data = await self.upload()
        self.publisher.publish = Mock(side_effect=PublishFailed("Broker is offline"))
        query = await self.callback(data)
        self.assertIn("offline", query.answer.call_args.kwargs["text"])
        query.edit_message_caption.assert_not_awaited()

    async def test_group_callback_cannot_change_device(self):
        query = await self.callback("rgb:on", user_id=3, chat_id=-3, chat_type="group")
        self.assertIn("private chat", query.answer.call_args.kwargs["text"])
        self.assert_no_delivery()

    async def test_queued_send_rechecks_consent_after_waiting_for_device_lock(self):
        data = await self.upload()
        lock = self.dispatcher._lock(B_DEVICE)
        await lock.acquire()
        task = asyncio.create_task(self.callback(data))
        try:
            await asyncio.sleep(0)
            self.store.remove_peer(1, 2)
        finally:
            lock.release()
        await task
        self.assert_no_delivery()

    async def test_target_dispatch_uses_recipient_conversion_settings_and_own_alias(
        self,
    ):
        command = self.dispatcher.command_for("display").from_image(image_bytes())
        result = await self.dispatcher.send_to(2, command)
        self.assertEqual(result.topic, "thelink/%s/cmd/display" % B_DEVICE)
        self.images.prepare.assert_called_once_with(
            image_bytes(), threshold=40, invert=True
        )
        await self.dispatcher.send(
            1, self.dispatcher.command_for("rgb").build(enable=False)
        )
        self.assertEqual(self.publisher.calls[-1][0], A_DEVICE)
        self.assertEqual(
            await self.dispatcher.request_status(1),
            {"device_id": A_DEVICE, "image": "test.bin"},
        )

    async def test_shared_device_sends_are_serialized_with_unique_filenames(self):
        self.store.register(2, A_DEVICE)
        commands = [
            self.dispatcher.command_for("display").from_image(image_bytes())
            for _ in range(2)
        ]
        results = await asyncio.gather(
            self.dispatcher.send_to(1, commands[0]),
            self.dispatcher.send_to(2, commands[1]),
        )
        self.assertEqual(
            [call[0] for call in self.publisher.calls], [A_DEVICE, A_DEVICE]
        )
        self.assertNotEqual(results[0].filename, results[1].filename)
        self.assertEqual(self.dispatcher.assets.cleanup(0), 2)


class PairingConfigurationTests(unittest.TestCase):
    def test_rate_limit_is_per_chat_and_recovers_after_window(self):
        now = [0.0]
        limiter = PairAttemptLimiter(limit=1, window_s=60, clock=lambda: now[0])
        limiter.check(1)
        limiter.check(2)
        with self.assertRaises(ValidationError):
            limiter.check(1)
        now[0] = 60
        limiter.check(1)

    def test_new_environment_defaults_and_overrides(self):
        cfg = configuration(".")
        self.assertEqual(
            (cfg.max_peers, cfg.pair_invite_ttl_s, cfg.seed_pairs), (1, 600, ())
        )
        with patch.dict(
            "os.environ",
            {
                "TELEGRAM_BOT_TOKEN": "123:ABC",
                "PAIRING_CODE": "code",
                "THELINK_PAIRS": "1:2,3:4",
                "PAIR_INVITE_TTL_S": "120",
                "THELINK_MAX_PEERS": "2",
            },
            clear=True,
        ):
            cfg = Config.from_env()
        self.assertEqual(
            (cfg.max_peers, cfg.pair_invite_ttl_s, cfg.seed_pairs),
            (2, 120, ((1, 2), (3, 4))),
        )

    def test_invalid_pair_configuration_is_rejected(self):
        for name, value in (
            ("THELINK_MAX_PEERS", "-1"),
            ("PAIR_INVITE_TTL_S", "0"),
            ("PAIR_INVITE_TTL_S", "nan"),
            ("PAIR_INVITE_TTL_S", "inf"),
            ("THELINK_PAIRS", "1:1"),
            ("THELINK_PAIRS", "-1:2"),
            ("THELINK_PAIRS", "Alice:Bob"),
        ):
            with (
                self.subTest(name=name, value=value),
                patch.dict(
                    "os.environ",
                    {
                        "TELEGRAM_BOT_TOKEN": "123:ABC",
                        "PAIRING_CODE": "code",
                        name: value,
                    },
                    clear=True,
                ),
            ):
                with self.assertRaises(ConfigError):
                    Config.from_env()

    def test_all_message_handlers_are_private_only(self):
        application = app.build_application(configuration("."), Mock(), Mock())
        for handlers in application.handlers.values():
            for handler in handlers:
                if isinstance(handler, (CommandHandler, MessageHandler)):
                    message = Message(
                        message_id=1,
                        date=0,
                        chat=Chat(-1, "group"),
                        text="/register x y",
                    )
                    self.assertFalse(
                        handler.filters.check_update(Update(1, message=message))
                    )

    def test_startup_applies_seed_pairs_before_polling(self):
        from thelink_bot import __main__ as entry

        with tempfile.TemporaryDirectory() as directory:
            cfg = replace(configuration(directory), seed_pairs=((1, 2),))
            store = RegistrationStore(cfg.registration_db)
            store.init()
            store.register(1, A_DEVICE)
            store.register(2, B_DEVICE)
            with (
                patch.object(entry.Config, "from_env", return_value=cfg),
                patch.object(entry, "MqttPublisher"),
                patch.object(entry, "build_application") as build,
            ):
                self.assertEqual(entry.main(), 0)
                self.assertTrue(store.is_peer(1, 2))
                build.return_value.run_polling.assert_called_once_with(
                    drop_pending_updates=True
                )


if __name__ == "__main__":
    unittest.main()
