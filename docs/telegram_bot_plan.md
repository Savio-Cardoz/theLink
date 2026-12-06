# Telegram Integration — Implementation and Verification Plan

Status: bot and mutual peer sending implemented; live deployment verification pending.

This document is the agreed plan for a Telegram bot that converts incoming
media and control messages into theLink MQTT commands. It supersedes the
earlier chat-only evaluation.

## 1. Goal

Turn the existing display-message path into a general Telegram → MQTT command
framework so the same flow works for:

- e-paper images (`cmd/display`)
- RGB LED control (`cmd/rgb`)
- notification patterns (`cmd/notification`)
- audio playback (`cmd/audio`)
- device status (`cmd/status`)

A Telegram user uploads a photo or presses inline-keyboard buttons. The bot
processes the request on the Oracle Cloud VM, hosts any generated asset in the
directory Nginx already serves, and publishes the matching JSON command to the
existing MQTT broker. The device then downloads and executes it.

## 2. Non-goals for v1

- Audio upload conversion is **not implemented**. The seam exists, but the
  processor is disabled and replies with a clear "not enabled" message.
- Timezone, log-level, and OTA commands are not exposed in v1.
- No webhook mode. The bot uses Telegram long polling (outbound only).
- No HTTPS for device downloads. The firmware does not attach a CA bundle and
  the server certificate is self-signed; plain HTTP is the working path.

## 3. Locked decisions

| Decision | Choice |
|---|---|
| Telegram transport | Long polling (outbound 443 only) |
| Device download | HTTP from the existing Nginx image server |
| MQTT broker | Existing broker at `mqtt://80.225.207.106:1883`, reached over localhost from the bot |
| Device routing | Chat-to-device registration (`/register <device_id> <pairing_code>`) |
| Cross-device sending | One mutual peer by default, invite codes, images and read-only status only |
| Image confirmation | Exact 200x200 preview, sender-only Send/Cancel, no asset or MQTT publish before confirmation |
| Argument entry | Inline keyboard menus for RGB / notification / audio / status |
| RGB depth | Basic: `enable`, `pattern`, `color`, `brightness` |
| Audio upload | Wired placeholder only; no PCM transcoding in v1 |
| v1 command scope | display, RGB, notification, audio, status |

## 4. Existing firmware contracts

All commands go to `thelink/<DEVICE_ID>/cmd/<suffix>` as JSON, QoS 1,
`retain = false`.

| Suffix | Payload | Notes |
|---|---|---|
| `display` | `{ "download": "<url>", "filename": "<name>" }` | URL must start with `h`; upload must be square (1:1); file must be LVGL I8, 200x200 |
| `rgb` | `{ "enable", "pattern", "color", "brightness" }` | Firmware also supports speed, duration, pixels, persist, but v1 does not send them |
| `notification` | `{ "message": "<pattern>" }` | Invalid pattern silently becomes `solid_color` |
| `audio` | `{ "download": "", "filename": "<name>", "volume": 80 }` | Empty download plays an existing SD file; `boot` is the embedded sound |
| `status` | `{}` | Reply arrives on `thelink/<id>/evt/status`, not retained |

Firmware references:

- Display parsing and download enqueue — `main/display_ctrl.cpp:174-198`
- RGB and notification handlers — `main/led_ctrl.cpp:268-426`
- Audio handler — `main/audio_ctrl.cpp:115-160`
- Status handler — `main/status_ctrl.cpp:26-136`
- Topic construction — `main/identity.cpp:35-58`
- Download cache shortcut (unique filenames required) — `main/download_mgr.cpp:86-92`
- URL/filename limits — `main/download_mgr.cpp:16-17`

### Patterns

`off`, `solid_color`, `rainbow_cycle`, `theater_chase`, `color_wipe`,
`scanner`, `fade`.

### Colour formats accepted by firmware

- `"#RRGGBB"` (also `"RRGGBB"`)
- `{ "h", "s", "v" }`
- `{ "r", "g", "b" }`

v1 sends only `#RRGGBB` presets.

### Audio format

`audio_ctrl.cpp` streams the file bytes directly into `esp_codec_dev_write`.
There is no WAV parsing. The codec runs at 16 kHz, 2 channels, 16-bit. Any
future audio upload must therefore be transcoded to raw signed-16 little-endian
PCM:

```bash
ffmpeg -i input -f s16le -ac 2 -ar 16000 output.pcm
```

## 5. Architecture

```
Telegram user
   │ photo / voice / inline button
   ▼
Telegram Bot API
   │ long polling (outbound HTTPS)
   ▼
thelink-bot  (Python, Oracle Cloud VM)
   ├─ telegram_app.py     handlers + registration + menus
   ├─ ui.py               inline keyboards + status formatting
   ├─ dispatcher.py       command registry + single publish path
   ├─ commands/           display, rgb, notification, audio, status
   ├─ assets/             image → .bin, audio → .pcm placeholder, file store
   ├─ mqtt_pub.py         paho-mqtt publish + evt/status wait
   └─ store.py            SQLite chat → device mapping and settings
                              │
                              ▼
                    Mosquitto 127.0.0.1:1883
                              │
                    thelink/<id>/cmd/<suffix>
                              │
                              ▼
ESP32 theLink ── HTTP GET ──► Nginx :80 /esp32_images/ ──► SD card ──► output
```

The display path is one adapter in the same framework; it is no longer special
code. Asset processing is optional per command type.

## 6. Inline keyboard UX

`/start` main menu:

```
[ RGB ] [ Notify ]
[ Audio ] [ Status ]
[ Recipient ]
[ Device ] [ Help ]
```

RGB menu (basic):

```
[ On ] [ Off ]
[ Solid ] [ Rainbow ] [ Theater ]
[ Wipe ] [ Scanner ] [ Fade ]
[ Red ] [ Green ] [ Blue ] [ White ] [ Warm ] [ Purple ]
[ 25% ] [ 50% ] [ 75% ] [ 100% ]
[ Home ]
```

Each press updates an in-memory RGB draft for the chat and publishes the full
basic state (`enable`, `pattern`, `color`, `brightness`) so the device state is
deterministic. Callback data stays below Telegram's 64-byte limit.

Notification menu: the same six non-`off` pattern buttons. Pressing one
publishes `{"message": "<pattern>"}`.

Audio menu:

```
[ Boot sound ] [ Play SD file… ] [ Upload audio — coming soon ]
```

- Boot sound publishes `{"download": "", "filename": "boot", "volume": 80}`.
- Play SD file asks for a filename with a force-reply prompt, validates it, then
  publishes the same shape with that filename.
- Upload audio is a placeholder and replies that conversion is not enabled.

Status: publishes `cmd/status`, waits for `evt/status`, then renders a compact
summary (version, image, time, sensor, SD space, uptime).

## 7. Command adapters

Each adapter implements a small interface:

```python
class CommandType:
    suffix: str
    name: str
    def validate(self, payload: dict) -> None: ...
```

`OutboundCommand` carries `suffix`, `payload`, and an optional `AssetJob`.
The dispatcher resolves the chat's device, processes any asset, validates the
payload, publishes once, and returns a `DispatchResult`.

Validation mirrors the firmware:

- RGB: pattern in the seven-name set, colour `#RRGGBB`, brightness 0-100, at
  least one field.
- Notification: message in the pattern set.
- Audio: filename `[A-Za-z0-9._-]{1,63}`, volume 0-100, download empty or
  `http(s)://`.
- Display: download `http(s)://`, filename matches the SD-safe pattern.
- Status: empty payload.

## 8. File layout

```
Server/
  thelink_bot/
    __init__.py
    __main__.py
    config.py
    validation.py
    store.py
    mqtt_pub.py
    dispatcher.py
    ui.py
    telegram_app.py
    commands/
      __init__.py
      base.py
      display.py
      rgb.py
      notification.py
      audio.py
      status.py
    assets/
      __init__.py
      store.py
      images.py
      audio.py
  deploy/
    thelink-bot.service
    env.example
  bot_requirements.txt
  tests/
    test_commands.py
scripts/png_to_epaper.py   refactored, CLI unchanged
```

## 9. Configuration

Environment file (`/etc/thelink-bot.env`, mode 0600):

| Variable | Meaning | Default |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | BotFather token | required |
| `MQTT_HOST` | Broker host | `127.0.0.1` |
| `MQTT_PORT` | Broker port | `1883` |
| `MQTT_USERNAME` | Broker username | empty |
| `MQTT_PASSWORD` | Broker password | empty |
| `IMAGE_DIR` | Nginx-served directory | `/var/www/thelink/esp32_images` |
| `IMAGE_BASE_URL` | Public asset base URL | `http://80.225.207.106/esp32_images` |
| `PAIRING_CODE` | Shared registration code | required |
| `REGISTRATION_DB` | SQLite path | `/var/lib/thelink-bot/registrations.db` |
| `AUDIO_UPLOAD_ENABLED` | Enable the PCM placeholder | `false` |
| `IMAGE_PREVIEW` | Legacy setting, accepted for compatibility; preview and confirmation are always required | `true` |
| `MAX_IMAGE_MB` | Upload size limit | `10` |
| `PREVIEW_TTL_S` | Seconds a pending preview stays valid | `300` |
| `THELINK_MAX_PEERS` | Mutual peer limit for both participants; `0` disables new pairing | `1` |
| `PAIR_INVITE_TTL_S` | Single-use user-to-user invite lifetime in seconds | `600` |
| `THELINK_PAIRS` | Optional admin seed, comma-separated `<chat_a>:<chat_b>` pairs of registered private chats | empty |
| `ASSET_MAX_AGE_DAYS` | Delete bot-written assets older than this at startup | `7` |
| `STATUS_TIMEOUT_S` | Wait for `evt/status` | `8` |
| `DEFAULT_VOLUME` | Volume for `/play` and boot sound | `80` |
| `LOG_LEVEL` | Python log level | `INFO` |

## 10. Deployment on Oracle Cloud

The Nginx config already serves `/esp32_images/` from
`/var/www/thelink/esp32_images` over port 80, and port 443 with a self-signed
certificate. No Nginx change is required; the bot writes into the same
directory.

1. Create a service user and directories:
   ```bash
   sudo useradd --system --home /opt/thelink-bot --shell /usr/sbin/nologin thelink
   sudo usermod -aG www-data thelink
   sudo mkdir -p /opt/thelink-bot /var/lib/thelink-bot
   sudo chown thelink:www-data /var/www/thelink/esp32_images /var/lib/thelink-bot
   sudo chmod 2750 /var/www/thelink/esp32_images /var/lib/thelink-bot
   ```
2. Clone the repository to `/opt/thelink-bot` (or copy the `Server/` and
   `scripts/` trees), create `/opt/thelink-bot/.venv`, and install
   `Server/bot_requirements.txt`. Make sure the `thelink` user can read the
   checkout. Install `ffmpeg` only when audio upload conversion is enabled.
3. Write `/etc/thelink-bot.env` from `Server/deploy/env.example`, then
   `sudo chmod 600 /etc/thelink-bot.env`.
4. Install the systemd unit:
   ```bash
   sudo cp Server/deploy/thelink-bot.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now thelink-bot
   ```
5. Confirm port 80 is open in the Oracle Security List / NSG and in `ufw`.
   Telegram long polling needs only outbound 443; no inbound webhook port.
6. Verify the broker is local, then verify the public asset URL from outside.

## 11. Implementation steps

1. Refactor `scripts/png_to_epaper.py`:
   - add `convert_pil_image`, `convert_image_bytes`, optional dithering;
   - apply EXIF orientation and require a square (1:1) input, rejecting
     non-square images with a clear error before resizing;
   - add `render_preview_png` so the bot and CLI share the same preview renderer;
   - keep the CLI output format unchanged for valid inputs;
   - do not exit at import time when Pillow is missing.
2. Add `config.py`, `validation.py`, `store.py`, `assets/store.py`,
   `mqtt_pub.py`.
3. Add command adapters and the dispatcher.
4. Add `ui.py` keyboards and status formatting.
5. Add `telegram_app.py` handlers, registration, media routing, preview/confirm
   callbacks, and error reporting.
6. Add `__main__.py`, requirements, systemd unit, and env example.
7. Add unit tests for conversion and command validation.
8. Deploy and run the verification matrix.

## 12. Verification matrix

### Unit / static

- `python -m compileall Server/thelink_bot scripts/png_to_epaper.py` passes.
- Conversion of a known image returns exactly 41,036 bytes and the correct
  LVGL magic/format/width/height.
- Existing CLI invocation still produces byte-identical output for the same
  input and default options.
- RGB, notification, display, audio and status validators accept valid payloads
  and reject invalid ranges/names.
- Device ID normalisation accepts 12 hex characters and rejects anything else.
- Filename validation rejects path separators and over-length names.

### End-to-end with a live device

Subscribe with MQTTX to `thelink/<DEVICE_ID>/evt/#` and `cmd/#` while testing.

| Test | Expected |
|---|---|
| Send a square photo from a registered chat | Bot replies with a 200x200 preview and Send/Cancel buttons; no `.bin` or MQTT command exists yet |
| Confirm the preview | New unique `.bin` appears in the image directory; URL returns 200 and 41,036 bytes; `evt/log` reports the download; `evt/status.image` updates; e-paper redraws |
| Cancel the preview | Caption changes to cancelled; no `.bin`, no MQTT publish |
| Send a non-square image | Bot replies that the image must be square (1:1); no preview, `.bin`, or MQTT publish |
| Preview expires or is replaced | Tapping Send reports expiry and does not publish |
| Send the same photo twice and confirm both | Two different filenames; second image is not skipped by the SD cache |
| RGB On/Off buttons | `evt/led` shows `active` toggling |
| RGB pattern buttons | `evt/led.pattern` matches the selected pattern |
| RGB colour preset buttons | `evt/led.color` changes to the preset |
| RGB brightness buttons | `evt/led.brightness` matches the selected percentage |
| Notification pattern buttons | `evt/led.pattern` matches the notification message |
| Audio Boot sound | Device plays the embedded sound |
| Audio Play SD file with a known filename | Device plays that SD file |
| Audio upload attempt | Bot replies that conversion is not enabled; no MQTT audio command is sent |
| Status | Bot shows version/image/time/sensor/SD/uptime from `evt/status` |
| Unregistered chat sends a photo | Bot refuses and explains `/register` |
| Wrong pairing code | Registration is rejected |
| Invalid device ID | Registration is rejected with the expected format |
| Oversized image | Bot refuses before conversion |
| Rapid photo burst | Per-device lock serialises downloads; no queue-full drop in the firmware log |

### Failure behaviour

- MQTT unreachable: bot replies with a publish failure instead of claiming
  success.
- Broker reconnects: subscriptions are restored automatically.
- Status timeout: bot reports that the device did not answer in time.
- Non-square or invalid image: bot replies with the validation message; no
  preview, partial file, or MQTT command is produced.
- Unexpected converter exception: bot replies with a generic conversion failure
  and logs the detail; no partial file is published.
- Telegram restart: pending updates are dropped to avoid replaying old photos
  (`drop_pending_updates=True`).

## 13. Security and operations

- Registration requires both a 12-hex device ID and the shared pairing code.
- Bot token, broker password, and pairing code live in a 0600 environment file,
  never in git.
- The bot writes only `[A-Za-z0-9._-]` filenames into a dedicated directory.
- Image and audio uploads are size-limited; images are decoded before
  conversion.
- The bot publishes with QoS 1 and never retains `cmd/*` topics.
- Asset retention: periodically delete files older than a configured number of
  days from `/var/www/thelink/esp32_images`.
- The device still fetches over plain HTTP and connects to a plaintext MQTT
  broker. That is the current deployment; TLS is a separate hardening task.

## 14. Mutual peer images and status

All interactions use private chats. Registration still binds a chat to its own
device; the shared device pairing code is separate from a user-to-user invite.
Multiple chats may register the same device; the last confirmed image wins.

1. Both people register their own devices with `/register <device_id> <pairing_code>`.
2. A sends `/invite`, then shares the six-character code privately with B. Codes
   use an unambiguous alphabet, expire after 10 minutes by default, and are single
   use. Creating a new invite replaces the previous outstanding invite. Both
   participants need a free peer slot. Redemption is limited to five attempts
   per private chat per minute (the in-memory limit resets on service restart).
3. B sends `/pair <code>`. Both people can now see the other in `/to` or Recipient.
4. Choose a recipient, then upload a square image. The exact 200x200 display
   preview uses the recipient's threshold/invert settings. Send confirms that
   prepared binary; Cancel, expiry, or replacing a preview leaves the device
   untouched. There is at most one pending preview per sender.
5. `/status` uses the active recipient. My device and peer buttons select a status
   destination without changing the sticky image recipient. Refresh repeats that
   status destination. Concurrent requests for one device receive the same reply.
6. `/me` resets image delivery to the sender's device. RGB, notification and audio
   controls require Me; they never control a peer's hardware.
7. `/unpair` asks for confirmation, then removes both directions, revokes both
   participants' invites and cancels pending previews. Unregistering also removes
   peer links and invites. Stale recipient selections reset to Me with one notice.

Every confirmation checks the sender, chat, mutual link and current destination
device again. Queued sends recheck before asset creation and MQTT publishing.
Changing a destination registration invalidates its pending preview. Peer sends
omit public download URLs from Telegram. The bot sends neither a recipient DM nor
a Telegram copy of the image.

SQLite creates `peer_links` and `pair_invites` automatically at startup, preserving
existing registrations. No manual migration is required, including databases from
the earlier peer schema. Pair creation/removal and code redemption are atomic.

`THELINK_PAIRS` is an optional admin fallback for mutually consenting users whose
private chat IDs are already registered. A missing registration or exceeded peer
limit stops startup with a clear error. Seeds are idempotent but reapplied on every
restart: remove this environment variable after initial pairing so `/unpair`
remains effective across restarts. Invite pairing is the normal flow.

Asset names contain eight random bytes (`tg-YYYYmmdd-HHMMSS-16hex.bin`), remain
below the firmware filename/URL limits, and retain the existing cleanup prefix.
Nginx URLs are public bearer URLs: protect the bot environment and avoid sharing
logs. Logs identify actor chat, target chat, device, filename and server-side URL.
Restrict the bot's MQTT account to write `thelink/<DEVICE_ID>/cmd/#` and read
`thelink/<DEVICE_ID>/evt/status` for the devices it serves. Account for the bot's
wildcard status subscription when configuring Mosquitto ACLs. Keep asset retention
at least as long as the expected offline window; a device reboot may request an
old cached filename. Cleanup runs at startup; use an operator-managed periodic
job if the service remains running beyond the retention interval.

Verify locally in the dependency environment:

```powershell
& "C:\Users\cardo\AppData\Local\Temp\opencode\thelink-venv314\Scripts\python.exe" -m unittest discover -s Server\tests -v
& "C:\Users\cardo\AppData\Local\Temp\opencode\thelink-venv314\Scripts\python.exe" -m ruff check --select E9,F63,F7,F82,F401 Server/thelink_bot Server/tests scripts/png_to_epaper.py
```

After installing the updated server files and environment, restart
`sudo systemctl restart thelink-bot.service` and inspect
`sudo journalctl -u thelink-bot.service -n 100 --no-pager`. Use two Telegram accounts
and two devices to verify pairing, preview/confirm in both directions, status,
own-device controls after `/me`, and revocation after `/unpair`. Confirm a third
account cannot select either device. Live delivery remains a deployment check;
the automated suite uses temporary SQLite databases and fake MQTT/Telegram calls.

## 15. Future work

- Enable audio uploads: implement the ffmpeg → s16le PCM processor and flip
  `AUDIO_UPLOAD_ENABLED`.
- Add `cmd/timezone`, `cmd/log`, and `cmd/ota` adapters behind an admin
  allowlist.
- Optional webhook mode behind Nginx TLS.
- Optional `evt/#` subscriber for delivery confirmations and live LED state
  synchronisation with the inline keyboard.
- Add dithering/threshold controls to the photo flow.
- Add per-device persistent queuing so an offline device receives the last
  command when it reconnects.
