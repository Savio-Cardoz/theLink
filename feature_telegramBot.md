# Feature — Telegram Bot: Two-User Cross-Device Sending

Status: **implemented in the working tree; live deployment verification pending**
Base bot: implemented on branch `feature/telegram-bot` (see `docs/telegram_bot_plan.md`)
Scope of this document: sending images between two users' devices, plus the small
correctness work needed to support concurrent users safely.

---

## 1. Summary

Today each Telegram chat controls exactly one registered device. The bot resolves
the sender's own registration and publishes to that device. This is enough for one
person or for several people sharing one device, but it cannot make **user A's
image appear on user B's device**.

This feature adds an explicit, mutually consented peer link so a user can choose a
recipient and send an image to the recipient's device. For exactly two users the
recommended shape is a **fixed mutual pair** (`MAX_PEERS = 1`), created with a
short-lived invite code. The dispatcher gains target-aware send/status methods,
and the Telegram layer gains a "recipient" selector.

The work is mostly authorization and UX, not load handling. Two users are
negligible for the current single-process bot, SQLite store, paho client and Nginx.

Implemented with the recommended defaults in §12: one mutual peer, 600-second
invites, image-only cross-sending plus status, and no recipient Telegram copy or DM.
See `docs/telegram_bot_plan.md` §14 for commands, configuration and verification.

---

## 2. Current behavior (baseline)

| Behavior | Supported today? | Where |
| --- | --- | --- |
| Each chat controls its own device | Yes | `store.py:63-68`, `dispatcher.py:63-69` |
| Two chats share one device | Yes (both register the same `device_id`) | `store.py:41-42`, `70-86` |
| Chat A targets chat B's device | **No** | `dispatcher.py:78-111` always uses the sender's registration |
| Recipient picker / pairing | No | `ui.py:31-38` has no recipient entry |

The store enforces `chat_id INTEGER PRIMARY KEY`, so one chat maps to one
`device_id`. A device may be referenced by many chats; nothing currently links
two chats to each other.

Registration is manual: `/register <device_id> <pairing_code>`. The pairing code is
the device-side code, not a user-to-user link.

---

## 3. Target behaviors

- **A. Each user has their own device, no crossing.** Already works; remains the
  default and must keep working unchanged.
- **B. Both users share one device.** Already works; no bot changes. The only
  consequence is that the last image sent wins (per-device lock serializes writes).
- **C. User A sends an image to user B's device.** New work in this document.
  Recommended v1: images only, mutual consent, two users maximum.

This feature is additive: with no peer links configured, the bot behaves exactly as
it does now.

---

## 4. Scale analysis for 2 users

Nothing in the hot path needs redesign for two users:

- **Telegram**: long polling; two chats are noise.
- **SQLite**: point lookups by primary key; a few writes per image. WAL not needed.
- **MQTT**: paho single client, QoS 1; two publishers is trivial.
- **Assets**: one 41,036-byte `.bin` per image; unique name per upload already
  prevents the firmware's "existing file means success" cache shortcut
  (`download_mgr.cpp:86-92`).
- **Concurrency**: per-device `asyncio.Lock` (`dispatcher.py:54-55`, `71-76`)
  already serializes writes to the same device. The only real defect is the
  single status waiter per device (`mqtt_pub.py:139-150`), which matters only if
  both users query the same device at the same time.

The cross-user risk is **authorization and privacy**, not throughput.

---

## 5. Decision record

| # | Decision | Recommendation | Notes |
| --- | --- | --- | --- |
| D1 | Pairing model | Fixed mutual pairs, `MAX_PEERS = 1` | Exactly matches "2 users". General contacts can be added later without schema break. |
| D2 | How pairs are created | Short-lived invite code (`/invite`, `/pair CODE`) | Works without usernames; one-use, 10 min TTL. Admin env seed is a fallback. |
| D3 | Cross-send scope | Images only in v1 | RGB, notification, audio, status stay own-device unless explicitly switched. |
| D4 | Recipient selection | Per-user sticky target in `context.user_data`, default "Me" | Reset with `/me`; validated on every use. |
| D5 | Recipient notification | Off in v1 | Phase 2: bot DMs the recipient "X sent an image to your device". |
| D6 | Forward image copy to recipient | No | Only the device updates; avoids duplicating private images in Telegram. |
| D7 | Target lookup | Resolve peer chat → that chat's `registrations.device_id` | No device ID from free text; users pick a chat. |
| D8 | Status for peer | Supported, using the target's device | Needed for "did it arrive?" |
| D9 | Same-device status waiters | Broadcast one response to all waiters | Replace single `_Waiter` with a list. |
| D10 | Asset URL entropy | Increase token from 4 to 8 random bytes | URLs are public under Nginx; cheap hardening. Keep `tg-` prefix for cleanup. |

Open questions that can change these are in §12.

---

## 6. Proposed data model

Add to the existing SQLite database, created with `CREATE TABLE IF NOT EXISTS`
inside `RegistrationStore.init()` (`store.py:58-61`). No destructive migration.

```sql
CREATE TABLE IF NOT EXISTS peer_links (
    owner_chat_id INTEGER NOT NULL,
    peer_chat_id  INTEGER NOT NULL,
    label         TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (owner_chat_id, peer_chat_id),
    CHECK (owner_chat_id <> peer_chat_id)
);

CREATE TABLE IF NOT EXISTS pair_invites (
    code            TEXT PRIMARY KEY,
    inviter_chat_id INTEGER NOT NULL,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    used_at         TEXT
);
```

`peer_links` is directional so each side can carry its own label; pairing inserts
two rows in one transaction. Candidate label defaults in priority order: inviter's
Telegram first name, `@username`, or the peer's `device_id`.

Invite codes: 6 characters from an unambiguous alphabet (no `0/O/1/I`), single
use, 10-minute TTL, at most one active invite per chat. Store only the code (it is
not a password) and compare in constant time is unnecessary given TTL and
single-use, but rate-limit redemption attempts per chat.

### Store API (extend `RegistrationStore`)

Keep everything in `store.py` so there is one lock and one connection style
(`store.py:48-56`). Suggested methods:

```python
def get_by_device(self, device_id: str) -> list[Registration]
def create_invite(self, inviter_chat_id: int, ttl_s: int) -> str
def redeem_invite(self, code: str, redeemer_chat_id: int) -> tuple[Registration, Registration]
def list_peers(self, chat_id: int) -> list[PeerLink]
def is_peer(self, owner_chat_id: int, peer_chat_id: int) -> bool
def remove_peer(self, owner_chat_id: int, peer_chat_id: int) -> bool  # deletes both directions
```

Rules enforced in the store or a thin service layer:

- Cannot pair with self.
- Both chats must have a registration before an invite can be redeemed (a recipient
  without a device would be unusable).
- `MAX_PEERS` (default 1) applies to both sides.
- Expired or already-used invite is rejected with a clear message.
- `remove_peer` removes both directions atomically.

---

## 7. Dispatcher changes

Current entry points: `send(chat_id, command)` at `dispatcher.py:78-111` and
`request_status(chat_id)` at `dispatcher.py:113-119`. They mix "find my
registration" with "publish". Split those concerns:

```python
def registration_for(self, chat_id: int) -> Registration  # raises NotRegistered
async def send_to(self, target_chat_id: int, command: OutboundCommand) -> DispatchResult
async def request_status_for(self, target_chat_id: int) -> dict | None
```

- Keep `send(chat_id, command)` and `request_status(chat_id)` as thin aliases so
  existing handlers and tests are untouched.
- `send_to` performs the same validation, locking, throttling and materialization
  as today, but against the target's `Registration`. This means audio volume,
  threshold and invert come from the target when relevant.
- Authorization stays in the Telegram layer: the dispatcher accepts a chat ID that
  is already known to be self-or-peer. This keeps the dispatcher independent of
  pairing policy and easy to unit test.
- Per-device locks and `_asset_last` already key on `device_id`, so two users
  targeting the same device remain serialized. No change needed.

### Status waiter fix (`mqtt_pub.py:139-150`)

Replace `self._waiters: dict[str, _Waiter]` with
`self._waiters: dict[str, list[_Waiter]]`. On an inbound status message, record the
payload and set every waiter's event for that device. `publish_and_wait_status`
appends before publishing and removes only its own waiter in `finally`. Both users
asking for the same device then receive the same reply instead of one getting
`None`.

---

## 8. Telegram UX

### Recipient state

Private chats only (matches the registration model). Hold the selected target in
`context.user_data`:

```python
context.user_data["target_chat_id"] = peer_chat_id  # absent/None means "Me"
```

Helper used by handlers:

```python
def _resolve_target(update, context) -> int:
    target = context.user_data.get("target_chat_id")
    if target is None or not _peers.is_peer(chat_id, target):
        context.user_data.pop("target_chat_id", None)
        return chat_id
    return target
```

Re-validate on every use so a removed peer silently falls back to "Me" rather than
sending to a stale target.

### Menu and commands

- Add a "Recipient" row to `main_menu_keyboard()` (`ui.py:31-38`):
  - `Me — <device_id>` (`tgt:me`)
  - `<label> — <device_id>` (`tgt:<peer_chat_id>`, validated against `list_peers`)
  - `Pair a user` (`pair:new`) when no peer is linked
- New commands:
  - `/invite` — create a code, reply with expiry and instructions.
  - `/pair <code>` — redeem, create the mutual link.
  - `/unpair` — remove the mutual link after confirmation.
  - `/to` — show the recipient picker.
  - `/me` — reset target to own device.
- Show the active target in `/start`/`/help` text and in the confirmation message.
- Callback data stays under 64 bytes: `tgt:me`, `tgt:<chat_id>`, `pair:new`,
  `pair:ok:<code>`; keep the existing short scheme in `ui.py`.

### Handler routing (v1)

- `on_image` (`telegram_app.py:214-266`): use `_resolve_target`, convert once,
  and reply with the exact 200x200 preview plus Send/Cancel buttons. Hold the
  prepared command in memory until the sender confirms; only then call
  `dispatcher.send_to(target_chat_id, command)`. No asset or MQTT publish exists
  before confirmation. Preview callbacks are sender-only and must re-check the
  target/device. Confirmation says "Image sent to `<label>` — `<device_id>`".
  Omit the download URL when the target is a peer (privacy; the URL is still
  logged server-side).
- `cmd_status` (`telegram_app.py:201-210`): add target selection to the status
  keyboard ("My device" / peer label) and call `request_status_for(target)`.
- RGB, notification, audio: **own device only in v1.** If the active target is a
  peer, reply "Recipient is set to `<label>`. Switch to Me to control your own
  device, or send a photo to `<label>`." This avoids accidental LED/sound changes
  on someone else's hardware.
- If the target chat unregisters while selected, fall back to "Me" and say so once.

### Pairing flow

1. A: `/invite` → bot returns `ABC123`, valid 10 minutes, one use.
2. B: `/pair ABC123` → bot checks both registrations, `MAX_PEERS`, self-pair and
   expiry; inserts both `peer_links` rows; clears the invite.
3. Both see the recipient in `/to` and can send images.
4. Either side: `/unpair` → both rows removed; invite codes revoked.

Admin fallback for a fixed deployment: `THELINK_PAIRS="<chat_a>:<chat_b>"` applied
at startup. Documented but not the primary path.

---

## 9. Security and privacy

- **No free-text device targeting.** Recipients are chosen from validated peer
  rows; never accept a `chat_id` or `device_id` from message text for sending.
- **Mutual consent only.** Sending requires a `peer_links` row for the sender.
  Unpairing revokes instantly.
- **Invite hardening.** 6-char code, 10-minute TTL, single use, one active invite
  per chat, rate-limit `/pair` attempts (in-memory counter is enough for two users).
- **Asset URLs are public** under Nginx. Bump token entropy (`assets/store.py:37-48`)
  from 4 to 8 random bytes. Filenames remain unique and under the 63-character
  firmware limit (`tg-YYYYmmdd-HHMMSS-16hex.bin`, ~39 chars).
- **Retention.** Keep `ASSET_MAX_AGE_DAYS` cleanup (`assets/store.py:70-88`).
  Remind operators that the device caches by filename; a reboot may re-request an
  old URL, so do not shorten the TTL below the device's expected offline window.
- **Logging.** Log actor chat, target chat, target device and filename; never log
  the bot token or MQTT password. Do not echo peer download URLs into Telegram.
- **MQTT ACL.** Broker credentials should only allow `thelink/<device>/cmd/#` for
  the devices the bot serves. This is a deployment concern; document it in
  `Server/deploy/env.example`.
- **No recipient Telegram copy** in v1 (D6). Phase 2 notification is a separate
  opt-in.

---

## 10. Implementation plan

### Phase 0 — Confirm decisions

Resolve §12. Default to the recommendations here if the user does not choose.
Implementation uses D1-D3 as recommended above.

### Phase 1 — Persistence

- Extend `_SCHEMA` in `store.py:15-24` with `peer_links` and `pair_invites`.
- Add `PeerLink` dataclass and store methods from §6.
- Enforce both-registered, no self-pair, `MAX_PEERS`, invite expiry/single-use.
- Unit tests for every rule, including unpair removing both directions.

### Phase 2 — Dispatcher

- Add `registration_for`, `send_to`, `request_status_for` in `dispatcher.py`.
- Keep `send`/`request_status` as aliases.
- Change `mqtt_pub.py:139-150` to broadcast to a list of waiters.
- Unit tests with a fake publisher: target device topic/payload, own-device
  regression, two concurrent status waiters.

### Phase 3 — Telegram layer and UI

- Add target state helpers and recipient keyboard in `ui.py`.
- Add `/invite`, `/pair`, `/unpair`, `/to`, `/me`; register them in
  `telegram_app.py` (handler list near `build_application`).
- Route `on_image` and `cmd_status` through `_resolve_target`.
- Gate RGB/notification/audio when a peer target is active.
- Update confirmation and help text with the active recipient.

### Phase 4 — Asset hardening

- Increase `secrets.token_hex(4)` to `token_hex(8)` in `assets/store.py`.
- Confirm filename length stays below 63 and `tg-` cleanup still matches.
- Add a test asserting the filename length and uniqueness.

### Phase 5 — Docs and deploy

- Update `docs/telegram_bot_plan.md` with the peer model and new commands.
- Document `THELINK_MAX_PEERS`, `PAIR_INVITE_TTL_S` and optional `THELINK_PAIRS`
  in `Server/deploy/env.example`.
- Note the DB tables are auto-created; no manual migration.
- Restart `thelink-bot.service` and verify with two accounts.

---

## 11. Testing

| Layer | Cases |
| --- | --- |
| Store | pair inserts both rows; self-pair rejected; second peer rejected at `MAX_PEERS=1`; expired invite rejected; used invite rejected; unregistered redeemer rejected; unpair removes both rows; `get_by_device` returns all chats |
| Dispatcher | `send_to(peer)` publishes to peer device with peer settings; `send(self)` unchanged; asset filename unique across senders; two status waiters both receive payload |
| Telegram helpers | target defaults to self; stale/unpaired target falls back to self; peer target routes image; peer target blocks RGB/audio/notify |
| Regression | existing 19 tests in `Server/tests/test_commands.py` still pass; `ruff check --select E9,F63,F7,F82,F401` clean |
| Manual | two Telegram accounts + two devices: `/invite`/`/pair`, A sends photo, B's device updates, A's device unchanged; B replies with image to A; `/unpair` blocks further peer sends; third account cannot target either |

Run tests in the dependency venv (Python 3.14) because the base msys Python lacks
Pillow/paho:

```powershell
& "C:\Users\cardo\AppData\Local\Temp\opencode\thelink-venv314\Scripts\python.exe" -m unittest discover -s Server\tests -v
```

---

## 12. Open questions

1. **Exactly two fixed people (recommended) or a general contact list?** If
   general, keep the same tables but raise `MAX_PEERS` and add a contact picker
   with paging.
2. **Images only for cross-send, or all commands?** Recommended: images only in
   v1; status is read-only and can also be peer-scoped. RGB/audio/notification
   are easy to enable later but carry more surprise risk.
3. **Invite code (recommended) or admin-seeded pair via env?** Env seeding is less
   code but requires editing config and restarting for every change.
4. **Notify the recipient in Telegram when an image arrives?** Recommended: no in
   v1; add an opt-in phase 2 message.
5. **Should the recipient also receive the image as a Telegram photo?** Recommended:
   no; the device is the destination. This is a privacy decision.
6. **One shared device or two devices?** Both are supported; the plan assumes each
   user has a device, but shared-device behavior remains unchanged.
7. **Default `MAX_PEERS` and invite TTL.** Recommended 1 and 600 seconds.
8. **Asset URL token length and retention.** Recommended 8 bytes and keep
   `ASSET_MAX_AGE_DAYS=7` unless devices stay offline longer.

---

## 13. Non-goals

- Contact discovery, username search, or public directory.
- Group chats or channel support.
- Multiple devices per chat.
- Per-peer permission granularity (read-only, image-only, etc.) beyond the v1
  images-only rule.
- Audio/RGB cross-device control in v1.
- A web UI or admin panel.
- Replacing the device-side `/register` pairing code.

---

## 14. Acceptance criteria

- With no peer rows, all existing behavior and tests are unchanged.
- Two registered chats can pair with one invite code and a 10-minute TTL.
- After pairing, either user can set the other as recipient and send an image that
  appears only on the recipient's device.
- The sender sees the exact 200x200 preview and must confirm before any asset is
  stored or MQTT command is published; cancel leaves the device untouched.
- Sending requires an existing mutual link; `/unpair` immediately blocks sends.
- A third chat cannot target either user.
- Two simultaneous `/status` requests for the same device both receive a reply.
- Every upload still gets a unique filename under 63 characters, below the URL
  limit, and is cleaned up by the existing retention job.
- `ruff` is clean and the full test suite passes in the dependency venv.

---

## 15. Code map (for implementation)

| Concern | File / location |
| --- | --- |
| Schema, registrations | `Server/thelink_bot/store.py:15-24`, `41-42`, `63-124` |
| Command dispatch | `Server/thelink_bot/dispatcher.py:63-119` |
| Per-device locks / throttle | `Server/thelink_bot/dispatcher.py:54-55`, `71-76`, `121-127` |
| MQTT publish / status waiter | `Server/thelink_bot/mqtt_pub.py:139-150` |
| Photo handler | `Server/thelink_bot/telegram_app.py:214-266` |
| Status handler | `Server/thelink_bot/telegram_app.py:201-210` |
| Main menu / keyboards | `Server/thelink_bot/ui.py:31-38`, `99-295` |
| Asset writes / cleanup | `Server/thelink_bot/assets/store.py:37-88` |
| Image conversion | `Server/thelink_bot/assets/images.py`, `scripts/png_to_epaper.py` |
| Config/env | `Server/thelink_bot/config.py`, `Server/deploy/env.example` |
| Base design | `docs/telegram_bot_plan.md` |
