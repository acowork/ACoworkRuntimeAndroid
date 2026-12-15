# APK device smoke (BLA-AL00, no root)

Date: 2026-11-18 · serial used only locally (not committed).

## Safe connectivity (do not steal desktop `:19900`)

Desktop Node already owns `127.0.0.1:19900`. **Never** `adb forward tcp:19900`.

Phone → PC Gateway only:

```powershell
adb reverse tcp:19876 tcp:19876
adb reverse tcp:19875 tcp:19875
# leave `adb forward` empty
```

## Commands

```powershell
adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver `
  -a com.acowork.androidhost.DEBUG --es cmd version

adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver `
  -a com.acowork.androidhost.DEBUG --es cmd probe

adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver `
  -a com.acowork.androidhost.DEBUG --es cmd start `
  --es gateway http://127.0.0.1:19876 --es name apk-bla-al00

adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver `
  -a com.acowork.androidhost.DEBUG --es cmd status

adb logcat -d | findstr ACoworkHost
```

## Results (this session)

| Check | Result |
|---|---|
| Install + native load | `acowork-android-ffi 0.1.0` |
| Probe | `profile=apk-sandbox`, caps include `control_plane` / `process` |
| Foreground service | `isForeground=true` |
| Engine packaged | `libacowork_engine.so` under `nativeLibraryDir` |
| MQTT enroll (via reverse) | `enrolled=true`, node_id assigned |
| `adb forward` to 19900 | **forbidden** — conflicts with desktop Node |

Gateway HTTP `/api/nodes` needs auth; enroll proof is the APK status JSON `enrolled=true`.

## Interactive remote shell (ADR-AND-005)

Human TTY via Desktop → Gateway → Node `/shell` — **not** the agent `ShellTool`. Needs a
host profile that offers a login shell (`system-shell` / `termux`); `apk-sandbox` never
advertises `"shell"`.

Verified 2026-12-15 on BLA-AL00 (APK Node `system-shell`, non-root, LAN Gateway): Desktop
opened a shell session; prompt worked. Do **not** `adb forward tcp:19900` (conflicts with
a desktop Node). Prefer phone → PC Gateway over LAN / `adb reverse` for MQTT+HTTP only.

Optional Desktop checks after enroll: resize, `exit` real code, disconnect frees a slot
(ceiling 4). Operator kill-switch: rebuild/serve with `--no-shell` → no `"shell"` tag and
`/shell` → 409.

## Device tools

The host process listens on `{filesDir}/acowork/device-bridge.sock` while the foreground service is up. The engine registers the `android_*` tools in the phone runtime (including `android_use`).

1. Settings → **Allow device capabilities**. Grant camera and microphone.
2. From an enrolled agent, call `android_photo` with `{}` and `android_audio_record` with `{"duration_ms": 1000}`.
3. Both calls should return `ok` and a file under `{work_dir}/device-captures/`.
4. Revoke camera (or run before granting). `android_photo` must return `error_code=permission_required`, not an empty success. A high-importance notification deep-links back to the grant button.
5. `android_device_status` must not prompt and must not claim the camera, the microphone, BLE, or USB.

## android_use (screen)

1. Settings → **Enable screen control** → turn on **ACowork Host** in Accessibility. On Android 10 also tap the screen-capture notification once if a screenshot is needed.
2. `android_use` `{"op":"status"}` returns `accessibility_connected` without prompting.
3. `{"op":"screenshot"}` returns a JPEG under `device-captures/` and a preview content part.
4. `{"op":"tap","x":0.5,"y":0.5,"normalized":true}` should succeed only with accessibility on; otherwise `permission_required`.
5. With accessibility off, screenshot/tap must not succeed silently.

## Phase-2 tools (clipboard / sensor / system_control / intent / status sections / screen record)

Zero-privilege batch first — nothing here may prompt on a fully granted device:

1. `android_clipboard` `{"op":"write","text":"acowork"}` then `{"op":"read"}` → the text comes back. `{"op":"clear"}` empties it. Reading a clip written by **another** app while unfocused must return `restricted: true`, never a fake empty success.
2. `android_sensor` `{"op":"list"}` → non-empty, every entry carries `string_type`/`range`/`min_delay`. `{"op":"read","sensor":"accelerometer","window_ms":500}` → `events` non-empty while the phone moves; a stationary on-change sensor may legitimately return 0 events. `stream_start` twice for the same agent, then a third → the cap error names the limit; `stream_stop` returns `path` + `sha256` and the JSONL parses line-by-line.
3. `android_system_control` `{"op":"volume","mode":"get"}` → volume/min/max/ringer_mode. `volume_set` then `volume_adjust` — verify with `volume_get`, no UI prompt. `{"op":"vibrate","effect":"tick"}` vibrates (API 29+); `{"op":"torch","on":true}` lights the torch if the camera is free and returns `busy` while `android_photo` holds the camera. `{"op":"screen_state"}` reports `is_interactive`; `keep_screen_on:true` then `screen_state` again → `keep_screen_on: true` with a countdown, auto-released after `keep_screen_on_timeout_ms`.
4. `android_intent` `{"op":"launch","package_name":"com.android.settings"}` opens Settings from the background node (on API 14+ BAL-restricted devices this must answer `pending_confirmation` + a tap-to-open notification, not `failed`). `{"op":"resolve","url":"https://example.com"}` lists handlers without starting any. `{"op":"view","path":"<a file in the work dir>"}` opens it via a `content://` FileProvider URI — never `file://`. `{"op":"dial","phone_number":"10086"}` opens the dialer and does not call.
5. `android_device_status` default sections now include `battery` (level/status/plugged/temperature_c), `storage` (volumes with StatFs numbers where readable), `network` (per-network capabilities + interface/dns), `telephony` (operator names without READ_PHONE_STATE; `restricted: true` for cell info), `display` (modes with refresh rates). None of these may prompt.
6. `android_use` `{"op":"record_start","max_duration_ms":10000}` → `pending` info with `path`; during recording `{"op":"screenshot"}` returns `busy`; `{"op":"record_status"}` answers without taking the screen lock; `record_stop` returns `path`/`duration_ms`/`size_bytes`/`sha256` and the MP4 plays. Let `max_duration_ms` expire instead of stopping: `record_status`/`record_stop` must still report a valid file.

### adb smoke channel (no gateway needed)

Every routed tool is callable over the debug broadcast — same `DeviceBridge.route` the
socket uses. On a debuggable build the last result is also written to
`files/smoke-last.json` because EMUI-class firmware drops app logcat:

```bash
# one-time: the FGS may only start from the foregrounded app on EMUI
adb shell am start -n com.acowork.androidhost/.MainActivity
adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver \
  -a com.acowork.androidhost.DEBUG --es cmd start \
  --es gateway http://<PC-LAN-IP>:19876 --es name smoke

adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver \
  -a com.acowork.androidhost.DEBUG --es cmd device_tool \
  --es tool android_clipboard --es args '{"op":"read"}'

adb shell run-as com.acowork.androidhost cat files/smoke-last.json
```

Verified on BLA-AL00 (API 29, 2026-11-21): clipboard write/read/clear (cross-app read
correctly `restricted`), sensor list/read/stream_start→stop (JSONL + sha256, 127 events),
system_control volume/ringer/dnd/vibrate/screen_state, intent resolve/launch/dial
(Settings actually came to front), status battery/storage/network/telephony/display.
Vendor traps found and fixed there: EMUI's `Display$Mode` lacks `getAlternativeRefreshRates`
and its `TelephonyManager` throws from "public" getters without the permission — both now
degrade per-field instead of sinking the section; `BatteryManager.getLongProperty`
`Long.MIN_VALUE` sentinels report as `null`.

Still manual (needs consent/special access): screen record (MediaProjection tap), torch
while photo holds camera, dnd/ringer set (notification policy), brightness (WRITE_SETTINGS),
intent view/share (FileProvider open in another app).

### Batch 2: location / speech / notification (2026-11-21, same device)

`pm grant` + `settings put secure location_mode 3` stood in for the runtime prompts.
Verified: location status (permission + provider table), last (real cached fixes from gps
and network after grant), track 4s window (one GPS fix, satellite table present, EMUI
answers 0 satellites for GnssStatus — structure correct); speech tts_status (Huawei
offline voices), tts_speak sync (`outcome: completed`, audible); notification status
(`listener_enabled: false` + guidance) and list (top-level `permission_required`).
system_control brightness/dnd writes now answer **top-level** `permission_required` with
the settings-page notification — this fixed a real batch-1 bug where `DeviceJson.finish`
nested an inner error object under `ok:true`, hiding it from the caller's error handling.

Not exercisable on this device: stt_recognize (EMUI without GMS ships no system
recognizer; `stt_status` honestly answers `available: false`), notification list with the
listener enabled (manual toggle in Settings > Notification access). Manifest now carries
`<queries>` for RECOGNIZE_SPEECH and TTS_SERVICE — without it those enumerations return
empty on API 30+ devices.

### Batch 3: app_package / message / contacts / calendar (2026-11-22, same device)

`pm grant` stood in for SMS/contacts/calendar runtime prompts. Verified: app_package
list (18 user apps, full fields incl. install_source and split state) and info
(min/target SDK, permission table, signature SHA-256); message status (grant state +
default-sms-app) and send (multi-part divide, `sent_state: sent` via the sent
PendingIntent collected in-bridge, `status` reads the receipt back by id); contacts
query with real names (the projection must carry `Data.CONTACT_ID` **and**
`Contacts.DISPLAY_NAME` — a CONTACT_ID-only projection returned empty shells),
filter hit, add→get→delete round trip. Deleting via
`delete(Contacts.CONTENT_URI)` answers 0 on this provider — delete now removes the
contact's raw contacts and reports `deleted_raw_contacts`; calendar add (with a 15-min
reminder), query (joins reminders/attendees sub-tables), delete (`deleted: 1`).

Audit masking verified end to end: `device-audit.jsonl` records `body`/`display_name`/
`phones` as `<omitted>` while keeping ids, recipients and counts. The adb smoke entry
now goes through `DeviceBridge.dispatch` (token read from `device-bridge.token`), so
what adb exercises is the same path — audit included — that the engine takes.

Not exercisable on this device: install/uninstall confirmation UI (`can_request_installs`
false without the special-access toggle; the commit-intent flow needs a human tap),
delivery receipts (dual-SIM EMUI answered `delivery_state: not_requested` honestly).

## Agents → 详情页（会话历史）

一级页点任意 agent 进入二级页，页面只读，数据来自 `{filesDir}/acowork/agents/{instanceId}/memory/private.sqlite`
的 `sessions` 表（设计见 [../../docs/design/zh/android-agent-sessions.md](../../docs/design/zh/android-agent-sessions.md)）。

| Check | Result |
|---|---|
| 点 Agents 行进入详情页 | 头部为 agent 名 · 包名 · `Running`/`Stopped` |
| 会话行 | `<title or Untitled session>` / `<相对时间> · <N> msg`，最近活动在最前 |
| 空态（agent 未在手机上对话过） | `No sessions yet. This agent has not chatted on this phone.`，底部 `no sessions` |
| 读失败 | `Cannot read the session store: <原因>`（择中可复制），**不是**空列表 |
| 已卸载但目录在 | 头部 `<instanceId> · not installed`，会话照常显示 |
| Refresh / 左上返回 | 重新读盘；返回 Agents 页 |

会话历史的检查不需要 host 在跑（agent 停着也读得到盘上的记录）。

## Root (Magisk / KSU — same APK)

Root is a probed host profile of this APK. There is no extra root binary. The Runtime process stays `untrusted_app`; privileged commands go through Magisk/KSU `su -c`.

1. Magisk/KSU: grant `com.acowork.androidhost` (or tap **Request Magisk / KSU root** and accept the prompt; up to 60s).
2. **Stop** then **Start host** so the start probe (500 ms) sees uid 0. Status JSON: `profile=root-shell`, `su_granted=true`.
3. Optional: **Dangerous mode** for system-partition writes. Session-only — off when the host stops, never persisted. Restart running agents after toggling.

```powershell
adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver `
  -a com.acowork.androidhost.DEBUG --es cmd request_root

adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver `
  -a com.acowork.androidhost.DEBUG --es cmd dangerous --es on 1

adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver `
  -a com.acowork.androidhost.DEBUG --es cmd status
```

`ps -Z` of `libacowork_engine.so` must stay `untrusted_app` even when `profile=root-shell`.
