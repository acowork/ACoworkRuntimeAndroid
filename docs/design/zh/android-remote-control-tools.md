# Android 远程操控工具集（v2）

- **状态**：提案。schema 在此定全，实现未开始。
- **日期**：2026-11-20
- **相关**：[v1 android-device-tools](android-device-tools.md)（已实现的 9 个设备工具、桥、并发与审计）、[ADR-AND-001](../../adr/zh/ADR-AND-001-android-host-profiles-and-execution-backend.md)、[ADR-AND-003](../../adr/zh/ADR-AND-003-independent-engine-and-spawn-contract.md)
- **产品定位**：**用户远程操控手机**。用户通过 desktop / mobile 与 agent 对话，手机是被操作的对象，通常不在任何人手边。一切"给用户看/听/点"的通道都是 chat，不是手机屏幕、通知栏或扬声器。

---

## 1. 定位推出的三条设计律

1. **信息出口是 chat**。工具结果经桥回引擎，进模型上下文；给用户的东西走 chat 消息（图片走 `content_parts` 预览 + 路径，同 v1 §4.2）。不向手机通知栏投递消息、不用扬声器提示用户——能看见手机的人不需要 agent。
2. **系统弹窗只能人在手机旁点**。`PackageInstaller` 的安装确认框、运行时权限弹窗、无障碍/通知监听开关，都只能由 Activity 拉起、由在场的人确认；v1 §4.9 已声明 `android_use` 点不到系统权限框。因此本工具集区分两级：
   - **在场配置（一次性）**：首次安装授权、开无障碍、开通知监听、MediaProjection 同意、`WRITE_SETTINGS` 等特殊授权。
   - **远程日常**：配置完成后全部工具能力，不再需要任何人碰手机。
   远程态缺授权时按 v1 模式返回 `permission_required` + 发一条手机通知（这条通知是给**偶尔在场的人**的运维信号，不是用户信道），并让 skill 指导用户安排人到机确认。
3. **需要人点的动作做成异步状态机**。发起 → `pending_confirmation` → 在场者点系统框 → 广播回收结果 → `status` 查询可见。工具调用本身不阻塞等人。

## 2. 注册、默认开启与横切约定

- 新增 11 个工具名进 [`TOOL_NAMES`](../../../crates/acowork-android/src/device/mod.rs)，[`android_device_default_enabled`](../../../crates/vendor/acowork-runtime/src/agent_config.rs) 机制使它们**默认全开**，无需改注册框架。
- 全部不进 `PROTECTED_TOOL_NAMES`，用户可在 Tools 面板逐个关。
- 危险写操作（install / uninstall / 发短信 / 通讯录写 / 日历写）**逐条**写 `device-audit.jsonl`，记包名 / 号码 / 联系人 id，不记 APK 内容、短信正文、联系人详情。
- 共用错误码沿用 v1 §3 五枚，新增两枚：

| 错误码 | 含义 |
|---|---|
| `pending_confirmation` | 不是失败：`ok=true`，`data.state="pending_confirmation"`，动作已发起，等人在手机上确认。`confirmation_id` 可用于 `status` 查询 |
| `confirmation_timeout` | 挂起的确认超时被系统回收（默认 5 分钟），动作未发生 |

- 前台服务类型增量：`location`。`screenshot`/录屏继续用已声明的 `mediaProjection`。
- 独占锁增量：录屏与 `screenshot`/`snapshot` 共用**同一把屏幕锁**；`stt` 与 `android_audio_record` 共用**麦克风锁**；`torch` 与拍照/录像共用**相机锁**。
- 路径类参数（APK、待分享文件、待打开文件）一律限该 agent 的 work dir，越界 `invalid_argument`（同 `android_audio_play` 先例）。

## 3. 工具定义

参数原则同 v1 §3：键名对齐公开 SDK，缺省即平台默认，未知键 `invalid_argument`，高 API 字段缺设备返回 `unsupported_api`。compileSdk 35 / minSdk 26，不包 `@hide` / `@SystemApi`。

### 3.1 `android_app_package` — 应用与包管理

`op`：`list`、`info`、`install`、`uninstall`、`status`。

- `list`：`filter`（`all`、`system`、`user`、`enabled`、`launchable`——launchable = 有 LAUNCHER intent，走 `queryIntentActivities`，不受 Android 11 包可见性过滤影响）、`query`（包名/应用名子串）。每项返回 `package_name`、`version_name`、`version_code`（长版 API 28+）、`application_label`、`enabled`、`system_app`、`install_source`、`first_install_time`、`last_update_time`、`data_dir` 可用性、签名证书 SHA-256 摘要。
- `info`：`package_name`。上项全部字段 + `permissions`（请求与授予）、`target_sdk` / `min_sdk`、`signatures`、`split_names`、`installer_package`、`is_launchable`。
- `install`：`source_path`（work dir 内 APK）。`PackageInstaller` 会话写入 → `session.commit(pendingIntent)` 拉系统确认框，**立刻返回** `pending_confirmation` + `session_id`。人在手机上确认后结果经 PendingIntent intent 回收（`EXTRA_STATUS`：`SUCCESS`、`FAILED_ABORTED`、`FAILED_INSUFFICIENT_STORAGE`、`FAILED_INVALID_APK`、`FAILED_NO_SPACE`、`FAILED_UPDATE_INCOMPATIBLE` 等全表映射为稳定码）。可选 `flags`：`allow_downgrade`、`allow_test`、`auto_delete_displayed_data`、`all_users`，对应 `SessionParams` / intent extras 的公开常量。
- `uninstall`：`package_name`。走 `ACTION_DELETE`，同样 `pending_confirmation` 状态机（本 App 非 device owner，无静默路径）。
- `status`：`session_id` 或 `package_name`，查挂起/最近一次的确认状态与安装结果。不弹框。

权限：`REQUEST_INSTALL_PACKAGES`（特殊授权，跳系统设置页开）、`QUERY_ALL_PACKAGES`（清单声明；缺失时 `list` 只回可见集并在 `data` 里带 `visibility_limited: true`）。

### 3.2 `android_intent` — 启动、打开、分享

`op`：`launch`、`view`、`share`、`dial`、`sendto`、`chooser`、`resolve`。

- `launch`：`package_name`（取 LAUNCHER intent，`CATEGORY_LAUNCHER` 优先 `CATEGORY_INFO`）或显式 `component`（`package/activity`）。远程操作的第一动作，比模拟点击可靠。
- `view`：`url`（http/https/deep link）或 `path`（work dir 内文件，经 FileProvider 转 `content://`，MIME 可显式给 `mime`）。`package_name` 可选限定处理者。
- `share`：`text` 或 `path` + `mime`，`EXTRA_SUBJECT` / `EXTRA_TITLE`；`package_name` 缺省走 `chooser`。
- `dial`：`phone_number`（`ACTION_DIAL` 拨号盘，无权限；直接外呼不在本工具——`CALL_PHONE` 不申请，拨号盘让人或流程另行确认，符合"不发明绕过"的安全模型）。
- `sendto`：`uri`（mailto/smsto）+ `subject` / `text`。
- `chooser`：`intent` 描述（action + data/type/extras 透传）包 `createChooser`。
- `resolve`：无副作用。给同样的 `view`/`share`/`chooser` 参数，返回候选处理 Activity 列表（包名、label、优先级），不启动。
- 通用：`flags`（`Intent` 公开 flag 名整表）、`extras`（类型化：string/int/bool，键名透传）、`request_code`（`startActivityForResult` 语义在桥侧收拢，经 `status` 类查询返回 `result_code` 与 `data` extras 摘要）。

**后台启动限制（BAL）**：Android 10+ 服务态 `startActivity` 被拦。豁免路径两条，按序尝试：本 App 有 `SYSTEM_ALERT_WINDOW` 授权（特殊授权，`grantPermissionFromUser` 不可代开，进系统设置页）；或改发一条带 `contentIntent` 的通知，由用户点通知拉起。工具在直接启动被拦时返回 `pending_confirmation` 并自动落通知，`status` 可见是否已被点开。

### 3.3 `android_sensor` — 传感器

`op`：`list`、`read`、`stream_start`、`stream_stop`、`stream_status`。

- `list`：`getSensorList(TYPE_ALL)` 全字段：`id`、`name`、`string_type`、`vendor`、`version`、`range`、`resolution`、`power`、`min_delay`、`max_delay`（API 21+）、`fifo_size`、`fifo_max_event_count`、`is_wakeup`、`is_dynamic_sensor`、`highest_direct_report_rate_level`、`max_batch_latency`、`reported_mode`、`uuid`。
- `read`：`sensor`（按 `string_type` 或 `name` 子串选）或 `types` 数组。`window_ms` 缺省 1000：注册监听采一个窗口，返回每条 `SensorEvent`：`values`、`accuracy`、`timestamp`、`sensor` id、`type`、`vendor_type`（API 31+）。无窗口的 `latest` 语义只对 one-shot / on-change 传感器给 `unsupported_api` 提示改用 `window_ms`。
- `stream_*`：`sampling`（`normal`、`ui`、`game`、`fastest`，对应 `SENSOR_DELAY_*`）、`max_report_latency_ms`（批处理）、`wake_up`（`SENSOR_FLAG_WAKE_UP` 语义经 `getDefaultSensor(type, wakeUp=true)`）。窗口内事件落 `{work_dir}/device-captures/`，返回路径 + `sha256`。每个 agent 同时最多 2 路 stream；同一传感器多 agent 并发返回 `busy`。
- 计步 `TYPE_STEP_COUNTER`、活动识别 `TYPE_ACTIVITY_RECOGNITION`（需 `ACTIVITY_RECOGNITION` 运行时权限）照常走同一 op，不特判。

### 3.4 `android_location` — 定位

`op`：`status`、`last`、`track`。

- `status`：`locationEnabled`、各 provider（`gps`、`network`、`passive`、`fused` 若有）的 enabled/canRequestLocation/canGetLastKnownLocation，不弹框。
- `last`：`provider` 缺省全部，`Location` 全字段：lat、lon、alt（及 altitude_accuracy API 26+）、speed（+accuracy）、bearing（+accuracy）、vertical_accuracy、elapsed_realtime_nanos、provider、mock 标记、`is_from_mock_provider`（API 31+）。
- `track`：`provider`（缺省 `gps` 不可用退 `network`）、`min_interval_ms`（缺省 5000）、`min_distance_m`（缺省 0）、`duration_ms`（缺省 60000，上限 600000）、`out`（`inline`/`file`，超预算自动落文件）。`requestLocationUpdates` + `GpsStatus`/`GnssStatus`（API 24+ 卫星表：svid、cn0、used_in_fix、ephemeris、almanac、carrier_frequency）。开始/结束各检查一次 provider 开关，中途关闭在结果里带 `provider_disabled_at`。
- 前台服务在调用期加 `location` 类型。权限：`ACCESS_FINE_LOCATION`、`ACCESS_COARSE_LOCATION`。

### 3.5 `android_speech` — TTS 与语音识别

`op`：`tts_status`、`tts_speak`、`tts_stop`、`stt_status`、`stt_recognize`。

- `tts_status`：已安装引擎（`TextToSpeech.getVoices`、`isLanguageAvailable` 全枚举结果）、当前 engine/voice/language。
- `tts_speak`：`text`、`queue_mode`（`flush`、`add`）、`utterance_id`、`language`/`country`/`variant`、`voice`（`Voice` 的 name+style+latency+quality 全字段选择器）、`speech_rate`、`pitch`、`volume`、`sync`（缺省 true：等 `onDone`/`onError` 再返回，上限 60s）。参数键对应 `setSpeechRate`/`setPitch`/`KEY_PARAM_*` 公开常量。
- `stt_status`：`SpeechRecognizer.isRecognitionAvailable`、`EXTRA_PREFERRED_ONLY` 下可枚举的识别服务。
- `stt_recognize`：`duration_ms`（缺省 8000，上限 60000）、`language`、`free_form`（缺省 true；false 走 `EXTRA_LANGUAGE_PREFERENCE` + `getSupportedRecognitionLanguages` 校验）、`max_results`、`audio_source`（`RecognizerIntent` 公开 extras 透传）。返回 `onResults`/`onPartialResults` 全部 `Alternative` + `confidence_score`。与 `android_audio_record` 抢同一把麦克风锁，冲突 `busy`。设备无识别服务返回 `permission_required` 之外的 `unsupported_api`（带说明：需要第三方/系统 RecognitionService）。
- 用途定位：手机侧自动化（对语音 App 说话、验证播报），不是用户信道（§1 律 1）。

### 3.6 `android_clipboard` — 剪贴板

`op`：`read`、`write`、`clear`。

- `write`：`text` 或 `html`（`ClipData.newHtmlText`）或 `uri`（`newUri`）或 `intent`（`newIntent`），`label`、`description`（`ClipDescription` extra 透传）。
- `read`：返回 primary clip 全字段（mime types、text、uri、intent、label、description）。**平台限制**：Android 10+ 非焦点 App 读不到别的 App 写的文本内容——桥读到 `null`/受限时如实返回 `data.restricted: true` + 平台说明，不假装成功。
- `clear`：`setPrimaryClip` 空 clip（`ClipData.newRawUri` 空文本惯用法）。
- 无权限。定位：**远程输入的关键路径**——`android_use` 的 `type` 对富文本框/WebView 失败时，skill 走 write clipboard → 长按粘贴（`gesture` 或 `node` paste action）兜底。

### 3.7 `android_notification` — 观察与清理通知

`op`：`status`、`list`、`dismiss`。**没有 `post`**：通知栏是远程观察手机状态的一扇窗，不是投递渠道（§1 律 1）。

- `status`：NotificationListenerService 是否启用/已连接、本 App 通知通道状态。未启用返回 `permission_required` + 跳系统设置入口（一次性在场配置）。
- `list`：`active_notifications` 全字段：key、package、channel_id、post_time、when、title、text、big_text、sub_text、`group`/is_group_summary、flags（ongoing/insistent/local…全表）、`person`、actions（title + 是否带 remote input）。可按 `packages` 过滤。
- `dismiss`：`keys` 或 `packages`（清该 App 全部）。
- 点击通知（`performClick`）不在本工具——那是 `android_use` 的 `node`/`tap` 在系统 UI 上的活，且 §4.9 已声明系统 shade 点不稳；明确不做。

### 3.8 `android_system_control` — 系统控制

`op`：`volume`、`ringer_mode`、`dnd`、`torch`、`vibrate`、`brightness`、`screen_state`。

- `volume`：`get`/`set`/`adjust`（`ADJUST_RAISE`/`LOWER`/`SAME`…）、`stream`（`music`、`ring`、`alarm`、`notification`、`call`、`system`）、`flags`（`FLAG_SHOW_UI` 等在远程态无意义，透传由调用方负责）。返回当前/最大/最小音量、`is_mute`、`ringer_mode`。无运行时权限。
- `ringer_mode`：`normal`/`vibrate`/`silent` 读写。API 23+ 写需 `ACCESS_NOTIFICATION_POLICY`（特殊授权，缺则 `permission_required`）。
- `dnd`：`NotificationManager` 的 policy 状态、`_INTERRUPTION_FILTER_*` 读写（同一授权）。
- `torch`：`CameraManager.setTorchMode` 开/关。与拍照/录像共相机锁。
- `vibrate`：`effect`（`tick`、`click`、`double_click`、`heavy_click`、`light_click`、`splash`、`vibrate`，API 29+ `VibrationEffect` 常量）或 `pattern`（`on/off` 数组 + `repeat`）或 `duration_ms`；`attributes`（usage/content_type 对应 `VibrationAttributes` API 31+，退化为 `AudioAttributes` 于低版）。`hasVibrator`/`hasAmplitudeControl`/`hasOneShotCommand` 在 `screen_state` 一并报。
- `brightness`：`Settings.System.SCREEN_BRIGHTNESS_MODE`/`SCREEN_BRIGHTNESS` 读写，需 `WRITE_SETTINGS` 特殊授权，缺则 `permission_required`。
- `screen_state`：无副作用：`isInteractive`、`isPowerSaveMode`、亮度当前值与模式、`screen_off_timeout`、`keep_screen_on` 读写（`PowerManager` wakelock 由桥代持，`keep_screen_on=true` 时桥 acquire `PARTIAL_WAKE_LOCK`，超时 `keep_screen_on_timeout_ms` 缺省 600000，防远程误操作把电耗干后失联）。

### 3.9 `android_message` — 短信

`op`：`status`、`send`。

- `status`：`SEND_SMS` 授予结果、是否默认短信 App（`isDefaultSmsApp`）。
- `send`：`to`（号码数组）、`body`、`parts`（`SmsManager.divideMessage` 分片自动）、回执经 `sentPendingIntent`/`deliveryPendingIntent` 桥内收拢，`status` 查投递态（`RESULT_OK`/`RESULT_ERROR_*` 全映射）。`ACTION_SENDTO` 走 `android_intent.sendto`（拨信应用），本工具只做直发。
- 权限 `SEND_SMS`（dangerous，运行时弹窗 → 在场配置）。审计记号码与分片数，不记正文。
- 读取短信**不做**：`READ_SMS` 属 Google Play 政策强管控类目，且远程读他人短信越出"操控本机"的产品边界；需要看短信内容用 `android_use` 观察系统短信 App 界面。

### 3.10 `android_contacts` — 通讯录

`op`：`query`、`get`、`add`、`update`、`delete`。

- `query`：`filter`（名字/号码/邮箱子串）、`account`（`account_name`+`account_type`）、`limit`（缺省 50）。每项：`contact_id`、`display_name`、`photo_uri`、`starred`、`favorite`、phones（type/label/number）、emails、postals（结构化地址全字段）、organizations、groups。
- `get`：`contact_id`，全 RawContacts 视图。
- `add`/`update`/`delete`：`contact_id` / `raw_contact_id` + 结构化字段，`ContactsContract` 公开列名。写操作逐条审计（id + 动作，不记内容）。`delete` 按 `contact_id` 删除其全部 RawContacts——`delete(Contacts.CONTENT_URI)` 在真机 provider 上返回 0（Contacts 表是聚合视图，不可直接删）。
- 实现陷阱（真机验证）：列表投影必须同时带 `Data.CONTACT_ID` 和 `Contacts.DISPLAY_NAME`——只投 CONTACT_ID 时 join 行不含名字列，读回全为空壳；`filter` 走 `Data.CONTACTS_DISPLAY_NAME`（Data 联接表真实列），裸 `DISPLAY_NAME` 不在 Data 表上会抛 Invalid column。
- 权限：`READ_CONTACTS`、`WRITE_CONTACTS`。

### 3.11 `android_calendar` — 日历

`op`：`list_calendars`、`query`、`add`、`update`、`delete`。

- `list_calendars`：CalendarContract.Calendars 全字段（id、name、account、visible、sync 状态、时区、颜色）。
- `query`：`calendar_id` 可选、`from`/`to`（epoch ms）、`limit`。事件字段：id、title、description、location、start/end、all_day、rrule、duration、status、availability、attendees、reminders。
- `add`/`update`/`delete`：Events 表公开列整表透传 + `attendees`/`reminders` 子表。
- 权限：`READ_CALENDAR`、`WRITE_CALENDAR`。

### 3.12 `android_use` 扩展：录屏（同域，不另立工具）

新增 `op`：`record_start`、`record_stop`、`record_status`。

- `record_start`：`output_path`（work dir 内，缺省 `device-captures/<id>.mp4`）、`video_size`（缺省显示器等比降采样到长边 ≤1280）、`frame_rate`（缺省 15）、`bit_rate`（缺省 6Mbps）、`max_duration_ms`（缺省 300000，硬上限 600000，到点自动 stop）、`audio`（缺省 false：`MediaRecorder` 采 projection 音频在 API 29+ 限制多，默认关，开了采不到在结果里带 `audio_unavailable` 原因码）。
- 实现：现有 `projection` 对象 → `createVirtualDisplay` + `ImageReader`/`MediaCodec`（或 `MediaRecorder` surface 路径）。**与 screenshot/snapshot 共用屏幕锁**：录制期间 `screenshot` 返回 `busy`（屏幕被 VirtualDisplay 占用时的截图路径不稳，宁可拒），`record_status` 不占锁随时可查。
- `record_stop` / `record_status`：返回 `path`、`duration_ms`、`size_bytes`、`sha256`。API 34+ 每次 `getMediaProjection` 需重新同意：授权过期时返回 `pending_confirmation` + 通知，人在场点一次投屏框。

### 3.13 `android_device_status` 扩展 section

无副作用段，沿用 v1 §4.1 的 `sections` 参数：

- `battery`：`ACTION_BATTERY_CHANGED` sticky + `BatteryManager` 全字段：level、scale、status、plugged、health、present、voltage、temp、technology、charge_time_remaining/counter（API 21/26+）、cycle count（API 29+）。
- `storage`：`StorageManager.storageVolumes` 每卷 uuid、description、primary、removable、emulated、state、`StatFs`（total/available/free bytes）。
- `network`：`ConnectivityManager` 全部 Network：networkCapabilities 全字段（transports、underlying、metered/roaming/opus、带宽上下限、not_constrained）、linkProperties（接口名、addresses、routes、dnsServers）、`getPredictionScores`、蜂窝数据状态、WiFi 扫描开关状态。
- `telephony`：`TelephonyManager` 公开只读面：network_operator/name、sim_operator、phone_type、data_state、signal_strength（dBm/asu/level）、cell_info（API 29 退 `getAllCellInfo`，无 `READ_PHONE_STATE` 时返回受限列表）、voice_mail_number、is_network_roaming。**不含** IMEI/序列号（API 29+ 需特权，不申请）。
- `display`：`DisplayManager` 每显示：id、name、state、宽高、dpi、rotation、`Display.Mode` 全表、HDR 能力（API 24+）。

## 4. 权限清单（增量总表）

| 权限 | 级别 | 获取方式 | 阶段 |
|---|---|---|---|
| `ACTIVITY_RECOGNITION` | dangerous | 运行时弹窗 | 在场 |
| `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION` | dangerous | 运行时弹窗 | 在场 |
| `READ_PHONE_STATE` | dangerous | 运行时弹窗 | 在场 |
| `SEND_SMS` | dangerous | 运行时弹窗 | 在场 |
| `READ_CONTACTS` / `WRITE_CONTACTS` | dangerous | 运行时弹窗 | 在场 |
| `READ_CALENDAR` / `WRITE_CALENDAR` | dangerous | 运行时弹窗 | 在场 |
| `QUERY_ALL_PACKAGES` | normal（政策敏感） | 清单 | 构建期 |
| `REQUEST_INSTALL_PACKAGES` | appop | 系统设置页开关 | 在场 |
| `SYSTEM_ALERT_WINDOW` | appop | 系统设置页开关 | 在场 |
| `WRITE_SETTINGS` | appop | 系统设置页开关 | 在场 |
| `ACCESS_NOTIFICATION_POLICY` | appop | 系统设置页开关 | 在场 |
| 通知监听 | 绑定授权 | 系统设置页开关 | 在场 |
| `FOREGROUND_SERVICE_LOCATION` | normal | 清单 | 构建期 |

清单 `foregroundServiceType` 追加 `location`。运行时弹窗类沿用 v1 §5 的 `permission_required` + 通知 + 主界面能力开关组；特殊授权（appop）类跳系统设置页，同样只在主界面/在场期做，工具只报告缺什么。

## 5. Skills（放 agent 包内，不进引擎）

格式沿上游 `SKILL.md`（frontmatter：`name`、`description`、`triggers`、`tool_deps`）。首批五个：

1. **`android-remote-control`** — 核心回环：`status` → `screenshot`/`snapshot` → `tap`/`node`/`type` → 验证截图；录屏看动效；`type` 失败走 `android_clipboard` 写 → 长按粘贴兜底；`FLAG_SECURE`/系统框识别与绕行（改走 intent 或报用户）。tool_deps：`android_use`、`android_clipboard`、`android_intent`、`android_device_status`。
2. **`android-app-lifecycle`** — `http_request` 下载到 work dir → `install` → **`pending_confirmation` 话术：指导用户安排人到手机旁点确认** → `status` 轮询 → `launch`；卸载同构。含签名冲突/存储不足错误码的分支处置。tool_deps：`android_app_package`、`android_intent`、`http_request`。
3. **`android-ble-connect`** — `scan`（filters/settings 组合与 OR 语义）→ `connect` → `discover_services` → `request_mtu` → `subscribe`（notify vs indicate 写 CCCD）→ `write`；窗口外通知经 `status` 取走；断线重连与 `busy` 退避。tool_deps：`android_ble_scan`、`android_ble_gatt`。
4. **`android-media-capture`** — 拍照/录像/录音 → work dir 文件 → 预览经 `content_parts` 回 chat；`share` 到其它 App；录屏观察长动效。终点是 chat 回传，不是手机侧展示。tool_deps：`android_photo`、`android_video_record`、`android_audio_record`、`android_use`、`android_intent`。
5. **`android-sensor-log`** — `sensor.stream_start` + `location.track` 窗口采集 → 文件 → `file_read` 汇总分析。含采样率/占锁/时长上限的约束表。tool_deps：`android_sensor`、`android_location`、`file_read`。

## 6. AndroidNode 内置 agent

放上游 [ACowork/agents/](../../../../ACowork/agents) 与其它内置 agent 并列（agent 包是内容物，不违反 ADR-AND-003 的代码独立）：

```
agents/android-node-agent/
  manifest.toml        # agent_id = "com.acowork.android-node"
  prompts/             # 角色：手机远程操作代理；输出面向 chat 用户；危险操作先复述再执行
  skills/              # 上述五个
  assets/
```

- `[[tools]]` 声明全部 20 个 `android_*` + `http_request`、`web_fetch`、`file_*`、`image_read`、`ask_user_question`、`todo_write`、`load_skill`。桌面端安装时 android 名被 `init_tools_config_from_manifest` 按代码注册表静默丢弃，安全。
- 本仓库 [DEVICE_SMOKE.md](../../../apps/android/DEVICE_SMOKE.md) 增加 AndroidNode 冒烟一节。

## 7. 实现顺序

schema 已按本文一次定完，不再分期追加参数（v1 §7 教训）。

1. **零/低权限批**：`android_clipboard`、`android_sensor`、`android_system_control`（除 dnd/brightness/ringer 写）、`android_intent`（launch/view/resolve）、`android_device_status` 新段、`android_use` 录屏。
2. **特殊授权批**：`android_location`、`android_speech`、`android_notification`、`android_system_control` 的 `WRITE_SETTINGS`/`ACCESS_NOTIFICATION_POLICY` 项、`android_intent` 的 BAL 通知回退。
3. **危险/数据批**：`android_app_package`（含 `pending_confirmation` 状态机）、`android_message`、`android_contacts`、`android_calendar`。

验证：Rust 假 socket 协议测试 + 桥不在不注册（沿 v1）；`pending_confirmation` 状态机要测"无人点确认 → `confirmation_timeout`"路径；真机项进 DEVICE_SMOKE.md。

## 8. 明确不做（防止评审再议）

- 静默安装/卸载（非 device owner）、直接外呼（`CALL_PHONE`）、读短信（`READ_SMS`，Play 政策）、点击通知（系统 shade 不稳）、NFC（reader mode 绑 Activity）、开 WiFi/数据/蓝牙开关与重启（无公开 API）、给用户发通知（§1 律 1）。
