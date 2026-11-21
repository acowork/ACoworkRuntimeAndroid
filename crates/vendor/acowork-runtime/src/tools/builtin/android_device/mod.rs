//! Android-only device tools. Registered only when `ACOWORK_DEVICE_BRIDGE`
//! is set. The schema is the public Android SDK surface; skills teach usage.
//!
//! Hardware runs in the app process. This module sends one JSON request
//! over the bridge and, for `android_photo`, attaches a downscaled preview.

use std::path::Path;
use std::time::Duration;

use acowork_android::device::{self, DeviceRequest, PROTOCOL_VERSION};
use acowork_core::error::Result;
use acowork_core::providers::traits::{ContentPart, ImageUrlPart};
use acowork_core::tools::traits::{Tool, ToolContext, ToolResult, ToolSpec};
use async_trait::async_trait;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::agent::attachment_to_image::build_data_url;

/// Build the Android device tools. Caller has already checked the feature gate.
pub fn tools() -> Vec<std::sync::Arc<dyn Tool>> {
    device::TOOL_NAMES
        .iter()
        .copied()
        .map(|name| std::sync::Arc::new(AndroidDeviceTool { name }) as std::sync::Arc<dyn Tool>)
        .collect()
}

struct AndroidDeviceTool {
    name: &'static str,
}

impl AndroidDeviceTool {
    fn spec_value(&self) -> ToolSpec {
        ToolSpec {
            name: self.name.to_string(),
            description: description(self.name).to_string(),
            input_schema: schema(self.name),
        }
    }
}

#[async_trait]
impl Tool for AndroidDeviceTool {
    fn spec(&self) -> ToolSpec {
        self.spec_value()
    }

    async fn execute(&self, params: Value, work_dir: Option<&str>) -> Result<ToolResult> {
        let ctx = ToolContext {
            work_dir: work_dir.map(str::to_string),
            ..ToolContext::default()
        };
        self.execute_with_context(params, &ctx).await
    }

    async fn execute_with_context(&self, params: Value, ctx: &ToolContext) -> Result<ToolResult> {
        let name = self.name;
        let params = params.clone();
        let work_dir = ctx.work_dir.clone().unwrap_or_default();
        let agent_id = ctx.session_id.clone().unwrap_or_default();
        let joined = tokio::task::spawn_blocking(move || invoke(name, params, work_dir, agent_id))
            .await
            .map_err(|e| acowork_core::error::AcoworkError::Tool(e.to_string()))?;
        Ok(joined)
    }
}

fn invoke(tool: &str, args: Value, work_dir: String, agent_id: String) -> ToolResult {
    let Some((sock, token)) = device::bridge_endpoint() else {
        return fail(
            "bridge_unavailable",
            "ACOWORK_DEVICE_BRIDGE is not set; device tools are not connected to the host app",
        );
    };
    let req = DeviceRequest {
        v: PROTOCOL_VERSION,
        id: Uuid::new_v4().to_string(),
        token,
        tool: tool.to_string(),
        agent_id,
        work_dir,
        args,
    };
    let timeout = call_timeout(tool, &req.args);
    match device::call(&sock, &req, timeout) {
        Ok(resp) => to_result(tool, resp),
        Err(e) => fail("bridge_unavailable", &e.to_string()),
    }
}

fn call_timeout(tool: &str, args: &Value) -> Duration {
    let duration_ms = args
        .get("duration_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let wait_ms = args
        .get("subscribe_wait_ms")
        .or_else(|| args.get("timeout_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let scan_ms = if tool == "android_ble_scan" {
        args.get("duration_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(10_000)
    } else {
        0
    };
    let play_wait = matches!(
        (tool, args.get("op").and_then(|v| v.as_str())),
        ("android_audio_play", Some("play_and_wait")) | ("android_audio_play", None)
    );
    // tts_speak with sync waits for playback, up to 60s of speech plus engine lag.
    let tts_sync = tool == "android_speech"
        && args.get("op").and_then(|v| v.as_str()) == Some("tts_speak")
        && args.get("sync").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut ms = 30_000u64
        .saturating_add(duration_ms)
        .saturating_add(wait_ms)
        .saturating_add(scan_ms)
        .saturating_add(15_000);
    if play_wait {
        ms = ms.max(600_000);
    }
    if tts_sync {
        ms = ms.max(90_000);
    }
    // Stay under the agent loop's 10 minute tool timeout.
    Duration::from_millis(ms.min(590_000))
}

fn to_result(tool: &str, resp: device::DeviceResponse) -> ToolResult {
    if !resp.ok {
        let code = resp.error_code.unwrap_or_else(|| "failed".into());
        let message = resp.error.unwrap_or(resp.content);
        return fail(&code, &message);
    }
    let data_text = serde_json::to_string(&resp.data).unwrap_or_else(|_| "{}".into());
    let content = if resp.content.is_empty() {
        data_text
    } else if data_text.len() > 16 * 1024 {
        resp.content
    } else {
        format!("{}\n{data_text}", resp.content)
    };
    let mut result = ToolResult {
        ok: true,
        content,
        content_parts: None,
        error: None,
        token_usage: None,
    };
    if tool == "android_photo" || tool == "android_use" {
        if let Some(part) = preview_part(&resp.data) {
            result.content_parts = Some(vec![part]);
        }
    }
    result
}

fn fail(code: &str, message: &str) -> ToolResult {
    let text = if message.is_empty() {
        code.to_string()
    } else if message.starts_with(code) {
        message.to_string()
    } else {
        format!("{code}: {message}")
    };
    ToolResult {
        ok: false,
        content: text.clone(),
        content_parts: None,
        error: Some(text),
        token_usage: None,
    }
}

/// Downscale the captured JPEG so the model can see it without a second tool call.
fn preview_part(data: &Value) -> Option<ContentPart> {
    let path = data.get("path")?.as_str()?;
    let img = image::ImageReader::open(Path::new(path))
        .ok()?
        .decode()
        .ok()?;
    let (w, h) = (img.width(), img.height());
    let long = w.max(h).max(1);
    let scale = if long > 512 { 512.0 / long as f32 } else { 1.0 };
    let out_w = ((w as f32) * scale).round().max(1.0) as u32;
    let out_h = ((h as f32) * scale).round().max(1.0) as u32;
    let resized = if scale < 1.0 {
        img.resize(out_w, out_h, image::imageops::FilterType::Triangle)
    } else {
        img
    };
    let mut jpeg = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut jpeg);
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cursor, 80)
        .encode_image(&resized)
        .ok()?;
    let url = build_data_url("image/jpeg", &jpeg);
    Some(ContentPart::ImageUrl {
        image_url: ImageUrlPart {
            url,
            detail: Some("low".into()),
            width: Some(resized.width()),
            height: Some(resized.height()),
        },
    })
}

fn description(name: &str) -> &'static str {
    match name {
        "android_device_status" => {
            "Read phone hardware and permission state. No side effects and no permission prompt. sections selects permissions, features, cameras (full CameraCharacteristics), audio_devices, microphones, bluetooth, usb, bridge (inflight calls and exclusive holders). Defaults to all sections."
        }
        "android_photo" => {
            "Capture one JPEG with Camera2. lens_facing defaults to back. capture_request keys are public CaptureRequest.Key names and override jpeg_quality, jpeg_orientation, and location. Returns the file path, the CaptureResult, and a small preview image."
        }
        "android_video_record" => {
            "Record video with MediaRecorder and a Camera2 record template. op is start, stop, or status. duration_ms records and returns in one call. max_duration_ms defaults to 600000; 0 means no limit. capture_request uses the same keys as android_photo."
        }
        "android_audio_record" => {
            "Record audio. Compressed containers use MediaRecorder; wav and raw_pcm use AudioRecord. op is start, stop, or status, unless duration_ms is set. audio_source, encoding, channel_mask, and effects (aec, ns, agc) follow the public AudioRecord / MediaRecorder fields."
        }
        "android_audio_play" => {
            "Play an audio file under the agent work directory with MediaPlayer. op is play_and_wait, start, pause, resume, stop, seek, or status. audio_attributes, playback speed, pitch, seek_mode, and preferred_device_id are the public player fields."
        }
        "android_ble_scan" => {
            "BLE scan via BluetoothLeScanner.startScan. settings maps to ScanSettings.Builder and filters maps to ScanFilter.Builder. Multiple filters are OR, matching the platform. Returns each ScanResult and ScanRecord, including raw advertising bytes when include_raw is true."
        }
        "android_ble_gatt" => {
            "BLE GATT client. op matches the public BluetoothGatt methods: connect, disconnect, close, discover_services, list, request_mtu, request_connection_priority, set_preferred_phy, read_phy, read_rssi, read, write, read_descriptor, write_descriptor, subscribe, unsubscribe, create_bond, fetch_uuids, get_bond_state, status. Write length is the negotiated MTU."
        }
        "android_usb_hid" => {
            "USB host for a device that has a HID interface (class 3). op is list, open, close, claim, release, set_configuration, set_interface, control_transfer, transfer, or get_raw_descriptors. control_transfer takes the public UsbDeviceConnection.controlTransfer arguments. This does not make the phone a USB gadget."
        }
        "android_use" => {
            "Computer-use on this phone: observe the screen and act on it. op is status, screenshot, snapshot (accessibility tree), tap, long_press, swipe, drag, gesture, type, node, global, record_start, record_stop, or record_status. Gestures need the ACowork Host accessibility service. Screenshots use AccessibilityService.takeScreenshot on API 30+, otherwise MediaProjection. Does not inject KeyEvents or bypass FLAG_SECURE. include_screenshot defaults true after an action. Screen recording shares the screen lock: while recording, screenshot returns busy."
        }
        "android_clipboard" => {
            "Phone clipboard. op is read, write, or clear. write takes exactly one of text, html, uri, or intent, plus label and ClipDescription extras. read returns the primary clip fields; when Android 10+ hides another app's clip content the result carries restricted with the platform reason instead of a fake empty."
        }
        "android_sensor" => {
            "SensorManager. op is list, read, stream_start, stream_stop, or stream_status. list returns every Sensor with its public fields and string type names. read selects by sensor (string_type or name substring) or types and samples a window_ms window (default 1000), returning each SensorEvent. stream_start registers one sensor with sampling, max_report_latency_ms and wake_up, returns an id, and window events land under device-captures with path and sha256. Two streams per agent; the same sensor held by another agent returns busy. Step and activity-recognition sensors need ACTIVITY_RECOGNITION."
        }
        "android_system_control" => {
            "System controls an app API does not expose directly. op is volume, ringer_mode, dnd, torch, vibrate, brightness, or screen_state. volume: get/set/adjust over a stream with flags. ringer_mode and dnd writes need ACCESS_NOTIFICATION_POLICY; brightness needs WRITE_SETTINGS; the result says permission_required instead of failing silently. torch shares the camera lock with photo and video. screen_state is read-only except keep_screen_on, which the bridge holds as a timed PARTIAL_WAKE_LOCK (default 600000 ms) so a remote mistake cannot drain the battery and lose the node."
        }
        "android_intent" => {
            "Explicit intents. op is launch, view, share, dial, sendto, chooser, or resolve. launch takes package_name or an explicit component. view opens a url or a work-dir path through a FileProvider grant. dial opens the dialer and never places the call. resolve lists candidate handlers without starting anything. Background activity launch may be blocked by Android 10+; when it is, the call returns pending_confirmation and posts a notification the user can tap, visible via status."
        }
        "android_location" => {
            "LocationManager. op is status, last, or track. status reports providers, coarse/fine permission and the location foreground-service state. last returns the cached fix per provider. track subscribes for duration_ms (default 60000, max 600000) with provider, min_interval_ms and min_distance_m, and returns every Location plus a GnssStatus satellite table when satellites are visible; out is inline or file. Fine accuracy needs ACCESS_FINE_LOCATION granted; without it only network passes are returned."
        }
        "android_speech" => {
            "Text-to-speech and speech-to-text. op is tts_status, tts_speak, tts_stop, stt_status or stt_recognize. tts_speak takes text, queue_mode (flush or add), voice, speech_rate, pitch, volume and locale; sync true waits for playback to finish. stt_recognize records for duration_ms (default 5000, max 60000) through the system recognizer and returns transcripts with confidence; it shares the microphone lock with audio record, so a busy result means another capture holds it. No audio is ever uploaded by this tool."
        }
        "android_notification" => {
            "Active notifications via NotificationListenerService. op is status, list or dismiss. status reports whether the listener is enabled and guides the user to the system settings page when it is not. list returns the posted notifications with package, title, text and actions. dismiss clears by key or by package. This tool never posts notifications: the remote user's channel is the chat, not the phone's shade."
        }
        "android_app_package" => {
            "App and package management. op is list, info, install, uninstall or status. list filters all, system, user, enabled or launchable and matches package or label; each entry carries version, enabled state, install source and signature digest. info adds permissions, sdk levels and splits. install takes source_path, an APK already in the work dir (download it with http_request first), opens a PackageInstaller session and answers pending_confirmation with a session_id at once: a human must tap the system dialog on the phone, then status polls the outcome. uninstall is the same state machine through ACTION_DELETE. status answers install and confirmation states without ever opening dialogs."
        }
        "android_message" => {
            "Direct SMS sending. op is status or send. status reports SEND_SMS grant and whether this app is the default sms app. send takes to (numbers) and body, splits long messages automatically and collects the sent and delivery receipts for status. Reading SMS is deliberately not offered: use android_use to observe the messaging app screen instead."
        }
        "android_contacts" => {
            "Contacts provider. op is query, get, add, update or delete. query filters by name, number or email substring and can scope to one account; entries carry display name, phones, emails, postal addresses, organizations and groups with their ids. get returns one contact with its raw contacts. add, update and delete take the structured ids and are audited by id and action, never by content."
        }
        "android_calendar" => {
            "Calendar provider. op is list_calendars, query, add, update or delete. list_calendars shows calendars with account, visibility, timezone and sync state. query takes calendar_id, from and to in epoch milliseconds and returns events with title, location, start and end, all_day, recurrence, attendees and reminders. add, update and delete pass the public Events columns through, including the attendees and reminders sub-tables."
        }
        _ => "Android device tool",
    }
}

fn schema(name: &str) -> Value {
    match name {
        "android_device_status" => json!({
            "type": "object",
            "properties": {
                "sections": {
                    "type": "array",
                    "description": "Subset of permissions, features, cameras, audio_devices, microphones, bluetooth, usb, bridge. Default: all.",
                    "items": { "type": "string" }
                },
                "output": { "type": "string", "enum": ["inline", "file"], "description": "inline returns JSON in the tool result when it fits. file writes the JSON under device-captures. Default: inline, spilling to a file past the result budget." }
            }
        }),
        "android_photo" => json!({
            "type": "object",
            "properties": {
                "camera_id": { "type": "string", "description": "CameraManager camera id. Default: the camera matching lens_facing." },
                "lens_facing": { "type": "string", "enum": ["back", "front", "external"], "description": "Used when camera_id is omitted. Default back." },
                "template": { "type": "string", "enum": ["still", "manual", "preview"], "description": "CameraDevice template. Default still (TEMPLATE_STILL_CAPTURE)." },
                "output_path": { "type": "string", "description": "JPEG path. Relative paths are under the agent work dir. Default: device-captures/<id>.jpg." },
                "output": { "type": "string", "enum": ["inline", "file"] },
                "warmup_frames": { "type": "integer", "description": "Repeating-request frames before the still capture so AE/AF can settle. Default: a few frames for auto focus, 0 for template=manual." },
                "jpeg_quality": { "type": "integer", "description": "JPEG_QUALITY 1-100. Default 95. Overridden by capture_request.JPEG_QUALITY." },
                "jpeg_orientation": { "type": "integer", "description": "JPEG_ORIENTATION in degrees. Default: derived from SENSOR_ORIENTATION and lens facing." },
                "location": { "type": "object", "description": "JPEG_GPS_LOCATION. Fields latitude, longitude, altitude (optional, meters).", "properties": { "latitude": { "type": "number" }, "longitude": { "type": "number" }, "altitude": { "type": "number" } } },
                "capture_request": {
                    "type": "object",
                    "description": "Map of public CaptureRequest.Key names to values. Applied after the convenience fields, so it wins on conflict. Unknown keys return invalid_argument. Keys the device API level lacks return unsupported_api. Groups: CONTROL_* (AE/AF/AWB mode and lock, exposure compensation, regions, precapture and AF trigger, target FPS, zoom, scene, effect, video stabilization, capture intent, ZSL, extended scene mode), SENSOR_* (sensitivity, exposure time, frame duration, test pattern), LENS_* (focus distance, aperture, focal length, filter density, optical stabilization), FLASH_MODE, SCALER_CROP_REGION, JPEG_*, NOISE_REDUCTION_MODE, EDGE_MODE, HOT_PIXEL_MODE, SHADING_MODE, TONEMAP_*, COLOR_CORRECTION_*, DISTORTION_CORRECTION_MODE, STATISTICS_FACE_DETECT_MODE and the related statistics mode switches. Regions are arrays of {x,y,width,height,weight}. Ranges are [min,max]. Rects are {left,top,right,bottom}.",
                    "additionalProperties": true
                }
            }
        }),
        "android_video_record" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["start", "stop", "status"], "description": "Omit op and pass duration_ms to record and return in one call. start begins a session; stop finalizes it." },
                "camera_id": { "type": "string" },
                "lens_facing": { "type": "string", "enum": ["back", "front", "external"] },
                "template": { "type": "string", "enum": ["record", "manual", "preview"], "description": "Default record (TEMPLATE_RECORD)." },
                "duration_ms": { "type": "integer", "description": "When set, one call records this long and returns." },
                "output_format": { "type": "string", "enum": ["mpeg_4", "webm", "three_gpp"], "description": "MediaRecorder.OutputFormat. Default mpeg_4." },
                "video_encoder": { "type": "string", "description": "MediaRecorder.VideoEncoder name: default, h263, h264, hevc, mpeg_4_sp, vp8, vp9, av1, dolby_vision. Default h264." },
                "audio_encoder": { "type": "string", "description": "MediaRecorder.AudioEncoder name: default, amr_nb, amr_wb, aac, he_aac, aac_eld, vorbis, opus. Default aac." },
                "camcorder_profile": { "type": "string", "description": "CamcorderProfile quality name, including time-lapse and high-speed names (QUALITY_720P, QUALITY_1080P, QUALITY_2160P, QUALITY_HIGH, QUALITY_LOW, QUALITY_TIME_LAPSE_1080P, QUALITY_HIGH_SPEED_HIGH, ...). Explicit fields below override the profile." },
                "video_size": { "type": "object", "properties": { "width": { "type": "integer" }, "height": { "type": "integer" } } },
                "video_bit_rate": { "type": "integer" },
                "video_frame_rate": { "type": "integer" },
                "capture_rate": { "type": "number", "description": "MediaRecorder.setCaptureRate. Used for time-lapse." },
                "orientation_hint": { "type": "integer" },
                "audio_enabled": { "type": "boolean", "description": "Default true. Requires RECORD_AUDIO when true." },
                "audio_source": { "type": "string", "description": "MediaRecorder.AudioSource: default, mic, camcorder, voice_recognition, voice_communication, unprocessed, voice_performance, voice_uplink, voice_downlink, voice_call. Default camcorder." },
                "audio_sample_rate": { "type": "integer" },
                "audio_bit_rate": { "type": "integer" },
                "audio_channels": { "type": "integer" },
                "output_path": { "type": "string" },
                "max_duration_ms": { "type": "integer", "description": "setMaxDuration. Default 600000. 0 means no limit." },
                "max_file_size_bytes": { "type": "integer", "description": "setMaxFileSize. 0 means no limit." },
                "location": { "type": "object", "properties": { "latitude": { "type": "number" }, "longitude": { "type": "number" }, "altitude": { "type": "number" } } },
                "preferred_device_id": { "type": "integer", "description": "AudioDeviceInfo id. setPreferredDevice, API 28+." },
                "privacy_sensitive": { "type": "boolean", "description": "setPrivacySensitive, API 30+." },
                "capture_request": { "type": "object", "description": "Same CaptureRequest map as android_photo, on TEMPLATE_RECORD.", "additionalProperties": true },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_audio_record" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["start", "stop", "status"] },
                "duration_ms": { "type": "integer", "description": "When set, record this long in one call." },
                "container": { "type": "string", "enum": ["aac_m4a", "amr_nb", "amr_wb", "opus", "wav", "raw_pcm"], "description": "aac_m4a, amr_*, opus use MediaRecorder. wav and raw_pcm use AudioRecord. Default aac_m4a. opus requires API 29." },
                "audio_source": { "type": "string", "description": "default, mic, camcorder, voice_recognition, voice_communication, unprocessed, voice_performance (API 29), voice_uplink, voice_downlink, voice_call. Default mic." },
                "sample_rate": { "type": "integer", "description": "Hz. Default 44100 for PCM, encoder default for compressed." },
                "encoding": { "type": "string", "enum": ["pcm_8bit", "pcm_16bit", "pcm_float", "pcm_24bit", "pcm_32bit"], "description": "PCM encoding. pcm_24bit and pcm_32bit require API 31. Default pcm_16bit." },
                "channel_mask": { "description": "Integer AudioFormat channel mask, or \"mono\" / \"stereo\". Default mono." },
                "channel_index_mask": { "type": "integer", "description": "AudioFormat channel index mask." },
                "buffer_size_bytes": { "type": "integer" },
                "bit_rate": { "type": "integer", "description": "Compressed bit rate." },
                "max_duration_ms": { "type": "integer", "description": "Default 600000 for an open-ended start. 0 means no limit." },
                "max_file_size_bytes": { "type": "integer" },
                "preferred_device_id": { "type": "integer" },
                "privacy_sensitive": { "type": "boolean", "description": "API 30+." },
                "audio_session_id": { "type": "integer", "description": "Not accepted. AudioRecord.Builder has no public setSessionId. The assigned id is returned on the result." },
                "effects": {
                    "type": "object",
                    "description": "Enable AcousticEchoCanceler, NoiseSuppressor, AutomaticGainControl when the device offers them. PCM only; the result reports which ones actually enabled.",
                    "properties": {
                        "aec": { "type": "boolean" },
                        "ns": { "type": "boolean" },
                        "agc": { "type": "boolean" }
                    }
                },
                "output_path": { "type": "string" },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_audio_play" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["play_and_wait", "start", "pause", "resume", "stop", "seek", "status"], "description": "Default play_and_wait. loop=true is rejected for play_and_wait." },
                "path": { "type": "string", "description": "File inside the agent work directory." },
                "audio_attributes": {
                    "type": "object",
                    "description": "AudioAttributes. usage: media, game, voice_communication, alarm, notification, assistance, assistant, notification_ringtone, notification_event, unknown. content_type: music, speech, movie, sonification, unknown. flags: array of audibility_enforced, hw_av_sync, low_latency. capture_policy: all, none, system (API 29).",
                    "properties": {
                        "usage": { "type": "string" },
                        "content_type": { "type": "string" },
                        "flags": { "type": "array", "items": { "type": "string" } },
                        "capture_policy": { "type": "string" }
                    }
                },
                "stream_type": { "type": "string", "description": "Legacy setAudioStreamType: music, voice_call, ring, alarm, notification, system, dtmf, accessibility. Ignored when audio_attributes is set." },
                "volume": { "type": "number", "description": "0 to 1, both channels." },
                "left_volume": { "type": "number" },
                "right_volume": { "type": "number" },
                "loop": { "type": "boolean" },
                "seek_ms": { "type": "integer" },
                "seek_mode": { "type": "string", "enum": ["previous_sync", "next_sync", "closest_sync", "closest"], "description": "MediaPlayer.seekTo mode. Default closest." },
                "playback_speed": { "type": "number", "description": "PlaybackParams speed. Default 1." },
                "pitch": { "type": "number", "description": "PlaybackParams pitch. Default 1." },
                "audio_fallback_mode": { "type": "string", "enum": ["default", "mute", "fail"], "description": "PlaybackParams audio fallback mode." },
                "preferred_device_id": { "type": "integer", "description": "Output AudioDeviceInfo id. API 28+." },
                "audio_session_id": { "type": "integer" },
                "aux_effect_id": { "type": "integer", "description": "attachAuxEffect id." },
                "aux_effect_send_level": { "type": "number", "description": "setAuxEffectSendLevel." }
            },
            "required": ["path"]
        }),
        "android_ble_scan" => json!({
            "type": "object",
            "properties": {
                "duration_ms": { "type": "integer", "description": "Default 10000." },
                "include_raw": { "type": "boolean", "description": "Include ScanRecord bytes as hex. Default true." },
                "output": { "type": "string", "enum": ["inline", "file"] },
                "settings": {
                    "type": "object",
                    "description": "ScanSettings.Builder. scan_mode: low_power, balanced, low_latency, opportunistic. callback_type: all_matches, first_match, match_lost. match_mode: aggressive, sticky. match_num: one, few, max. report_delay_ms, phy (le_1m, le_coded, all_supported), legacy (boolean).",
                    "additionalProperties": true
                },
                "filters": {
                    "type": "array",
                    "description": "ScanFilter.Builder list. Filters are OR. Each item may set device_name, device_address, service_uuid, service_uuid_mask, service_data_uuid, service_data (hex), service_data_mask (hex), manufacturer_id, manufacturer_data (hex), manufacturer_data_mask (hex), solicitation_uuid, solicitation_uuid_mask, advertising_data_type (API 33), advertising_data (hex), advertising_data_mask (hex).",
                    "items": { "type": "object", "additionalProperties": true }
                }
            }
        }),
        "android_ble_gatt" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "description": "connect, disconnect, close, discover_services, list, request_mtu, request_connection_priority, set_preferred_phy, read_phy, read_rssi, read, write, read_descriptor, write_descriptor, subscribe, unsubscribe, create_bond, fetch_uuids, get_bond_state, status." },
                "address": { "type": "string", "description": "Bluetooth MAC address." },
                "auto_connect": { "type": "boolean", "description": "connectGatt autoConnect. Default false." },
                "transport": { "type": "string", "enum": ["auto", "br_edr", "le"], "description": "connectGatt transport. Default auto. create_bond only accepts auto; createBond(int) is not a public method." },
                "phy_mask": { "type": "integer", "description": "PHY bitmask for connect: 1 le_1m, 2 le_2m, 4 le_coded. Default PHY_LE_1M_MASK." },
                "phy_options": { "type": "integer", "description": "connectGatt has no public phy options argument. A non-zero value returns unsupported_api. Use set_preferred_phy." },
                "timeout_ms": { "type": "integer", "description": "How long to wait for the GATT callback. Default 10000." },
                "service_uuid": { "type": "string" },
                "service_instance_id": { "type": "integer" },
                "characteristic_uuid": { "type": "string" },
                "characteristic_instance_id": { "type": "integer" },
                "descriptor_uuid": { "type": "string" },
                "value_hex": { "type": "string", "description": "Bytes to write. Length is limited by the negotiated ATT MTU, not by this tool." },
                "write_type": { "type": "string", "enum": ["default", "no_response", "signed"], "description": "BluetoothGattCharacteristic write type. Default default." },
                "mtu": { "type": "integer", "description": "requestMtu value." },
                "priority": { "type": "string", "enum": ["balanced", "high", "low_power"], "description": "requestConnectionPriority." },
                "tx_phy": { "type": "integer" },
                "rx_phy": { "type": "integer" },
                "notification": { "type": "string", "enum": ["notify", "indicate"], "description": "Which CCCD value subscribe writes. Default notify." },
                "subscribe_wait_ms": { "type": "integer", "description": "How long subscribe collects notifications before returning. Further notifications are buffered for op=status." }
            },
            "required": ["op", "address"]
        }),
        "android_usb_hid" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "description": "list, open, close, claim, release, set_configuration, set_interface, control_transfer, transfer, get_raw_descriptors." },
                "device_id": { "type": "integer", "description": "UsbDevice.getDeviceId." },
                "device_name": { "type": "string", "description": "UsbDevice.getDeviceName, for example /dev/bus/usb/001/002." },
                "vendor_id": { "type": "integer" },
                "product_id": { "type": "integer" },
                "serial": { "type": "string" },
                "interface_id": { "type": "integer" },
                "alternate_setting": { "type": "integer" },
                "force_claim": { "type": "boolean", "description": "UsbDeviceConnection.claimInterface force. Default true." },
                "idle_timeout_ms": { "type": "integer", "description": "Release the interface after this idle time. Default 60000. 0 holds until close." },
                "configuration_id": { "type": "integer" },
                "request_type": { "type": "integer", "description": "controlTransfer requestType." },
                "request": { "type": "integer", "description": "controlTransfer request. HID GET_REPORT is 0x01, SET_REPORT is 0x09, SET_IDLE is 0x0A, SET_PROTOCOL is 0x0B." },
                "value": { "type": "integer", "description": "controlTransfer value. For HID reports this is (reportType << 8) | reportId." },
                "index": { "type": "integer", "description": "controlTransfer index. Usually the interface number." },
                "data_hex": { "type": "string", "description": "OUT payload. Empty for IN transfers." },
                "length": { "type": "integer", "description": "Transfer length in bytes. Required for IN when data_hex is empty. USB wLength is 16-bit; larger bulk reads are allowed up to 1MB." },
                "timeout_ms": { "type": "integer", "description": "Transfer timeout. Default 1000." },
                "endpoint_address": { "type": "integer", "description": "UsbEndpoint address, direction included." },
                "endpoint_number": { "type": "integer" },
                "direction": { "type": "string", "enum": ["in", "out"], "description": "Used with endpoint_number when endpoint_address is omitted." },
                "output": { "type": "string", "enum": ["inline", "file"], "description": "Where to put raw descriptors and transfer bytes." }
            },
            "required": ["op"]
        }),
        "android_use" => json!({
            "type": "object",
            "properties": {
                "op": {
                    "type": "string",
                    "enum": ["status", "screenshot", "snapshot", "tap", "long_press", "swipe", "drag", "gesture", "type", "node", "global", "record_start", "record_stop", "record_status"],
                    "description": "status: accessibility and displays, no prompt. screenshot: JPEG of the display. snapshot: accessibility window tree. tap/long_press/swipe/drag/gesture: dispatchGesture. type: ACTION_SET_TEXT on the focused editable node or selector. node: AccessibilityNodeInfo.performAction. global: AccessibilityService.performGlobalAction. record_start/record_stop/record_status: MediaProjection screen recording to an MP4 under the work dir. Default status."
                },
                "x": { "type": "number", "description": "Screen X in pixels, or 0-1 when normalized is true." },
                "y": { "type": "number", "description": "Screen Y in pixels, or 0-1 when normalized is true." },
                "x2": { "type": "number", "description": "Swipe/drag end X." },
                "y2": { "type": "number", "description": "Swipe/drag end Y." },
                "normalized": { "type": "boolean", "description": "When true, x/y/x2/y2 and gesture points are fractions of the display size. Default false (pixels)." },
                "duration_ms": { "type": "integer", "description": "Stroke duration. tap default 50, long_press default 700, swipe/drag default 300." },
                "strokes": {
                    "type": "array",
                    "description": "Custom GestureDescription strokes. At most GestureDescription.getMaxStrokeCount(). Each item: points [{x,y}], start_ms, duration_ms.",
                    "items": { "type": "object" }
                },
                "text": { "type": "string", "description": "For type and node action=set_text. This is the string to write, not a selector." },
                "action": { "type": "string", "description": "node: click, long_click, focus, clear_focus, select, copy, cut, paste, clear, set_text, scroll_forward, scroll_backward, expand, collapse, dismiss, ime_enter (API 30). global: back, home, recents, notifications, quick_settings, power_dialog, split_screen, lock_screen, take_screenshot, dismiss_notification_shade." },
                "selector": {
                    "type": "object",
                    "description": "Find a node. Fields: view_id, class_name, text, text_contains, content_description, clickable, editable, focused, scrollable, index (nth match, default 0).",
                    "additionalProperties": true
                },
                "view_id": { "type": "string", "description": "Shorthand for selector.view_id (resource-name, e.g. com.foo:id/bar)." },
                "display_id": { "type": "integer", "description": "DisplayManager display id. Default DEFAULT_DISPLAY (0)." },
                "include_screenshot": { "type": "boolean", "description": "After tap/swipe/type/node/global, capture a JPEG so the model sees the new screen. Default true." },
                "include_tree": { "type": "boolean", "description": "Attach the accessibility tree to a screenshot. snapshot always includes the tree. Default false." },
                "max_nodes": { "type": "integer", "description": "Tree walk cap. Default 200, max 2000." },
                "max_depth": { "type": "integer", "description": "Tree depth cap. Default 24." },
                "max_edge": { "type": "integer", "description": "Downscale JPEG so the long edge is at most this many pixels. Default 1280. 0 keeps the native size." },
                "jpeg_quality": { "type": "integer", "description": "JPEG quality 1-100. Default 80." },
                "output_path": { "type": "string", "description": "JPEG path under the agent work dir. Default device-captures/<id>.jpg." },
                "wait_ms": { "type": "integer", "description": "Sleep after an action before the follow-up screenshot. Default 250, max 5000." },
                "video_size": { "type": "array", "items": { "type": "integer" }, "description": "record_start only: [width, height]. Default the display scaled so the long edge is at most 1280." },
                "frame_rate": { "type": "integer", "description": "record_start only. Default 15." },
                "bit_rate": { "type": "integer", "description": "record_start only: video bits per second. Default 6000000." },
                "max_duration_ms": { "type": "integer", "description": "record_start only: auto-stop at the deadline. Default 300000, hard cap 600000." },
                "audio": { "type": "boolean", "description": "record_start only: capture projection audio. Default false; when it yields nothing the result carries audio_unavailable." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_clipboard" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["read", "write", "clear"], "description": "Default read." },
                "text": { "type": "string", "description": "write: ClipData.newPlainText." },
                "html": { "type": "object", "properties": { "html": { "type": "string" }, "text": { "type": "string", "description": "Fallback plain text." } }, "description": "write: ClipData.newHtmlText." },
                "uri": { "type": "object", "properties": { "uri": { "type": "string" }, "mime_type": { "type": "string" } }, "description": "write: ClipData.newUri." },
                "intent": { "type": "object", "description": "write: ClipData.newIntent." },
                "label": { "type": "string", "description": "write only. Default acowork." },
                "description": { "type": "object", "additionalProperties": { "type": ["string", "integer", "boolean"] }, "description": "write only: ClipDescription extras passed through." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_sensor" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["list", "read", "stream_start", "stream_stop", "stream_status"], "description": "Default list." },
                "sensor": { "type": "string", "description": "read and stream_start: string_type from list, or a name substring." },
                "types": { "type": "array", "items": { "type": "string" }, "description": "read only: sample several sensors in one window." },
                "window_ms": { "type": "integer", "description": "read: sampling window. Default 1000, max 30000." },
                "sampling": { "type": "string", "enum": ["normal", "ui", "game", "fastest"], "description": "stream_start: SENSOR_DELAY_*. Default normal." },
                "max_report_latency_ms": { "type": "integer", "description": "stream_start: reported batching latency. Default 0." },
                "wake_up": { "type": "boolean", "description": "stream_start: prefer the wake-up variant of the sensor. Default false." },
                "id": { "type": "string", "description": "stream_stop and stream_status: the id returned by stream_start." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_system_control" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["volume", "ringer_mode", "dnd", "torch", "vibrate", "brightness", "screen_state"] },
                "mode": { "type": "string", "enum": ["get", "set", "adjust"], "description": "volume only. Default get." },
                "stream": { "type": "string", "enum": ["music", "ring", "alarm", "notification", "call", "system"], "description": "volume only. Default music." },
                "level": { "type": "integer", "description": "volume set: absolute index, clamped to the stream range." },
                "adjust": { "type": "string", "enum": ["raise", "lower", "same"], "description": "volume adjust." },
                "flags": { "type": "array", "items": { "type": "string", "enum": ["show_ui", "allow_ringer_affect_speaker", "play_sound"] }, "description": "volume: AudioManager flag names." },
                "ringer": { "type": "string", "enum": ["normal", "vibrate", "silent"], "description": "ringer_mode: absent reads, present writes (needs ACCESS_NOTIFICATION_POLICY)." },
                "filter": { "type": "string", "enum": ["all", "priority", "alarms", "none"], "description": "dnd: absent reads, present writes (needs ACCESS_NOTIFICATION_POLICY)." },
                "camera_id": { "type": "string", "description": "torch: CameraManager id. Default the first back-facing camera." },
                "on": { "type": "boolean", "description": "torch." },
                "effect": { "type": "string", "enum": ["tick", "click", "double_click", "heavy_click", "light_click", "splash", "vibrate"], "description": "vibrate: one-shot VibrationEffect (API 29+)." },
                "pattern": { "type": "object", "properties": { "timings_ms": { "type": "array", "items": { "type": "integer" } }, "repeat": { "type": "integer", "description": "-1 for no repeat." } }, "description": "vibrate: waveform pattern." },
                "duration_ms": { "type": "integer", "description": "vibrate: simple duration when effect and pattern are absent." },
                "attributes": { "type": "object", "properties": { "usage": { "type": "string" }, "content_type": { "type": "string" } }, "description": "vibrate: VibrationAttributes on API 31+, AudioAttributes below." },
                "value": { "type": "integer", "description": "brightness set: SCREEN_BRIGHTNESS in the system range 1-255 (needs WRITE_SETTINGS)." },
                "brightness_mode": { "type": "string", "enum": ["auto", "manual"], "description": "brightness: SCREEN_BRIGHTNESS_MODE." },
                "keep_screen_on": { "type": "boolean", "description": "screen_state: absent reads, present writes the bridge-held timed PARTIAL_WAKE_LOCK." },
                "keep_screen_on_timeout_ms": { "type": "integer", "description": "screen_state: auto-release the wake lock. Default 600000." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_intent" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["launch", "view", "share", "dial", "sendto", "chooser", "resolve"], "description": "Default launch." },
                "package_name": { "type": "string", "description": "launch: resolves the LAUNCHER intent; view/share: restricts the handler." },
                "component": { "type": "string", "description": "launch: explicit package/activity, like com.acme/.Main." },
                "url": { "type": "string", "description": "view: http/https or a deep link." },
                "path": { "type": "string", "description": "view and share: a file under the agent work dir, converted to content:// through the FileProvider." },
                "mime": { "type": "string", "description": "view and share: explicit MIME type." },
                "text": { "type": "string", "description": "share: EXTRA_TEXT; sendto: message body." },
                "subject": { "type": "string", "description": "share: EXTRA_SUBJECT; sendto: subject." },
                "title": { "type": "string", "description": "share: EXTRA_TITLE; chooser: chooser title." },
                "phone_number": { "type": "string", "description": "dial: opens the dialer, never places the call." },
                "uri": { "type": "string", "description": "sendto: mailto: or smsto: URI." },
                "intent": { "type": "object", "description": "chooser: the wrapped intent, same action/data_uri/type/mime/extras fields." },
                "action": { "type": "string", "description": "explicit Intent action for launch/view when no shorthand applies." },
                "categories": { "type": "array", "items": { "type": "string" } },
                "flags": { "type": "array", "items": { "type": "string" }, "description": "public Intent flag names: FLAG_ACTIVITY_NEW_TASK, FLAG_ACTIVITY_CLEAR_TOP, FLAG_GRANT_READ_URI_PERMISSION..." },
                "extras": { "type": "object", "additionalProperties": { "type": ["string", "integer", "number", "boolean"] }, "description": "putExtra per key; the value type is inferred." },
                "request_code": { "type": "integer", "description": "startActivityForResult semantics; the bridge collects the result, visible in the next status." },
                "limit": { "type": "integer", "description": "resolve only: candidate cap. Default 20." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_location" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["status", "last", "track"], "description": "Default status." },
                "provider": { "type": "string", "enum": ["gps", "network", "fused"], "description": "track: default gps with network fallback reported in the result. last: all providers when omitted." },
                "min_interval_ms": { "type": "integer", "description": "track: request minimum. Default 1000." },
                "min_distance_m": { "type": "number", "description": "track: request minimum. Default 0." },
                "duration_ms": { "type": "integer", "description": "track: sampling window. Default 60000, max 600000." },
                "out": { "type": "string", "enum": ["inline", "file"], "description": "track: file writes the samples under device-captures with path and sha256." }
            }
        }),
        "android_speech" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["tts_status", "tts_speak", "tts_stop", "stt_status", "stt_recognize"], "description": "Default tts_status." },
                "text": { "type": "string", "description": "tts_speak: what to say." },
                "queue_mode": { "type": "string", "enum": ["flush", "add"], "description": "tts_speak: QUEUE_FLUSH or QUEUE_ADD. Default flush." },
                "utterance_id": { "type": "string", "description": "tts_speak: caller-chosen id, echoed in status and stop." },
                "language": { "type": "string", "description": "BCP-47-ish parts for both engines: language, plus country and variant." },
                "country": { "type": "string" },
                "variant": { "type": "string" },
                "voice": { "type": "string", "description": "tts_speak: a voice name from tts_status." },
                "speech_rate": { "type": "number", "description": "tts_speak: 1.0 normal." },
                "pitch": { "type": "number", "description": "tts_speak: 1.0 normal." },
                "volume": { "type": "number", "description": "tts_speak: 0.0 to 1.0." },
                "sync": { "type": "boolean", "description": "tts_speak: wait until playback finishes (max 60s) instead of returning at once. Default false." },
                "duration_ms": { "type": "integer", "description": "stt_recognize: recording window. Default 5000, max 60000." },
                "free_form": { "type": "boolean", "description": "stt_recognize: unrestricted speech instead of a phrase list. Default true." },
                "max_results": { "type": "integer", "description": "stt_recognize: transcript candidates. Default 3." },
                "audio_source": { "type": "string", "description": "stt_recognize: mic source override passed to the recognizer." }
            }
        }),
        "android_notification" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["status", "list", "dismiss"], "description": "Default status. Never posts." },
                "keys": { "type": "array", "items": { "type": "string" }, "description": "dismiss: StatusBarNotification keys from list." },
                "packages": { "type": "array", "items": { "type": "string" }, "description": "dismiss: clear every notification from these packages. list: filter." },
                "include_ongoing": { "type": "boolean", "description": "list: include ongoing notifications. Default true." },
                "limit": { "type": "integer", "description": "list: cap. Default 50." }
            }
        }),
        "android_app_package" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["list", "info", "install", "uninstall", "status"], "description": "Default list." },
                "filter": { "type": "string", "enum": ["all", "system", "user", "enabled", "launchable"], "description": "list: default user." },
                "query": { "type": "string", "description": "list: substring over package name and label." },
                "package_name": { "type": "string", "description": "info, uninstall and status." },
                "source_path": { "type": "string", "description": "install: APK path inside the work dir." },
                "session_id": { "type": "integer", "description": "status: the id install returned." },
                "flags": { "type": "array", "items": { "type": "string", "enum": ["allow_downgrade", "allow_test", "auto_delete_displayed_data", "all_users"] }, "description": "install: session flags." },
                "limit": { "type": "integer", "description": "list: cap. Default 100." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_message" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["status", "send"], "description": "Default status." },
                "to": { "type": "array", "items": { "type": "string" }, "description": "send: destination numbers." },
                "body": { "type": "string", "description": "send: message text; split automatically." },
                "message_id": { "type": "string", "description": "status: a send回执 id; all recent when omitted." }
            }
        }),
        "android_contacts" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["query", "get", "add", "update", "delete"], "description": "Default query." },
                "filter": { "type": "string", "description": "query: substring over name, number or email." },
                "account_name": { "type": "string" },
                "account_type": { "type": "string" },
                "contact_id": { "type": "string", "description": "get, update and delete." },
                "raw_contact_id": { "type": "string", "description": "add and update target one raw contact." },
                "display_name": { "type": "string", "description": "add and update." },
                "phones": { "type": "array", "items": { "type": "object" }, "description": "add and update: objects with type, label and number." },
                "emails": { "type": "array", "items": { "type": "object" } },
                "postals": { "type": "array", "items": { "type": "object" } },
                "organizations": { "type": "array", "items": { "type": "object" } },
                "limit": { "type": "integer", "description": "query: cap. Default 50." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        "android_calendar" => json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["list_calendars", "query", "add", "update", "delete"], "description": "Default list_calendars." },
                "calendar_id": { "type": "string", "description": "query and add." },
                "event_id": { "type": "string", "description": "update and delete." },
                "from": { "type": "integer", "description": "query: epoch ms window start." },
                "to": { "type": "integer", "description": "query: epoch ms window end." },
                "title": { "type": "string", "description": "add and update." },
                "description": { "type": "string" },
                "location": { "type": "string" },
                "start_ms": { "type": "integer", "description": "add and update: epoch ms." },
                "end_ms": { "type": "integer" },
                "all_day": { "type": "boolean" },
                "rrule": { "type": "string", "description": "recurrence rule, iCalendar FREQ syntax." },
                "attendees": { "type": "array", "items": { "type": "object" }, "description": "add and update: attendee sub-table." },
                "reminders": { "type": "array", "items": { "type": "object" }, "description": "add and update: minutes before, method." },
                "limit": { "type": "integer", "description": "query: cap. Default 50." },
                "output": { "type": "string", "enum": ["inline", "file"] }
            }
        }),
        _ => json!({"type": "object"}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_registered_tool_carries_a_real_schema() {
        let built = tools();
        assert_eq!(built.len(), device::TOOL_NAMES.len());
        for tool in built {
            let spec = tool.spec();
            assert!(device::TOOL_NAMES.contains(&spec.name.as_str()));
            assert!(spec.description.len() > 40);
            assert_eq!(spec.input_schema["type"], "object");
            assert!(
                spec.input_schema["properties"]
                    .as_object()
                    .is_some_and(|p| !p.is_empty()),
                "{} has an empty schema (description/schema match arm missing)",
                spec.name
            );
        }
    }

    #[test]
    fn missing_bridge_is_an_error_result_not_a_panic() {
        // Safety: tests in this process may run in parallel. Only assert the
        // error shape when the variable is unset, which is the CI default.
        if device::bridge_active() {
            return;
        }
        let result = invoke(
            "android_device_status",
            json!({}),
            "/tmp/work".into(),
            "s".into(),
        );
        assert!(!result.ok);
        let err = result.error.unwrap_or_default();
        assert!(err.contains("bridge_unavailable"), "{err}");
    }
}
