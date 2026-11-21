package com.acowork.androidhost

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.os.Build
import android.os.PowerManager
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicReference

/**
 * System controls an app API does not expose directly (design 3.8).
 * Writes that need special access answer permission_required instead of
 * failing silently; keep_screen_on is a bridge-held timed wake lock so a
 * remote mistake cannot drain the battery and lose the node.
 */
object SystemControlHandler {
    private val wakeLock = AtomicReference<PowerManager.WakeLock?>(null)
    private var wakeLockUntilMs = 0L

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { throw IllegalArgumentException("op is required") }
        val data = when (op) {
            "volume" -> volume(context, args)
            "ringer_mode" -> ringerMode(context, args)
            "dnd" -> dnd(context, args)
            "torch" -> torch(context, args, agent)
            "vibrate" -> vibrate(context, args)
            "brightness" -> brightness(context, args)
            "screen_state" -> screenState(context, args)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("system_control $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun streamOf(am: AudioManager, name: String?): Int = when (name ?: "music") {
        "music" -> AudioManager.STREAM_MUSIC
        "ring" -> AudioManager.STREAM_RING
        "alarm" -> AudioManager.STREAM_ALARM
        "notification" -> AudioManager.STREAM_NOTIFICATION
        "call" -> AudioManager.STREAM_VOICE_CALL
        "system" -> AudioManager.STREAM_SYSTEM
        else -> throw IllegalArgumentException("unknown stream $name")
    }

    private fun volume(context: Context, args: JSONObject): JSONObject {
        val am = context.getSystemService(AudioManager::class.java)
        val stream = streamOf(am, args.optString("stream").ifBlank { null })
        val mode = args.optString("mode").ifBlank { "get" }
        val flags = flagsOf(args)
        when (mode) {
            "set" -> {
                val level = args.optInt("level", -1)
                if (level < 0) throw IllegalArgumentException("volume set needs level")
                am.setStreamVolume(stream, level.coerceIn(am.getStreamMinVolume(stream), am.getStreamMaxVolume(stream)), flags)
            }
            "adjust" -> {
                val adjust = when (args.optString("adjust")) {
                    "raise" -> AudioManager.ADJUST_RAISE
                    "lower" -> AudioManager.ADJUST_LOWER
                    "same" -> AudioManager.ADJUST_SAME
                    "" -> AudioManager.ADJUST_SAME
                    else -> throw IllegalArgumentException("unknown adjust ${args.optString("adjust")}")
                }
                am.adjustStreamVolume(stream, adjust, flags)
            }
            "get" -> Unit
            else -> throw IllegalArgumentException("unknown mode $mode")
        }
        return JSONObject()
            .put("stream", args.optString("stream").ifBlank { "music" })
            .put("volume", am.getStreamVolume(stream))
            .put("min_volume", am.getStreamMinVolume(stream))
            .put("max_volume", am.getStreamMaxVolume(stream))
            .put("is_mute", am.getStreamVolume(stream) == 0)
            .put("ringer_mode", ringerModeName(am.ringerMode))
    }

    private fun flagsOf(args: JSONObject): Int {
        var flags = 0
        val arr = args.optJSONArray("flags") ?: return 0
        for (i in 0 until arr.length()) {
            flags = flags or when (arr.getString(i)) {
                "show_ui" -> AudioManager.FLAG_SHOW_UI
                "allow_ringer_affect_speaker" -> AudioManager.FLAG_ALLOW_RINGER_MODES
                "play_sound" -> AudioManager.FLAG_PLAY_SOUND
                else -> throw IllegalArgumentException("unknown flag ${arr.getString(i)}")
            }
        }
        return flags
    }

    private fun ringerModeName(mode: Int): String = when (mode) {
        AudioManager.RINGER_MODE_NORMAL -> "normal"
        AudioManager.RINGER_MODE_VIBRATE -> "vibrate"
        AudioManager.RINGER_MODE_SILENT -> "silent"
        else -> "unknown_$mode"
    }

    private fun policyAccess(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= 23) {
            context.getSystemService(android.app.NotificationManager::class.java).isNotificationPolicyAccessGranted
        } else {
            true
        }

    private fun ringerMode(context: Context, args: JSONObject): JSONObject {
        val am = context.getSystemService(AudioManager::class.java)
        val write = args.optString("ringer")
        if (write.isNotBlank()) {
            if (Build.VERSION.SDK_INT >= 23 && !policyAccess(context)) {
                return DevicePermissions.requiredSpecial(context, "dnd_policy", "Do Not Disturb access for ACoworkNode")
            }
            am.ringerMode = when (write) {
                "normal" -> AudioManager.RINGER_MODE_NORMAL
                "vibrate" -> AudioManager.RINGER_MODE_VIBRATE
                "silent" -> AudioManager.RINGER_MODE_SILENT
                else -> throw IllegalArgumentException("unknown ringer $write")
            }
        }
        return JSONObject().put("ringer_mode", ringerModeName(am.ringerMode)).put("wrote", write.isNotBlank())
    }

    private fun dnd(context: Context, args: JSONObject): JSONObject {
        if (Build.VERSION.SDK_INT < 23) throw UnsupportedOperationException("unsupported_api: DND interruption filters need API 23")
        val nm = context.getSystemService(android.app.NotificationManager::class.java)
        val write = args.optString("filter")
        if (write.isNotBlank() && !nm.isNotificationPolicyAccessGranted) {
            return DevicePermissions.requiredSpecial(context, "dnd_policy", "Do Not Disturb access for ACoworkNode")
        }
        if (write.isNotBlank()) {
            val v = when (write) {
                "all" -> android.app.NotificationManager.INTERRUPTION_FILTER_ALL
                "priority" -> android.app.NotificationManager.INTERRUPTION_FILTER_PRIORITY
                "alarms" -> android.app.NotificationManager.INTERRUPTION_FILTER_ALARMS
                "none" -> android.app.NotificationManager.INTERRUPTION_FILTER_NONE
                else -> throw IllegalArgumentException("unknown filter $write")
            }
            // The public setter is final in the platform jar but the service
            // enforces caller identity; a third-party caller can get a
            // SecurityException despite holding policy access. Report it as
            // refused instead of letting the bridge answer "failed".
            try {
                nm.setInterruptionFilter(v)
            } catch (t: SecurityException) {
                return DeviceJson.err(
                    "refused",
                    "setInterruptionFilter is reserved for the default dialer, clock and similar roles on this device; policy access alone is not enough",
                )
            }
        }
        val o = JSONObject()
            .put("interruption_filter", when (nm.currentInterruptionFilter) {
                android.app.NotificationManager.INTERRUPTION_FILTER_ALL -> "all"
                android.app.NotificationManager.INTERRUPTION_FILTER_PRIORITY -> "priority"
                android.app.NotificationManager.INTERRUPTION_FILTER_ALARMS -> "alarms"
                android.app.NotificationManager.INTERRUPTION_FILTER_NONE -> "none"
                android.app.NotificationManager.INTERRUPTION_FILTER_UNKNOWN -> "unknown"
                else -> "unknown_${nm.currentInterruptionFilter}"
            })
            .put("policy_access_granted", nm.isNotificationPolicyAccessGranted)
            .put("wrote", write.isNotBlank())
        return o
    }

    private fun torch(context: Context, args: JSONObject, agent: String): JSONObject {
        val cm = context.getSystemService(CameraManager::class.java)
        val id = args.optString("camera_id").ifBlank {
            cm.cameraIdList.firstOrNull { cid ->
                runCatching {
                    cm.getCameraCharacteristics(cid)
                        .get(android.hardware.camera2.CameraCharacteristics.LENS_FACING) ==
                        android.hardware.camera2.CameraCharacteristics.LENS_FACING_BACK
                }.getOrDefault(false)
            } ?: throw IllegalArgumentException("no back-facing camera; pass camera_id")
        }
        val on = args.optBoolean("on")
        // The torch steals the camera from an open capture session; the bridge
        // lock makes the collision explicit instead of a Camera2 exception.
        if (!DeviceBridge.tryAcquireCamera(agent)) {
            throw DeviceBusyException(DeviceBridge.busyMessage("camera", DeviceBridge.cameraHolder()))
        }
        try {
            cm.setTorchMode(id, on)
        } finally {
            DeviceBridge.releaseCamera()
        }
        return JSONObject().put("camera_id", id).put("torch", on)
    }

    private fun vibratorOf(context: Context): Vibrator =
        if (Build.VERSION.SDK_INT >= 31) {
            context.getSystemService(VibratorManager::class.java).defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Vibrator::class.java)
        }

    private fun vibrate(context: Context, args: JSONObject): JSONObject {
        val vibrator = vibratorOf(context)
        if (!vibrator.hasVibrator()) {
            return JSONObject().put("vibrated", false).put("reason", "device has no vibrator")
        }
        val effect = args.optString("effect")
        val pattern = args.optJSONObject("pattern")
        val duration = args.optInt("duration_ms", -1)
        val o = JSONObject()
        when {
            effect.isNotBlank() -> {
                if (Build.VERSION.SDK_INT < 29) throw UnsupportedOperationException("unsupported_api: one-shot vibration effects need API 29")
                val id = when (effect) {
                    "tick" -> VibrationEffect.EFFECT_TICK
                    "click" -> VibrationEffect.EFFECT_CLICK
                    "double_click" -> VibrationEffect.EFFECT_DOUBLE_CLICK
                    "heavy_click" -> VibrationEffect.EFFECT_HEAVY_CLICK
                    "splash" -> {
                        // EFFECT_SPLASH / EFFECT_LIGHT_CLICK / EFFECT_VIBRATE are the
                        // API 31 platform constants (values 6/7/8); this compile SDK
                        // predates their public declaration, so pass the documented
                        // numbers and gate on the runtime level.
                        if (Build.VERSION.SDK_INT < 31) throw UnsupportedOperationException("unsupported_api: EFFECT_SPLASH needs API 31")
                        6
                    }
                    "light_click" -> {
                        if (Build.VERSION.SDK_INT < 31) throw UnsupportedOperationException("unsupported_api: EFFECT_LIGHT_CLICK needs API 31")
                        7
                    }
                    "vibrate" -> {
                        if (Build.VERSION.SDK_INT < 31) throw UnsupportedOperationException("unsupported_api: EFFECT_VIBRATE needs API 31")
                        8
                    }
                    else -> throw IllegalArgumentException("unknown effect $effect")
                }
                vibrator.vibrate(VibrationEffect.createPredefined(id))
                o.put("effect", effect)
            }
            pattern != null -> {
                val timingsArr = pattern.optJSONArray("timings_ms") ?: throw IllegalArgumentException("pattern needs timings_ms")
                val timings = LongArray(timingsArr.length()) { timingsArr.getLong(it) }
                val repeat = pattern.optInt("repeat", -1)
                vibrator.vibrate(VibrationEffect.createWaveform(timings, repeat))
                o.put("pattern_timings_ms", JSONArray(timings.toList()))
                    .put("repeat", repeat)
            }
            duration > 0 -> {
                vibrator.vibrate(VibrationEffect.createOneShot(duration.toLong(), VibrationEffect.DEFAULT_AMPLITUDE))
                o.put("duration_ms", duration)
            }
            else -> throw IllegalArgumentException("vibrate needs one of effect, pattern, duration_ms")
        }
        o.put("vibrated", true)
        o.put("has_amplitude_control", vibrator.hasAmplitudeControl())
        return o
    }

    private fun brightness(context: Context, args: JSONObject): JSONObject {
        val resolver = context.contentResolver
        val o = JSONObject()
        val mode = runCatching {
            Settings.System.getString(resolver, Settings.System.SCREEN_BRIGHTNESS_MODE)
        }.getOrNull()
        o.put("brightness_mode", if (mode == "1") "auto" else "manual")
        o.put("brightness", runCatching { Settings.System.getInt(resolver, Settings.System.SCREEN_BRIGHTNESS) }.getOrNull() ?: JSONObject.NULL)
        val writesValue = args.has("value")
        val writesMode = args.optString("brightness_mode").isNotBlank()
        if (writesValue || writesMode) {
            if (!Settings.System.canWrite(context)) {
                return DevicePermissions.requiredSpecial(context, "write_settings", "the modify-system-settings access for ACoworkNode")
            }
            if (writesMode) {
                val v = when (args.getString("brightness_mode")) {
                    "auto" -> Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC
                    "manual" -> Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL
                    else -> throw IllegalArgumentException("unknown brightness_mode")
                }
                Settings.System.putInt(resolver, Settings.System.SCREEN_BRIGHTNESS_MODE, v)
            }
            if (writesValue) {
                val v = args.getInt("value").coerceIn(1, 255)
                Settings.System.putInt(resolver, Settings.System.SCREEN_BRIGHTNESS, v)
            }
            o.put("wrote", true)
        }
        return o
    }

    private fun screenState(context: Context, args: JSONObject): JSONObject {
        val pm = context.getSystemService(PowerManager::class.java)
        val o = JSONObject()
            .put("is_interactive", pm.isInteractive)
            .put("is_power_save_mode", pm.isPowerSaveMode)
            .put("screen_off_timeout_ms", runCatching {
                Settings.System.getInt(context.contentResolver, Settings.System.SCREEN_OFF_TIMEOUT)
            }.getOrNull() ?: JSONObject.NULL)
        val write = args.has("keep_screen_on")
        if (write) {
            val want = args.getBoolean("keep_screen_on")
            if (want) {
                val timeout = args.optLong("keep_screen_on_timeout_ms", 600_000L).coerceIn(1_000L, 3_600_000L)
                releaseWakeLock()
                val lock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "acowork:keep-screen-on")
                lock.setReferenceCounted(false)
                lock.acquire(timeout)
                wakeLock.set(lock)
                wakeLockUntilMs = System.currentTimeMillis() + timeout
            } else {
                releaseWakeLock()
            }
        }
        val held = wakeLock.get()?.takeIf { it.isHeld }
        o.put("keep_screen_on", held != null)
        o.put("keep_screen_on_expires_in_ms", if (held != null) (wakeLockUntilMs - System.currentTimeMillis()).coerceAtLeast(0) else JSONObject.NULL)
        o.put("wrote", write)
        val vibrator = runCatching { vibratorOf(context) }.getOrNull()
        if (vibrator != null) {
            o.put("has_vibrator", vibrator.hasVibrator())
            o.put("has_amplitude_control", vibrator.hasAmplitudeControl())
        }
        return o
    }

    private fun releaseWakeLock() {
        wakeLock.getAndSet(null)?.let { runCatching { if (it.isHeld) it.release() } }
        wakeLockUntilMs = 0
    }
}
