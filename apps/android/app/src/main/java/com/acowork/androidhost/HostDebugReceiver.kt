package com.acowork.androidhost

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import java.io.File

/**
 * adb smoke (LAN path — no USB tunnels):
 *
 * ```
 * adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver \
 *   -a com.acowork.androidhost.DEBUG --es cmd start \
 *   --es gateway http://192.168.17.113:19876 --es name apk-phone
 * ```
 *
 * Dial-back = auto Wi‑Fi IPv4:19900.
 */
class HostDebugReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val cmd = intent?.getStringExtra(EXTRA_CMD)?.lowercase().orEmpty()
        val pending = goAsync()
        Thread {
            try {
                val result = when (cmd) {
                    "probe" -> {
                        if (!Native.loaded) {
                            """{"ok":false,"error":"${Native.loadError}"}"""
                        } else {
                            val home = context.filesDir.resolve("acowork").absolutePath
                            Native.probeSummary(home, context.packageName)
                        }
                    }
                    "version" -> {
                        if (!Native.loaded) {
                            """{"ok":false,"error":"${Native.loadError}"}"""
                        } else {
                            val lan = NetUtil.lanIpv4()
                            """{"ok":true,"version":"${Native.version()}","lan":"$lan"}"""
                        }
                    }
                    "status" -> {
                        if (!Native.loaded) {
                            """{"ok":false,"error":"${Native.loadError}"}"""
                        } else {
                            Native.nodeStatus()
                        }
                    }
                    "start" -> {
                        val gateway = intent?.getStringExtra(EXTRA_GATEWAY).orEmpty()
                        if (gateway.isBlank() || gateway.contains("127.0.0.1")) {
                            """{"ok":false,"error":"gateway must be PC LAN URL, not 127.0.0.1"}"""
                        } else {
                            val token = intent?.getStringExtra(EXTRA_TOKEN).orEmpty()
                            val name = intent?.getStringExtra(EXTRA_NAME).orEmpty()
                            val lan = NetUtil.lanIpv4()
                            HostForegroundService.start(context, gateway, token, name)
                            """{"ok":true,"started":true,"gateway":"$gateway","advertise":"http://$lan:${HostForegroundService.NODE_PROXY_PORT}"}"""
                        }
                    }
                    "stop" -> {
                        HostForegroundService.stop(context)
                        """{"ok":true,"stopped":true}"""
                    }
                    "device_status" -> deviceStatus(context)
                    "device_photo" -> devicePhoto(context)
                    "device_use" -> deviceUse(context, intent)
                    "device_tool" -> deviceTool(context, intent)
                    "request_root" -> Native.invoke { requestRoot() }
                    "dangerous" -> {
                        val on = intent?.getStringExtra("on").orEmpty() == "1"
                        Native.invoke { setDangerousMode(on) }
                    }
                    else -> """{"ok":false,"error":"unknown cmd `$cmd`"}"""
                }
                Log.i(TAG, result)
                // EMUI and friends can suppress app logcat; a debuggable build
                // leaves the last result in filesDir for `adb shell run-as` to read.
                if (context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0) {
                    try {
                        context.openFileOutput("smoke-last.json", Context.MODE_PRIVATE)
                            .use { it.write(result.toByteArray()) }
                    } catch (_: Throwable) {
                    }
                }
            } catch (t: Throwable) {
                Log.e(TAG, """{"ok":false,"error":"${t.message}"}""", t)
            } finally {
                pending.finish()
            }
        }.start()
    }

    companion object {
        const val TAG = "ACoworkNode"
        const val EXTRA_CMD = "cmd"
        const val EXTRA_GATEWAY = "gateway"
        const val EXTRA_TOKEN = "token"
        const val EXTRA_NAME = "name"
    }

    private fun deviceStatus(context: Context): String {
        val work = context.filesDir.resolve("acowork").absolutePath
        return StatusHandler.query(context, work, org.json.JSONObject()).toString()
    }

    private fun devicePhoto(context: Context): String {
        if (!DeviceBridge.isReady()) {
            return """{"ok":false,"error_code":"bridge_unavailable","error":"start the host first"}"""
        }
        val work = context.filesDir.resolve("acowork").absolutePath
        return PhotoHandler.take(
            DeviceBridge.appContext,
            DeviceBridge.cameraHandler,
            work,
            org.json.JSONObject(),
            "adb-smoke",
        ).toString()
    }

    private fun deviceUse(context: Context, intent: Intent?): String {
        val op = intent?.getStringExtra("op").orEmpty().ifBlank { "status" }
        val args = org.json.JSONObject().put("op", op)
        if (!DeviceBridge.isReady() && op != "status") {
            return """{"ok":false,"error_code":"bridge_unavailable","error":"start the host first"}"""
        }
        val work = context.filesDir.resolve("acowork").absolutePath
        val app = if (DeviceBridge.isReady()) DeviceBridge.appContext else context.applicationContext
        return AndroidUseHandler.handle(app, work, args, "adb-smoke").toString()
    }

    /**
     * Generic adb smoke entry for any routed device tool:
     *
     * ```
     * adb shell am broadcast -n com.acowork.androidhost/.HostDebugReceiver \
     *   -a com.acowork.androidhost.DEBUG --es cmd device_tool \
     *   --es tool android_clipboard --es args '{"op":"read"}'
     * ```
     *
     * Requires the host (and thus the bridge) to be started; routing and error
     * mapping are identical to the socket path via DeviceBridge.route.
     */
    private fun deviceTool(context: Context, intent: Intent?): String {
        val tool = intent?.getStringExtra("tool").orEmpty()
        if (tool.isBlank()) {
            return """{"ok":false,"error_code":"invalid_argument","error":"--es tool required"}"""
        }
        if (!DeviceBridge.isReady()) {
            return """{"ok":false,"error_code":"bridge_unavailable","error":"start the host first"}"""
        }
        val args = try {
            org.json.JSONObject(intent?.getStringExtra("args").orEmpty().ifBlank { "{}" })
        } catch (_: Throwable) {
            return """{"ok":false,"error_code":"invalid_argument","error":"--es args is not JSON"}"""
        }
        val work = context.filesDir.resolve("acowork").absolutePath
        // Route through the socket dispatch so the audit trail — which lives
        // in dispatch() — is exercised by adb smoke too. The token file is
        // the same one the engine reads.
        val token = runCatching {
            File(work, "device-bridge.token").readText().trim()
        }.getOrDefault("")
        val req = org.json.JSONObject()
            .put("token", token)
            .put("tool", tool)
            .put("args", args)
            .put("work_dir", work)
            .put("agent_id", "adb-smoke")
        return DeviceBridge.dispatch(req.toString()).toString()
    }
}
