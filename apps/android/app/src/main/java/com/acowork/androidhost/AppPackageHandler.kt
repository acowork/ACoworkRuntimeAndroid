package com.acowork.androidhost

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * App and package management (design 3.1). install and uninstall are a
 * pending_confirmation state machine: this app is not a device owner, so the
 * system dialog needs a human at the phone. The call returns the session id
 * immediately and status polls the outcome; a process-local receiver collects
 * the commit result when the dialog is answered.
 */
object AppPackageHandler {
    private const val ACTION_INSTALL_RESULT = "com.acowork.androidhost.INSTALL_RESULT"
    private const val ACTION_UNINSTALL_RESULT = "com.acowork.androidhost.UNINSTALL_RESULT"

    /** sessionId/package -> last known outcome. Survives until the process does. */
    private val outcomes = ConcurrentHashMap<String, JSONObject>()
    private var receiverBound = false

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "list" }
        val data = when (op) {
            "list" -> list(context, args)
            "info" -> info(context, args)
            "install" -> install(context, workDir, args)
            "uninstall" -> uninstall(context, args)
            "status" -> status(context, args)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("app_package $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun ensureReceiver(context: Context) {
        if (receiverBound) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                when (intent.action) {
                    ACTION_INSTALL_RESULT -> {
                        val id = intent.getStringExtra("session_id") ?: return
                        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)
                        val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: ""
                        outcomes[id] = JSONObject()
                            .put("state", installStateName(status))
                            .put("status_message", msg)
                    }
                    ACTION_UNINSTALL_RESULT -> {
                        val pkg = intent.getStringExtra("package") ?: return
                        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)
                        outcomes["uninstall:$pkg"] = JSONObject()
                            .put("state", installStateName(status))
                            .put("status_message", intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "")
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(ACTION_INSTALL_RESULT)
            addAction(ACTION_UNINSTALL_RESULT)
        }
        if (Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(receiver, filter)
        }
        receiverBound = true
    }

    private fun installStateName(status: Int): String = when (status) {
        PackageInstaller.STATUS_SUCCESS -> "success"
        PackageInstaller.STATUS_PENDING_USER_ACTION -> "pending_user_action"
        PackageInstaller.STATUS_FAILURE -> "failed"
        PackageInstaller.STATUS_FAILURE_BLOCKED -> "failed_blocked"
        PackageInstaller.STATUS_FAILURE_INVALID -> "failed_invalid_apk"
        PackageInstaller.STATUS_FAILURE_CONFLICT -> "failed_conflict"
        PackageInstaller.STATUS_FAILURE_STORAGE -> "failed_insufficient_storage"
        PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "failed_incompatible"
        0x00000005 -> "failed_aborted" // STATUS_FAILURE_ABORTED (public constant, API 29 jar)
        else -> "unknown_$status"
    }

    private fun installerSource(pm: PackageManager, pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= 30) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(pkg)
        }
    }.getOrNull()

    private fun label(pm: PackageManager, app: ApplicationInfo): String =
        runCatching { pm.getApplicationLabel(app).toString() }.getOrElse { app.packageName }

    private fun signatureDigest(pm: PackageManager, pkg: String): String? = runCatching {
        val info = if (Build.VERSION.SDK_INT >= 28) {
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
        }
        val sig = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners?.firstOrNull()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.firstOrNull()
        }
        sig?.toByteArray()?.let { DeviceJson.sha256(it).take(16) }
    }.getOrNull()

    private fun packageJson(pm: PackageManager, pi: PackageInfo, full: Boolean): JSONObject {
        val app = pi.applicationInfo
        val o = JSONObject()
            .put("package_name", pi.packageName)
            .put("version_name", pi.versionName ?: JSONObject.NULL)
            .put("application_label", if (app != null) label(pm, app) else pi.packageName)
            .put("system_app", app != null && (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0)
            .put("enabled", app == null || app.enabled)
        if (Build.VERSION.SDK_INT >= 28) o.put("version_code", pi.longVersionCode)
        if (app != null) {
            o.put("install_source", installerSource(pm, pi.packageName) ?: JSONObject.NULL)
            o.put("first_install_time_ms", pi.firstInstallTime)
            o.put("last_update_time_ms", pi.lastUpdateTime)
            o.put("data_dir_available", app.sourceDir != null && File(app.sourceDir).canRead())
        }
        if (full) {
            o.put("target_sdk", app?.targetSdkVersion ?: JSONObject.NULL)
            o.put("min_sdk", app?.minSdkVersion ?: JSONObject.NULL)
            o.put("split_names", JSONArray((app?.splitNames ?: emptyArray()).toList()))
            o.put("permissions", permissionsJson(pm, pi))
            signatureDigest(pm, pi.packageName)?.let { o.put("signature_sha256", it) }
        }
        return o
    }

    private fun permissionsJson(pm: PackageManager, pi: PackageInfo): JSONArray {
        val arr = JSONArray()
        @Suppress("DEPRECATION")
        val req = pi.requestedPermissions ?: return arr
        val flags = pi.requestedPermissionsFlags ?: IntArray(req.size)
        for (i in req.indices) {
            arr.put(
                JSONObject()
                    .put("name", req[i])
                    .put("granted", flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0),
            )
        }
        return arr
    }

    private fun launchablePackages(pm: PackageManager): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return runCatching {
            pm.queryIntentActivities(intent, 0).map { it.activityInfo.packageName }.toSet()
        }.getOrDefault(emptySet())
    }

    @SuppressLint("QueryPermissionsNeeded")
    private fun list(context: Context, args: JSONObject): JSONObject {
        val pm = context.packageManager
        val filter = args.optString("filter", "user")
        val query = args.optString("query").lowercase()
        val limit = args.optInt("limit", 100).coerceIn(1, 1000)
        val launchable = launchablePackages(pm)
        val all = runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0)
            }
        }.getOrNull() ?: emptyList()
        val visibilityLimited = all.size < 50 && launchable.isNotEmpty()
        val items = JSONArray()
        var seen = 0
        for (pi in all) {
            val app = pi.applicationInfo ?: continue
            val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val matches = when (filter) {
                "all" -> true
                "system" -> isSystem
                "user" -> !isSystem
                "enabled" -> app.enabled
                "launchable" -> launchable.contains(pi.packageName)
                else -> throw IllegalArgumentException("unknown filter $filter")
            }
            if (!matches) continue
            if (query.isNotBlank()) {
                val hay = (pi.packageName + " " + label(pm, app)).lowercase()
                if (!hay.contains(query)) continue
            }
            if (seen >= limit) break
            seen++
            val o = packageJson(pm, pi, full = false)
            o.put("launchable", launchable.contains(pi.packageName))
            items.put(o)
        }
        return JSONObject()
            .put("count", items.length())
            .put("visibility_limited", visibilityLimited)
            .put("packages", items)
    }

    private fun info(context: Context, args: JSONObject): JSONObject {
        val pkg = args.optString("package_name")
        if (pkg.isBlank()) return DeviceJson.err("invalid_argument", "package_name is required")
        val pm = context.packageManager
        val pi = runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull() ?: return DeviceJson.err("package_not_found", "no package $pkg on this device")
        val o = packageJson(pm, pi, full = true)
        o.put("is_launchable", launchablePackages(pm).contains(pkg))
        return o
    }

    private fun canInstallPackages(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= 26) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }

    private fun requiredInstallAccess(context: Context): JSONObject =
        DevicePermissions.requiredSpecial(
            context,
            "install_packages",
            "the install-unknown-apps access for ACoworkNode",
        )

    private fun install(context: Context, workDir: String, args: JSONObject): JSONObject {
        if (!canInstallPackages(context)) return requiredInstallAccess(context)
        val rel = args.optString("source_path")
        if (rel.isBlank()) return DeviceJson.err("invalid_argument", "source_path is required")
        val file = DeviceJson.underWorkDir(workDir, rel)
        if (!file.isFile) {
            return DeviceJson.err("file_not_found", "no APK at $rel inside the work dir; download it with http_request first")
        }
        ensureReceiver(context)
        val pm = context.packageManager
        val installer = pm.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        val unsupportedFlags = JSONArray()
        val flags = args.optJSONArray("flags") ?: JSONArray()
        for (i in 0 until flags.length()) {
            when (val f = flags.getString(i)) {
                // The public SessionParams API exposes none of these install
                // flags as setters; the system dialog decides. Report honestly.
                "allow_downgrade", "allow_test", "auto_delete_displayed_data", "all_users" ->
                    unsupportedFlags.put(f)
                else -> throw IllegalArgumentException("unknown flag $f")
            }
        }
        val sessionId = runCatching { installer.createSession(params) }
            .getOrElse { return DeviceJson.err("session_failed", "could not create a PackageInstaller session: ${it.message}") }
        val result = runCatching {
            installer.openSession(sessionId).use { session ->
                file.inputStream().use { src ->
                    session.openWrite("base.apk", 0, file.length()).use { out ->
                        src.copyTo(out)
                        session.fsync(out)
                    }
                }
                val intent = Intent(ACTION_INSTALL_RESULT).setPackage(context.packageName)
                    .putExtra("session_id", sessionId.toString())
                val flags = if (Build.VERSION.SDK_INT >= 23) {
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                } else {
                    PendingIntent.FLAG_UPDATE_CURRENT
                }
                val pi = PendingIntent.getBroadcast(context, sessionId, intent, flags)
                session.commit(pi.intentSender)
            }
            true
        }
        if (result.isFailure) {
            runCatching { installer.abandonSession(sessionId) }
            return DeviceJson.err("install_failed", "session commit failed: ${result.exceptionOrNull()?.message}")
        }
        outcomes[sessionId.toString()] = JSONObject().put("state", "pending_user_action")
        return JSONObject()
            .put("pending_confirmation", true)
            .put("session_id", sessionId)
            .put("apk", file.name)
            .put("apk_bytes", file.length())
            .apply {
                if (unsupportedFlags.length() > 0) {
                    put("flags_ignored", unsupportedFlags)
                }
            }
            .put(
                "next",
                "A human must tap Install in the system dialog on the phone. Poll app_package status with this session_id; the state moves to success or a failed_* code.",
            )
    }

    private fun uninstall(context: Context, args: JSONObject): JSONObject {
        val pkg = args.optString("package_name")
        if (pkg.isBlank()) return DeviceJson.err("invalid_argument", "package_name is required")
        runCatching { context.packageManager.getPackageInfo(pkg, 0) }
            .onFailure { return DeviceJson.err("package_not_found", "no package $pkg on this device") }
        ensureReceiver(context)
        val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val result = Intent(ACTION_UNINSTALL_RESULT).setPackage(context.packageName)
            .putExtra("package", pkg)
        val flags = if (Build.VERSION.SDK_INT >= 23) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getBroadcast(context, pkg.hashCode(), result, flags)
        intent.putExtra(Intent.EXTRA_RETURN_RESULT, true)
        // ACTION_DELETE has no result PendingIntent contract; the system
        // uninstaller finishes the activity. Poll instead: status answers
        // gone once the package is removed.
        runCatching { context.startActivity(intent) }
            .onFailure { return DeviceJson.err("uninstall_failed", "could not open the uninstaller: ${it.message}") }
        outcomes["uninstall:$pkg"] = JSONObject().put("state", "pending_user_action")
        return JSONObject()
            .put("pending_confirmation", true)
            .put("package_name", pkg)
            .put("next", "A human must confirm in the system uninstaller. Poll app_package status with package_name; it answers gone when removed.")
    }

    private fun status(context: Context, args: JSONObject): JSONObject {
        val o = JSONObject()
        o.put("can_request_installs", canInstallPackages(context))
        if (args.has("session_id")) {
            val id = args.getLong("session_id").toString()
            o.put("session_id", id.toLong())
            o.put("outcome", outcomes[id] ?: JSONObject().put("state", "unknown"))
        }
        if (args.optString("package_name").isNotBlank()) {
            val pkg = args.getString("package_name")
            val present = runCatching { context.packageManager.getPackageInfo(pkg, 0); true }.getOrDefault(false)
            o.put("package_name", pkg)
            o.put("installed", present)
            o.put("uninstall_outcome", outcomes["uninstall:$pkg"] ?: JSONObject().put("state", if (present) "still_installed" else "gone"))
        }
        if (!args.has("session_id") && args.optString("package_name").isBlank()) {
            val recent = JSONObject()
            outcomes.forEach { (k, v) -> recent.put(k, v) }
            o.put("recent", recent)
        }
        return o
    }
}
