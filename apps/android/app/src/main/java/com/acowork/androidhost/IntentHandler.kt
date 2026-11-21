package com.acowork.androidhost

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject

/**
 * Explicit intents (design 3.2). Starting activities from a foreground
 * service can be blocked by Android 10+ background-activity-launch rules;
 * when it is, the call does not fail — it posts a notification whose tap
 * performs the launch, and answers pending_confirmation.
 */
object IntentHandler {
    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "launch" }
        val data = when (op) {
            "launch" -> launch(context, args)
            "view" -> view(context, workDir, args)
            "share" -> share(context, workDir, args)
            "dial" -> dial(context, args)
            "sendto" -> sendto(context, args)
            "chooser" -> chooser(context, args)
            "resolve" -> resolve(context, args)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("intent $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun applyCommon(intent: Intent, args: JSONObject): Intent {
        args.optString("action").takeIf { it.isNotBlank() }?.let { intent.action = it }
        args.optString("data_uri").takeIf { it.isNotBlank() }?.let { intent.data = Uri.parse(it) }
        args.optString("mime").takeIf { it.isNotBlank() }?.let { intent.type = it }
        args.optJSONArray("categories")?.let { c -> for (i in 0 until c.length()) intent.addCategory(c.getString(i)) }
        args.optJSONArray("flags")?.let { f ->
            for (i in 0 until f.length()) intent.addFlags(flagOf(f.getString(i)))
        }
        args.optJSONObject("extras")?.let { e -> putExtras(intent, e) }
        return intent
    }

    private fun flagOf(name: String): Int = runCatching {
        Intent::class.java.getField(name).getInt(null)
    }.getOrNull() ?: when (name) {
        "new_task" -> Intent.FLAG_ACTIVITY_NEW_TASK
        "clear_task" -> Intent.FLAG_ACTIVITY_CLEAR_TASK
        "clear_top" -> Intent.FLAG_ACTIVITY_CLEAR_TOP
        "single_top" -> Intent.FLAG_ACTIVITY_SINGLE_TOP
        "no_history" -> Intent.FLAG_ACTIVITY_NO_HISTORY
        else -> throw IllegalArgumentException("unknown flag name $name")
    }

    private fun putExtras(intent: Intent, obj: JSONObject) {
        for (key in obj.keys()) {
            when (val v = obj.get(key)) {
                is String -> intent.putExtra(key, v)
                is Int -> intent.putExtra(key, v)
                is Long -> intent.putExtra(key, v)
                is Double -> intent.putExtra(key, v)
                is Boolean -> intent.putExtra(key, v)
                else -> intent.putExtra(key, v.toString())
            }
        }
    }

    /** Service context needs NEW_TASK; add it before anything else does. */
    private fun start(context: Context, intent: Intent, args: JSONObject): JSONObject {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val requestCode = args.optInt("request_code", -1)
        return try {
            context.startActivity(intent)
            val o = JSONObject()
                .put("started", true)
                .put("action", intent.action ?: JSONObject.NULL)
                .put("component", intent.component?.flattenToShortString() ?: JSONObject.NULL)
                .put("data", intent.data?.toString() ?: JSONObject.NULL)
            if (requestCode >= 0) {
                // Result collection needs an Activity host; from the service the
                // launch itself is fire-and-forget. Say so instead of inventing one.
                o.put("result_collection", "unavailable_from_service")
            }
            o
        } catch (t: Exception) {
            // Android 10+ BAL: SecurityException or a wrapped IllegalStateException
            // with "Background activity launch" wording. Fall back to a tap-to-open
            // notification — the user is not at the phone, the chat is, so the
            // notification is the only in-place affordance there is.
            val blocked = t is SecurityException ||
                (t.message?.contains("Background activity", ignoreCase = true) == true) ||
                (t.message?.contains("not allowed to start service Intent", ignoreCase = true) == true)
            if (!blocked) throw t
            postLaunchNotification(context, intent)
            JSONObject()
                .put("started", false)
                .put("pending_confirmation", true)
                .put("notification_posted", true)
                .put("reason", "background_activity_launch_blocked")
                .put("note", "Android blocked the launch from the background; a notification was posted, tapping it opens the target")
        }
    }

    private fun postLaunchNotification(context: Context, intent: Intent) {
        val pi = PendingIntent.getActivity(
            context,
            intent.toUri(0).hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val channel = "acowork_device"
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            val nm = context.getSystemService(android.app.NotificationManager::class.java)
            if (nm.getNotificationChannel(channel) == null) {
                nm.createNotificationChannel(
                    android.app.NotificationChannel(channel, "ACowork device access", android.app.NotificationManager.IMPORTANCE_HIGH),
                )
            }
        }
        val label = (intent.component?.packageName ?: intent.action ?: "app").let { "Open $it" }
        val notification = androidx.core.app.NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("ACowork wants to open an app")
            .setContentText(label)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()
        androidx.core.app.NotificationManagerCompat.from(context).notify(label.hashCode(), notification)
    }

    private fun launch(context: Context, args: JSONObject): JSONObject {
        val component = args.optString("component")
        val packageName = args.optString("package_name")
        val intent = when {
            component.isNotBlank() -> {
                val cn = ComponentName.unflattenFromString(component)
                if (cn == null) throw IllegalArgumentException("component must be package/class: $component")
                Intent().apply { this.component = cn }
            }
            packageName.isNotBlank() -> {
                context.packageManager.getLaunchIntentForPackage(packageName)
                    ?: throw IllegalArgumentException("no LAUNCHER activity for $packageName")
            }
            else -> throw IllegalArgumentException("launch needs package_name or component")
        }
        applyCommon(intent, args)
        if (intent.action == null) intent.action = Intent.ACTION_MAIN
        intent.addCategory(Intent.CATEGORY_LAUNCHER)
        return start(context, intent, args)
    }

    private fun view(context: Context, workDir: String, args: JSONObject): JSONObject {
        val url = args.optString("url")
        val path = args.optString("path")
        val intent = when {
            url.isNotBlank() -> Intent(Intent.ACTION_VIEW, Uri.parse(url))
            path.isNotBlank() -> {
                val file = DeviceJson.underWorkDir(workDir, path)
                if (!file.exists()) throw IllegalArgumentException("no such file: $path")
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                val mime = args.optString("mime").ifBlank { guessMime(file.name) }
                Intent(Intent.ACTION_VIEW, uri).apply {
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    if (mime.isNotBlank()) type = mime
                }
            }
            else -> Intent().apply { action = Intent.ACTION_VIEW }
        }
        applyCommon(intent, args)
        args.optString("package_name").takeIf { it.isNotBlank() }?.let { intent.setPackage(it) }
        return start(context, intent, args)
    }

    private fun share(context: Context, workDir: String, args: JSONObject): JSONObject {
        val intent = Intent(Intent.ACTION_SEND)
        val path = args.optString("path")
        if (path.isNotBlank()) {
            val file = DeviceJson.underWorkDir(workDir, path)
            if (!file.exists()) throw IllegalArgumentException("no such file: $path")
            intent.putExtra(Intent.EXTRA_STREAM, FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file))
            intent.type = args.optString("mime").ifBlank { guessMime(file.name) }.ifBlank { "*/*" }
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } else {
            val text = args.optString("text")
            if (text.isBlank()) throw IllegalArgumentException("share needs text or path")
            intent.type = args.optString("mime").ifBlank { "text/plain" }
            intent.putExtra(Intent.EXTRA_TEXT, text)
        }
        args.optString("subject").takeIf { it.isNotBlank() }?.let { intent.putExtra(Intent.EXTRA_SUBJECT, it) }
        args.optString("title").takeIf { it.isNotBlank() }?.let { intent.putExtra(Intent.EXTRA_TITLE, it) }
        applyCommon(intent, args)
        val pkg = args.optString("package_name")
        val wrapped = if (pkg.isBlank()) {
            Intent.createChooser(intent, args.optString("title").ifBlank { null })
        } else {
            intent.setPackage(pkg)
            intent
        }
        return start(context, wrapped, args)
    }

    private fun dial(context: Context, args: JSONObject): JSONObject {
        val phone = args.optString("phone_number")
        if (phone.isBlank()) throw IllegalArgumentException("dial needs phone_number")
        val intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:$phone"))
        applyCommon(intent, args)
        return start(context, intent, args)
    }

    private fun sendto(context: Context, args: JSONObject): JSONObject {
        val uri = args.optString("uri")
        if (uri.isBlank()) throw IllegalArgumentException("sendto needs uri (mailto: or smsto:)")
        val intent = Intent(Intent.ACTION_SENDTO, Uri.parse(uri))
        args.optString("subject").takeIf { it.isNotBlank() }?.let { intent.putExtra(Intent.EXTRA_SUBJECT, it) }
        args.optString("text").takeIf { it.isNotBlank() }?.let { intent.putExtra(Intent.EXTRA_TEXT, it) }
        applyCommon(intent, args)
        return start(context, intent, args)
    }

    private fun chooser(context: Context, args: JSONObject): JSONObject {
        val inner = args.optJSONObject("intent") ?: throw IllegalArgumentException("chooser needs intent")
        val intent = Intent().apply {
            action = inner.optString("action", Intent.ACTION_VIEW)
            inner.optString("data_uri").takeIf { it.isNotBlank() }?.let { data = Uri.parse(it) }
            inner.optString("type").takeIf { it.isNotBlank() }?.let { type = it }
            inner.optJSONObject("extras")?.let { putExtras(this, it) }
        }
        val wrapped = Intent.createChooser(intent, args.optString("title").ifBlank { null })
        return start(context, wrapped, args)
    }

    private fun resolve(context: Context, args: JSONObject): JSONObject {
        val intent = when (args.optString("op")) {
            "view" -> viewIntent(context, args)
            "share" -> Intent(Intent.ACTION_SEND).apply {
                type = args.optString("mime").ifBlank { "text/plain" }
                if (args.optString("text").isNotBlank()) putExtra(Intent.EXTRA_TEXT, args.getString("text"))
            }
            "chooser" -> Intent(args.optJSONObject("intent")?.optString("action", Intent.ACTION_VIEW))
            else -> Intent(args.optString("action", Intent.ACTION_VIEW))
        }
        applyCommon(intent, args)
        args.optString("package_name").takeIf { it.isNotBlank() }?.let { intent.setPackage(it) }
        val pm = context.packageManager
        val limit = args.optInt("limit", 20).coerceIn(1, 100)
        val matches = runCatching {
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(intent, 0)
            }
        }.getOrNull() ?: throw UnsupportedOperationException("unsupported_api: queryIntentActivities failed")
        val arr = JSONArray()
        for (m in matches.take(limit)) {
            val info = m.activityInfo
            arr.put(JSONObject()
                .put("package_name", info.packageName)
                .put("activity", info.name)
                .put("label", m.loadLabel(pm).toString())
                .put("priority", m.priority)
                .put("exported", info.exported))
        }
        return JSONObject().put("candidates", arr).put("total", matches.size).put("started", false)
    }

    private fun viewIntent(context: Context, args: JSONObject): Intent {
        val url = args.optString("url")
        return if (url.isNotBlank()) {
            Intent(Intent.ACTION_VIEW, Uri.parse(url))
        } else {
            Intent().apply { action = Intent.ACTION_VIEW }
        }
    }

    private fun guessMime(name: String): String = when (name.substringAfterLast('.', "").lowercase()) {
        "jpg", "jpeg" -> "image/jpeg"
        "png" -> "image/png"
        "mp4" -> "video/mp4"
        "m4a" -> "audio/mp4"
        "wav" -> "audio/x-wav"
        "mp3" -> "audio/mpeg"
        "txt", "log" -> "text/plain"
        "md" -> "text/markdown"
        "pdf" -> "application/pdf"
        "apk" -> "application/vnd.android.package-archive"
        "json" -> "application/json"
        else -> ""
    }
}
