package com.acowork.androidhost

import android.content.Context
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import org.json.JSONObject

/**
 * The only way a third-party app reads posted notifications. The user enables
 * it from System Settings > Notification access; NotificationHandler answers
 * status until then. The service instance is held so the bridge can call it
 * from the device-tool thread.
 */
class NotificationListener : NotificationListenerService() {
    override fun onListenerConnected() {
        holder = this
    }

    override fun onListenerDisconnected() {
        if (holder === this) holder = null
    }

    companion object {
        @Volatile
        var holder: NotificationListenerService? = null
    }
}

/**
 * Active notifications (design 3.7): status, list, dismiss. Read-only by
 * contract: this tool never posts — the remote user's channel is the chat.
 */
object NotificationHandler {
    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "status" }
        val data = when (op) {
            "status" -> status(context)
            "list" -> list(context, args)
            "dismiss" -> dismiss(context, args)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("notification $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun enabled(context: android.content.Context): Boolean {
        if (NotificationListener.holder != null) return true
        val flat = android.provider.Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners",
        ) ?: return false
        return flat.split(":").any {
            android.content.ComponentName.unflattenFromString(it)?.packageName == context.packageName
        }
    }

    private fun status(context: android.content.Context): JSONObject {
        val o = JSONObject().put("listener_enabled", enabled(context))
        if (!enabled(context)) {
            DevicePermissions.notifyNotificationAccess(context)
            o.put("guidance", "Open System Settings > Notification access and enable ACoworkNode; the notification posted now links there.")
        }
        return o
    }

    private fun list(context: android.content.Context, args: JSONObject): JSONObject {
        val svc = NotificationListener.holder
            ?: return DevicePermissions.requiredNotificationAccess(context)
        val packages = args.optJSONArray("packages")?.let { arr ->
            (0 until arr.length()).map { arr.getString(it) }.toSet()
        }
        val limit = args.optInt("limit", 50).coerceIn(1, 200)
        val includeOngoing = args.optBoolean("include_ongoing", true)
        val out = org.json.JSONArray()
        val active = runCatching { svc.activeNotifications }.getOrNull() ?: emptyArray()
        for (n in active) {
            if (out.length() >= limit) break
            if (packages != null && !packages.contains(n.packageName)) continue
            if (!includeOngoing && n.isOngoing) continue
            out.put(notificationJson(n))
        }
        return JSONObject().put("count", out.length()).put("notifications", out)
    }

    private fun dismiss(context: android.content.Context, args: JSONObject): JSONObject {
        val svc = NotificationListener.holder
            ?: return DevicePermissions.requiredNotificationAccess(context)
        val keys = args.optJSONArray("keys")?.let { arr ->
            (0 until arr.length()).map { arr.getString(it) }
        } ?: emptyList()
        val packages = args.optJSONArray("packages")?.let { arr ->
            (0 until arr.length()).map { arr.getString(it) }.toSet()
        } ?: emptySet()
        if (keys.isEmpty() && packages.isEmpty()) {
            return DeviceJson.err("invalid_argument", "dismiss needs keys or packages")
        }
        var dismissed = 0
        for (k in keys) {
            if (runCatching { svc.cancelNotification(k) }.isSuccess) dismissed++
        }
        if (packages.isNotEmpty()) {
            val active = runCatching { svc.activeNotifications }.getOrNull() ?: emptyArray()
            for (n in active.filter { packages.contains(it.packageName) }) {
                if (runCatching { svc.cancelNotification(n.key) }.isSuccess) dismissed++
            }
        }
        return JSONObject().put("dismissed", dismissed)
    }

    private fun notificationJson(n: StatusBarNotification): JSONObject {
        val extras = n.notification.extras
        val title = extras?.getCharSequence(android.app.Notification.EXTRA_TITLE)?.toString()
        val text = extras?.getCharSequence(android.app.Notification.EXTRA_TEXT)?.toString()
        val actions = org.json.JSONArray()
        n.notification.actions?.forEach { a ->
            actions.put(JSONObject().put("title", a.title?.toString()).put("has_intent", a.actionIntent != null))
        }
        return JSONObject()
            .put("key", n.key)
            .put("package", n.packageName)
            .put("post_time_ms", n.postTime)
            .put("ongoing", n.isOngoing)
            .apply {
                if (title != null) put("title", title)
                if (text != null) put("text", text)
                if (actions.length() > 0) put("actions", actions)
            }
    }
}
