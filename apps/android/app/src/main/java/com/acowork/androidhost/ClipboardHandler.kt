package com.acowork.androidhost

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PersistableBundle
import org.json.JSONArray
import org.json.JSONObject

/**
 * Phone clipboard. Writing always works; reading another app's clip is
 * restricted on Android 10+ and the result says so instead of pretending
 * (design 3.6: never a fake empty).
 */
object ClipboardHandler {
    private fun mimeListOf(desc: ClipDescription?): List<String> {
        if (desc == null) return emptyList()
        return (0 until desc.mimeTypeCount).map { desc.getMimeType(it) }
    }

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val cm = context.getSystemService(ClipboardManager::class.java)
        val op = args.optString("op").ifBlank { "read" }
        val data = when (op) {
            "read" -> read(cm)
            "write" -> write(context, cm, args)
            "clear" -> {
                // The platform idiom for an empty clip: a raw URI clip with no text.
                cm.setPrimaryClip(ClipData.newRawUri("", null))
                JSONObject().put("cleared", true)
            }
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("clipboard $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun read(cm: ClipboardManager): JSONObject {
        val o = JSONObject().put("has_clip", cm.hasPrimaryClip())
        val clip = cm.primaryClip ?: return o
        val desc = clip.description ?: return o
        o.put("label", desc.label?.toString() ?: JSONObject.NULL)
        o.put("mime_types", JSONArray(mimeListOf(desc)))
        // PersistableBundle exposes no public keySet/get on this jar; report the
        // documented flag and fail soft on anything else.
        runCatching {
            val extras = desc.extras
            if (extras != null && extras.containsKey(ClipDescription.EXTRA_IS_SENSITIVE)) {
                o.put("is_sensitive", extras.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE))
            }
        }
        val items = JSONArray()
        var restricted = false
        for (i in 0 until clip.itemCount) {
            val item = clip.getItemAt(i)
            val text = runCatching { item.text?.toString() }.getOrNull()
            val html = runCatching { item.htmlText?.toString() }.getOrNull()
            // A record with neither text nor uri nor intent, for a clip that
            // exists, is the platform withholding another app's content.
            if (text == null && html == null && item.uri == null && item.intent == null) restricted = true
            items.put(
                JSONObject()
                    .put("text", text ?: JSONObject.NULL)
                    .put("html", html ?: JSONObject.NULL)
                    .put("uri", item.uri?.toString() ?: JSONObject.NULL)
                    .put("intent", item.intent?.let {
                        JSONObject()
                            .put("action", it.action ?: JSONObject.NULL)
                            .put("package", it.`package` ?: JSONObject.NULL)
                    } ?: JSONObject.NULL),
            )
        }
        o.put("items", items)
        if (restricted) {
            o.put("restricted", true)
            o.put("restriction_note", "Android 10+ only exposes clip content written by this app or while it had focus")
        }
        return o
    }

    private fun write(context: Context, cm: ClipboardManager, args: JSONObject): JSONObject {
        val label = args.optString("label").ifBlank { "acowork" }
        val clip = when {
            args.has("text") -> ClipData.newPlainText(label, args.getString("text"))
            args.has("html") -> {
                val h = args.getJSONObject("html")
                ClipData.newHtmlText(label, h.optString("text"), h.optString("html"))
            }
            args.has("uri") -> {
                val u = args.getJSONObject("uri")
                ClipData.newUri(context.contentResolver, label, Uri.parse(u.getString("uri")))
            }
            args.has("intent") -> {
                val i = args.getJSONObject("intent")
                val intent = Intent(i.optString("action", Intent.ACTION_VIEW)).apply {
                    i.optString("package").takeIf { p -> p.isNotBlank() }?.let { p -> setPackage(p) }
                    i.optString("component").takeIf { c -> c.isNotBlank() }?.let { c ->
                        component = ComponentName.unflattenFromString(c)
                    }
                    i.optString("data_uri").takeIf { d -> d.isNotBlank() }?.let { d -> data = Uri.parse(d) }
                }
                ClipData.newIntent(label, intent)
            }
            else -> throw IllegalArgumentException("write needs exactly one of text, html, uri, intent")
        }
        // ClipDescription.setExtras(PersistableBundle) is public; it is the
        // documented way to carry EXTRA_IS_SENSITIVE and friends.
        val description = args.optJSONObject("description")
        if (description != null) {
            val bundle = PersistableBundle()
            for (key in description.keys()) {
                when (val v = description.get(key)) {
                    is Boolean -> bundle.putBoolean(key, v)
                    is Int -> bundle.putInt(key, v)
                    is Long -> bundle.putLong(key, v)
                    else -> bundle.putString(key, v.toString())
                }
            }
            runCatching { clip.description?.setExtras(bundle) }
        }
        cm.setPrimaryClip(clip)
        return JSONObject()
            .put("written", true)
            .put("label", label)
            .put("mime_types", JSONArray(mimeListOf(clip.description)))
    }
}
