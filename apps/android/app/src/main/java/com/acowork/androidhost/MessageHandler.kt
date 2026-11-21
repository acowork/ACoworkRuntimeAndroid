package com.acowork.androidhost

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.telephony.SmsManager
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Direct SMS sending (design 3.9). Reading SMS is deliberately not offered.
 * Receipts are collected in-process: send answers immediately with a
 * message_id and status reports the sent/delivery states later. The audit
 * trail keeps numbers and part counts, never the body.
 */
object MessageHandler {
    private const val ACTION_SENT = "com.acowork.androidhost.SMS_SENT"
    private const val ACTION_DELIVERED = "com.acowork.androidhost.SMS_DELIVERED"

    private val ids = AtomicLong(1)
    private val receipts = ConcurrentHashMap<String, JSONObject>()
    private var receiverBound = false

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "status" }
        val data = when (op) {
            "status" -> status(context, args)
            "send" -> send(context, args)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("message $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun ensureReceiver(context: Context) {
        if (receiverBound) return
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                val id = intent.getStringExtra("message_id") ?: return
                val state = when (intent.action) {
                    ACTION_SENT -> "sent"
                    ACTION_DELIVERED -> "delivered"
                    else -> resultCodeName(intent.action, resultCode)
                }
                val entry = receipts.getOrPut(id) { JSONObject().put("id", id) }
                if (intent.action == ACTION_SENT || intent.action == ACTION_DELIVERED) {
                    entry.put(if (intent.action == ACTION_SENT) "sent_state" else "delivery_state", state)
                } else {
                    entry.put("error_state", state)
                }
            }
        }
        val filter = android.content.IntentFilter().apply {
            addAction(ACTION_SENT)
            addAction(ACTION_DELIVERED)
        }
        if (Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(receiver, filter)
        }
        receiverBound = true
    }

    private fun resultCodeName(action: String?, code: Int): String = when (code) {
        ActivityResultOk -> "ok"
        SmsManager.RESULT_ERROR_GENERIC_FAILURE -> "error_generic_failure"
        SmsManager.RESULT_ERROR_NO_SERVICE -> "error_no_service"
        SmsManager.RESULT_ERROR_NULL_PDU -> "error_null_pdu"
        SmsManager.RESULT_ERROR_RADIO_OFF -> "error_radio_off"
        else -> "error_$code"
    }

    private const val ActivityResultOk = android.app.Activity.RESULT_OK

    private fun smsManager(context: Context): SmsManager =
        if (Build.VERSION.SDK_INT >= 31) {
            context.getSystemService(SmsManager::class.java)
                ?: context.getSystemService(Context.TELEPHONY_SERVICE) as SmsManager
        } else {
            @Suppress("DEPRECATION")
            SmsManager.getDefault()
        }

    private fun status(context: Context, args: JSONObject): JSONObject {
        val o = JSONObject()
            .put(
                "permission_send_sms",
                androidx.core.content.ContextCompat.checkSelfPermission(context, android.Manifest.permission.SEND_SMS) ==
                    android.content.pm.PackageManager.PERMISSION_GRANTED,
            )
            .put("is_default_sms_app", runCatching {
                android.provider.Telephony.Sms.getDefaultSmsPackage(context) == context.packageName
            }.getOrDefault(false))
        if (args.optString("message_id").isNotBlank()) {
            val id = args.getString("message_id")
            o.put("message", receipts[id] ?: JSONObject().put("id", id).put("state", "unknown"))
        } else {
            val recent = JSONArray()
            receipts.values.forEach { recent.put(it) }
            o.put("recent", recent)
        }
        return o
    }

    private fun send(context: Context, args: JSONObject): JSONObject {
        val missing = DevicePermissions.firstMissing(context, listOf(android.Manifest.permission.SEND_SMS))
        if (missing != null) return DevicePermissions.required(context, missing)
        val toArr = args.optJSONArray("to")
        val destinations = when {
            toArr != null -> (0 until toArr.length()).map { toArr.getString(it) }
            args.optString("to").isNotBlank() -> listOf(args.getString("to"))
            else -> return DeviceJson.err("invalid_argument", "to needs one number or an array")
        }
        val body = args.optString("body")
        if (body.isBlank()) return DeviceJson.err("invalid_argument", "body is required")
        ensureReceiver(context)
        val sms = smsManager(context)
        val sent = JSONArray()
        for (dest in destinations) {
            val id = ids.getAndIncrement().toString()
            val parts = sms.divideMessage(body)
            val flags = if (Build.VERSION.SDK_INT >= 23) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val sentPi = PendingIntent.getBroadcast(
                context, id.hashCode() * 2,
                Intent(ACTION_SENT).setPackage(context.packageName).putExtra("message_id", id),
                flags,
            )
            val delPi = PendingIntent.getBroadcast(
                context, id.hashCode() * 2 + 1,
                Intent(ACTION_DELIVERED).setPackage(context.packageName).putExtra("message_id", id),
                flags,
            )
            val entry = JSONObject()
                .put("id", id)
                .put("to", dest)
                .put("parts", parts.size)
                .put("sent_state", "pending")
                .put("delivery_state", "not_requested")
            receipts[id] = entry
            try {
                if (parts.size > 1) {
                    sms.sendMultipartTextMessage(
                        dest, null, parts,
                        ArrayList(List(parts.size) { sentPi }),
                        ArrayList(List(parts.size) { delPi }),
                    )
                } else {
                    sms.sendTextMessage(dest, null, body, sentPi, delPi)
                }
            } catch (t: Throwable) {
                entry.put("sent_state", "failed").put("error", t.message ?: t.javaClass.simpleName)
            }
            sent.put(entry)
        }
        return JSONObject().put("queued", sent).put("next", "Poll message status with message_id for sent and delivery states.")
    }
}
