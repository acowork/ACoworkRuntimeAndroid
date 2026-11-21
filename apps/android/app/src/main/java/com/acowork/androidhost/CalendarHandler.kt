package com.acowork.androidhost

import android.content.ContentProviderOperation
import android.content.ContentUris
import android.content.Context
import android.provider.CalendarContract
import org.json.JSONArray
import org.json.JSONObject

/**
 * Calendar provider (design 3.11). add/update/delete pass the public Events
 * columns through plus the attendees and reminders sub-tables, applied as one
 * ContentProviderOperation batch per event so a half-written event cannot
 * strand.
 */
object CalendarHandler {
    private const val READ = android.Manifest.permission.READ_CALENDAR
    private const val WRITE = android.Manifest.permission.WRITE_CALENDAR

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "list_calendars" }
        val missing = DevicePermissions.firstMissing(
            context,
            if (op == "add" || op == "update" || op == "delete") listOf(READ, WRITE) else listOf(READ),
        )
        if (missing != null) return DevicePermissions.required(context, missing)
        val data = when (op) {
            "list_calendars" -> listCalendars(context)
            "query" -> query(context, args)
            "add" -> add(context, args)
            "update" -> update(context, args)
            "delete" -> delete(context, args)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("calendar $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun listCalendars(context: Context): JSONObject {
        val arr = JSONArray()
        context.contentResolver.query(
            CalendarContract.Calendars.CONTENT_URI,
            arrayOf(
                CalendarContract.Calendars._ID,
                CalendarContract.Calendars.CALENDAR_DISPLAY_NAME,
                CalendarContract.Calendars.ACCOUNT_NAME,
                CalendarContract.Calendars.ACCOUNT_TYPE,
                CalendarContract.Calendars.VISIBLE,
                CalendarContract.Calendars.SYNC_EVENTS,
                CalendarContract.Calendars.CALENDAR_TIME_ZONE,
                CalendarContract.Calendars.CALENDAR_COLOR,
            ),
            null,
            null,
            null,
        )?.use { c ->
            while (c.moveToNext()) {
                arr.put(
                    JSONObject()
                        .put("calendar_id", c.getString(0))
                        .put("display_name", c.getString(1) ?: JSONObject.NULL)
                        .put("account_name", c.getString(2) ?: JSONObject.NULL)
                        .put("account_type", c.getString(3) ?: JSONObject.NULL)
                        .put("visible", c.getInt(4) != 0)
                        .put("sync_events", c.getInt(5) != 0)
                        .put("timezone", c.getString(6) ?: JSONObject.NULL)
                        .put("color", if (c.isNull(7)) JSONObject.NULL else Integer.toHexString(c.getInt(7))),
                )
            }
        }
        return JSONObject().put("count", arr.length()).put("calendars", arr)
    }

    private fun query(context: Context, args: JSONObject): JSONObject {
        val limit = args.optInt("limit", 50).coerceIn(1, 500)
        val sel = StringBuilder()
        val selArgs = mutableListOf<String>()
        args.optString("calendar_id").takeIf { it.isNotBlank() }?.let {
            sel.append("${CalendarContract.Events.CALENDAR_ID} = ?")
            selArgs += it
        }
        if (args.has("from") || args.has("to")) {
            if (sel.isNotEmpty()) sel.append(" AND ")
            val from = args.optLong("from", 0)
            val to = args.optLong("to", Long.MAX_VALUE)
            sel.append("${CalendarContract.Events.DTSTART} >= ? AND ${CalendarContract.Events.DTSTART} <= ?")
            selArgs += from.toString()
            selArgs += to.toString()
        }
        val events = JSONArray()
        context.contentResolver.query(
            CalendarContract.Events.CONTENT_URI,
            arrayOf(
                CalendarContract.Events._ID,
                CalendarContract.Events.CALENDAR_ID,
                CalendarContract.Events.TITLE,
                CalendarContract.Events.DESCRIPTION,
                CalendarContract.Events.EVENT_LOCATION,
                CalendarContract.Events.DTSTART,
                CalendarContract.Events.DTEND,
                CalendarContract.Events.ALL_DAY,
                CalendarContract.Events.RRULE,
                CalendarContract.Events.DURATION,
                CalendarContract.Events.STATUS,
                CalendarContract.Events.AVAILABILITY,
                CalendarContract.Events.EVENT_TIMEZONE,
            ),
            sel.toString().ifBlank { null },
            selArgs.toTypedArray().ifEmpty { null },
            "${CalendarContract.Events.DTSTART} ASC LIMIT $limit",
        )?.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0)
                val o = JSONObject()
                    .put("event_id", id)
                    .put("calendar_id", c.getString(1))
                    .put("title", c.getString(2) ?: JSONObject.NULL)
                    .put("description", c.getString(3) ?: JSONObject.NULL)
                    .put("location", c.getString(4) ?: JSONObject.NULL)
                    .put("start_ms", c.getLong(5))
                    .put("end_ms", if (c.isNull(6)) JSONObject.NULL else c.getLong(6))
                    .put("all_day", c.getInt(7) != 0)
                    .put("rrule", c.getString(8) ?: JSONObject.NULL)
                    .put("duration", c.getString(9) ?: JSONObject.NULL)
                    .put("status", c.getInt(10))
                    .put("availability", c.getInt(11))
                    .put("timezone", c.getString(12) ?: JSONObject.NULL)
                o.put("attendees", subTable(context, CalendarContract.Attendees.CONTENT_URI, CalendarContract.Attendees.EVENT_ID, id) { row ->
                    JSONObject()
                        .put("name", row.getString(row.getColumnIndex(ContactsColumns.DISPLAY_NAME)) ?: JSONObject.NULL)
                        .put("email", row.getString(row.getColumnIndex(CalendarContract.Attendees.ATTENDEE_EMAIL)) ?: JSONObject.NULL)
                        .put("relationship", row.getInt(row.getColumnIndex(CalendarContract.Attendees.ATTENDEE_RELATIONSHIP)))
                        .put("type", row.getInt(row.getColumnIndex(CalendarContract.Attendees.ATTENDEE_TYPE)))
                        .put("response", row.getInt(row.getColumnIndex(CalendarContract.Attendees.ATTENDEE_STATUS)))
                })
                o.put("reminders", subTable(context, CalendarContract.Reminders.CONTENT_URI, CalendarContract.Reminders.EVENT_ID, id) { row ->
                    JSONObject()
                        .put("minutes", row.getInt(row.getColumnIndex(CalendarContract.Reminders.MINUTES)))
                        .put("method", row.getInt(row.getColumnIndex(CalendarContract.Reminders.METHOD)))
                })
                events.put(o)
            }
        }
        return JSONObject().put("count", events.length()).put("events", events)
    }

    /** Contacts display-name column, only used for attendee rendering. */
    private object ContactsColumns {
        const val DISPLAY_NAME = CalendarContract.Attendees.ATTENDEE_NAME
    }

    private fun subTable(
        context: Context,
        uri: android.net.Uri,
        idColumn: String,
        eventId: String,
        map: (android.database.Cursor) -> JSONObject,
    ): JSONArray {
        val arr = JSONArray()
        context.contentResolver.query(uri, null, "$idColumn = ?", arrayOf(eventId), null)?.use { c ->
            while (c.moveToNext()) arr.put(map(c))
        }
        return arr
    }

    private fun add(context: Context, args: JSONObject): JSONObject {
        val calId = args.optString("calendar_id")
        val start = if (args.has("start_ms")) args.getLong("start_ms") else return DeviceJson.err("invalid_argument", "start_ms is required")
        if (calId.isBlank()) return DeviceJson.err("invalid_argument", "calendar_id is required")
        val ops = ArrayList<ContentProviderOperation>()
        val eventBuilder = ContentProviderOperation.newInsert(CalendarContract.Events.CONTENT_URI)
            .withValue(CalendarContract.Events.CALENDAR_ID, calId.toLong())
            .withValue(CalendarContract.Events.DTSTART, start)
            .withValue(CalendarContract.Events.EVENT_TIMEZONE, java.util.TimeZone.getDefault().id)
        applyEventFields(eventBuilder, args, withTimezone = false)
        val endIdx = ops.size
        ops.add(eventBuilder.build())
        addSubTables(ops, args, endIdx)
        val results = try {
            context.contentResolver.applyBatch(CalendarContract.AUTHORITY, ops)
        } catch (t: Throwable) {
            return DeviceJson.err("write_failed", "could not write to the calendar provider: ${t.message}")
        }
        val eventUri = results.getOrNull(endIdx)?.uri
        return JSONObject().put("event_id", eventUri?.lastPathSegment ?: JSONObject.NULL)
    }

    private fun update(context: Context, args: JSONObject): JSONObject {
        val id = args.optString("event_id")
        if (id.isBlank()) return DeviceJson.err("invalid_argument", "event_id is required")
        val builder = ContentProviderOperation.newUpdate(ContentUris.withAppendedId(CalendarContract.Events.CONTENT_URI, id.toLong()))
        applyEventFields(builder, args, withTimezone = true)
        val ops = arrayListOf(builder.build())
        if (args.has("attendees") || args.has("reminders")) {
            // Sub-tables are replaced wholesale: delete then re-insert.
            ops.add(
                ContentProviderOperation.newDelete(CalendarContract.Attendees.CONTENT_URI)
                    .withSelection("${CalendarContract.Attendees.EVENT_ID} = ?", arrayOf(id)).build(),
            )
            ops.add(
                ContentProviderOperation.newDelete(CalendarContract.Reminders.CONTENT_URI)
                    .withSelection("${CalendarContract.Reminders.EVENT_ID} = ?", arrayOf(id)).build(),
            )
            val fakeIdx = -1 // sub-tables reference the literal event id
            addSubTablesLiteral(ops, args, id, fakeIdx)
        }
        val results = runCatching { context.contentResolver.applyBatch(CalendarContract.AUTHORITY, ops) }
            .getOrElse { return DeviceJson.err("write_failed", "could not update the event: ${it.message}") }
        return JSONObject().put("updated", id).put("operations", results.size)
    }

    private fun delete(context: Context, args: JSONObject): JSONObject {
        val id = args.optString("event_id")
        if (id.isBlank()) return DeviceJson.err("invalid_argument", "event_id is required")
        val n = runCatching {
            context.contentResolver.delete(ContentUris.withAppendedId(CalendarContract.Events.CONTENT_URI, id.toLong()), null, null)
        }.getOrElse { return DeviceJson.err("write_failed", "could not delete the event: ${it.message}") }
        return JSONObject().put("deleted", n)
    }

    private fun applyEventFields(builder: ContentProviderOperation.Builder, args: JSONObject, withTimezone: Boolean) {
        if (args.has("title")) builder.withValue(CalendarContract.Events.TITLE, args.getString("title"))
        if (args.has("description")) builder.withValue(CalendarContract.Events.DESCRIPTION, args.getString("description"))
        if (args.has("location")) builder.withValue(CalendarContract.Events.EVENT_LOCATION, args.getString("location"))
        if (args.has("end_ms")) builder.withValue(CalendarContract.Events.DTEND, args.getLong("end_ms"))
        if (args.has("all_day")) builder.withValue(CalendarContract.Events.ALL_DAY, if (args.getBoolean("all_day")) 1 else 0)
        if (args.has("rrule")) builder.withValue(CalendarContract.Events.RRULE, args.getString("rrule"))
        if (args.has("duration")) builder.withValue(CalendarContract.Events.DURATION, args.getString("duration"))
        if (args.has("status")) builder.withValue(CalendarContract.Events.STATUS, args.getInt("status"))
        if (args.has("availability")) builder.withValue(CalendarContract.Events.AVAILABILITY, args.getInt("availability"))
        if (withTimezone && args.has("timezone")) builder.withValue(CalendarContract.Events.EVENT_TIMEZONE, args.getString("timezone"))
    }

    private fun addSubTables(ops: ArrayList<ContentProviderOperation>, args: JSONObject, eventIdx: Int) {
        args.optJSONArray("attendees")?.let { arr ->
            for (i in 0 until arr.length()) {
                val a = arr.getJSONObject(i)
                ops.add(
                    ContentProviderOperation.newInsert(CalendarContract.Attendees.CONTENT_URI)
                        .withValueBackReference(CalendarContract.Attendees.EVENT_ID, eventIdx)
                        .withValue(CalendarContract.Attendees.ATTENDEE_NAME, a.optString("name"))
                        .withValue(CalendarContract.Attendees.ATTENDEE_EMAIL, a.optString("email"))
                        .withValue(CalendarContract.Attendees.ATTENDEE_RELATIONSHIP, a.optInt("relationship", 1))
                        .withValue(CalendarContract.Attendees.ATTENDEE_TYPE, a.optInt("type", 2))
                        .build(),
                )
            }
        }
        args.optJSONArray("reminders")?.let { arr ->
            for (i in 0 until arr.length()) {
                val r = arr.getJSONObject(i)
                ops.add(
                    ContentProviderOperation.newInsert(CalendarContract.Reminders.CONTENT_URI)
                        .withValueBackReference(CalendarContract.Reminders.EVENT_ID, eventIdx)
                        .withValue(CalendarContract.Reminders.MINUTES, r.optInt("minutes", 10))
                        .withValue(CalendarContract.Reminders.METHOD, r.optInt("method", CalendarContract.Reminders.METHOD_ALERT))
                        .build(),
                )
            }
        }
    }

    private fun addSubTablesLiteral(ops: ArrayList<ContentProviderOperation>, args: JSONObject, eventId: String, unused: Int) {
        args.optJSONArray("attendees")?.let { arr ->
            for (i in 0 until arr.length()) {
                val a = arr.getJSONObject(i)
                ops.add(
                    ContentProviderOperation.newInsert(CalendarContract.Attendees.CONTENT_URI)
                        .withValue(CalendarContract.Attendees.EVENT_ID, eventId.toLong())
                        .withValue(CalendarContract.Attendees.ATTENDEE_NAME, a.optString("name"))
                        .withValue(CalendarContract.Attendees.ATTENDEE_EMAIL, a.optString("email"))
                        .withValue(CalendarContract.Attendees.ATTENDEE_RELATIONSHIP, a.optInt("relationship", 1))
                        .withValue(CalendarContract.Attendees.ATTENDEE_TYPE, a.optInt("type", 2))
                        .build(),
                )
            }
        }
        args.optJSONArray("reminders")?.let { arr ->
            for (i in 0 until arr.length()) {
                val r = arr.getJSONObject(i)
                ops.add(
                    ContentProviderOperation.newInsert(CalendarContract.Reminders.CONTENT_URI)
                        .withValue(CalendarContract.Reminders.EVENT_ID, eventId.toLong())
                        .withValue(CalendarContract.Reminders.MINUTES, r.optInt("minutes", 10))
                        .withValue(CalendarContract.Reminders.METHOD, r.optInt("method", CalendarContract.Reminders.METHOD_ALERT))
                        .build(),
                )
            }
        }
    }
}
