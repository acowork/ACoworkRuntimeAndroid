package com.acowork.androidhost

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.ContactsContract
import org.json.JSONArray
import org.json.JSONObject

/**
 * Contacts provider (design 3.10). Reads aggregate the structured Data tables
 * per contact; writes go through the public ContactsContract columns only and
 * are audited by id and action, never by content (DeviceBridge strips the
 * content fields).
 */
object ContactsHandler {
    private const val READ = android.Manifest.permission.READ_CONTACTS
    private const val WRITE = android.Manifest.permission.WRITE_CONTACTS

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "query" }
        val missing = DevicePermissions.firstMissing(
            context,
            if (op == "add" || op == "update" || op == "delete") listOf(READ, WRITE) else listOf(READ),
        )
        if (missing != null) return DevicePermissions.required(context, missing)
        val data = when (op) {
            "query" -> query(context, args)
            "get" -> get(context, args)
            "add" -> add(context, args)
            "update" -> update(context, args)
            "delete" -> delete(context, args)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("contacts $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun query(context: Context, args: JSONObject): JSONObject {
        val limit = args.optInt("limit", 50).coerceIn(1, 500)
        val filter = args.optString("filter")
        val accountName = args.optString("account_name")
        val accountType = args.optString("account_type")
        val ids = mutableListOf<String>()
        val selection = StringBuilder()
        val selArgs = mutableListOf<String>()
        if (filter.isNotBlank()) {
            selection.append("(DISPLAY_NAME LIKE ? OR DATA1 LIKE ?)")
            selArgs += "%$filter%"
            selArgs += "%$filter%"
        }
        if (accountName.isNotBlank() && accountType.isNotBlank()) {
            if (selection.isNotEmpty()) selection.append(" AND ")
            selection.append("(ACCOUNT_NAME = ? AND ACCOUNT_TYPE = ?)")
            selArgs += accountName
            selArgs += accountType
        }
        context.contentResolver.query(
            ContactsContract.Data.CONTENT_URI,
            arrayOf(ContactsContract.Data.CONTACT_ID),
            selection.toString().ifBlank { null },
            selArgs.toTypedArray().ifEmpty { null },
            "${ContactsContract.Contacts._ID} DESC",
        )?.use { c ->
            var last = ""
            while (c.moveToNext() && ids.size < limit * 40) {
                val id = c.getString(0)
                if (id != last) {
                    ids.add(id)
                    last = id
                }
            }
        }
        // ids repeat per data row; dedupe preserving order, cap by limit.
        val unique = ids.distinct().take(limit)
        val contacts = JSONArray()
        for (id in unique) {
            contacts.put(loadContact(context, id))
        }
        return JSONObject().put("count", contacts.length()).put("contacts", contacts)
    }

    private fun get(context: Context, args: JSONObject): JSONObject {
        val id = args.optString("contact_id")
        if (id.isBlank()) return DeviceJson.err("invalid_argument", "contact_id is required")
        val o = loadContact(context, id)
        if (o.optString("display_name") == "") return DeviceJson.err("not_found", "no contact $id")
        o.put("raw_contacts", rawContacts(context, id))
        return o
    }

    private fun loadContact(context: Context, id: String): JSONObject {
        val o = JSONObject().put("contact_id", id)
        context.contentResolver.query(
            ContactsContract.Contacts.CONTENT_URI,
            arrayOf(
                ContactsContract.Contacts.DISPLAY_NAME,
                ContactsContract.Contacts.STARRED,
                ContactsContract.Contacts.PHOTO_URI,
            ),
            "${ContactsContract.Contacts._ID} = ?",
            arrayOf(id),
            null,
        )?.use { c ->
            if (c.moveToFirst()) {
                o.put("display_name", c.getString(0) ?: "")
                o.put("starred", c.getInt(1) != 0)
                o.put("photo_uri", c.getString(2) ?: JSONObject.NULL)
            }
        }
        val phones = JSONArray()
        val emails = JSONArray()
        val groups = JSONArray()
        val postals = JSONArray()
        val orgs = JSONArray()
        context.contentResolver.query(
            ContactsContract.Data.CONTENT_URI,
            null,
            "${ContactsContract.Data.CONTACT_ID} = ?",
            arrayOf(id),
            null,
        )?.use { c ->
            val mime = c.getColumnIndex(ContactsContract.Data.MIMETYPE)
            while (c.moveToNext()) {
                when (c.getString(mime)) {
                    ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE -> phones.put(
                        dataJson(c, ContactsContract.CommonDataKinds.Phone.TYPE, ContactsContract.CommonDataKinds.Phone.LABEL)
                            .put("number", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER))),
                    )
                    ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE -> emails.put(
                        dataJson(c, ContactsContract.CommonDataKinds.Email.TYPE, ContactsContract.CommonDataKinds.Email.LABEL)
                            .put("address", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.Email.ADDRESS))),
                    )
                    ContactsContract.CommonDataKinds.StructuredPostal.CONTENT_ITEM_TYPE -> postals.put(
                        dataJson(c, ContactsContract.CommonDataKinds.StructuredPostal.TYPE, ContactsContract.CommonDataKinds.StructuredPostal.LABEL)
                            .put("formatted", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.StructuredPostal.FORMATTED_ADDRESS)) ?: JSONObject.NULL)
                            .put("street", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.StructuredPostal.STREET)) ?: JSONObject.NULL)
                            .put("city", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.StructuredPostal.CITY)) ?: JSONObject.NULL)
                            .put("region", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.StructuredPostal.REGION)) ?: JSONObject.NULL)
                            .put("postcode", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.StructuredPostal.POSTCODE)) ?: JSONObject.NULL)
                            .put("country", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.StructuredPostal.COUNTRY)) ?: JSONObject.NULL),
                    )
                    ContactsContract.CommonDataKinds.Organization.CONTENT_ITEM_TYPE -> orgs.put(
                        dataJson(c, ContactsContract.CommonDataKinds.Organization.TYPE, ContactsContract.CommonDataKinds.Organization.TITLE)
                            .put("company", c.getString(c.getColumnIndex(ContactsContract.CommonDataKinds.Organization.COMPANY)) ?: JSONObject.NULL),
                    )
                    ContactsContract.CommonDataKinds.Note.CONTENT_ITEM_TYPE -> {}
                }
            }
        }
        val groupRowIds = mutableListOf<String>()
        context.contentResolver.query(
            ContactsContract.Data.CONTENT_URI,
            arrayOf(ContactsContract.CommonDataKinds.GroupMembership.GROUP_ROW_ID),
            "${ContactsContract.Data.CONTACT_ID} = ? AND ${ContactsContract.Data.MIMETYPE} = ?",
            arrayOf(id, ContactsContract.CommonDataKinds.GroupMembership.CONTENT_ITEM_TYPE),
            null,
        )?.use { c ->
            while (c.moveToNext()) c.getString(0)?.let { groupRowIds.add(it) }
        }
        if (groupRowIds.isNotEmpty()) {
            context.contentResolver.query(
                ContactsContract.Groups.CONTENT_URI,
                arrayOf(ContactsContract.Groups.TITLE),
                "${ContactsContract.Groups._ID} IN (${groupRowIds.joinToString(",")})",
                null,
                null,
            )?.use { c ->
                while (c.moveToNext()) c.getString(0)?.let { groups.put(it) }
            }
        }
        o.put("phones", phones).put("emails", emails).put("postals", postals)
            .put("organizations", orgs).put("groups", groups)
        return o
    }

    private fun dataJson(c: android.database.Cursor, typeCol: String, labelCol: String): JSONObject {
        val typeIdx = c.getColumnIndex(typeCol)
        val labelIdx = c.getColumnIndex(labelCol)
        return JSONObject()
            .put("type", if (typeIdx >= 0 && !c.isNull(typeIdx)) c.getInt(typeIdx) else JSONObject.NULL)
            .put("label", if (labelIdx >= 0 && !c.isNull(labelIdx)) c.getString(labelIdx) else JSONObject.NULL)
            .put("data_id", c.getString(c.getColumnIndex(ContactsContract.Data._ID)))
    }

    private fun rawContacts(context: Context, contactId: String): JSONArray {
        val arr = JSONArray()
        context.contentResolver.query(
            ContactsContract.RawContacts.CONTENT_URI,
            arrayOf(ContactsContract.RawContacts._ID, ContactsContract.RawContacts.ACCOUNT_NAME, ContactsContract.RawContacts.ACCOUNT_TYPE),
            "${ContactsContract.RawContacts.CONTACT_ID} = ?",
            arrayOf(contactId),
            null,
        )?.use { c ->
            while (c.moveToNext()) {
                arr.put(
                    JSONObject()
                        .put("raw_contact_id", c.getString(0))
                        .put("account_name", c.getString(1) ?: JSONObject.NULL)
                        .put("account_type", c.getString(2) ?: JSONObject.NULL),
                )
            }
        }
        return arr
    }

    private fun add(context: Context, args: JSONObject): JSONObject {
        val name = args.optString("display_name")
        if (name.isBlank()) return DeviceJson.err("invalid_argument", "display_name is required")
        val rawId = context.contentResolver.insert(
            ContactsContract.RawContacts.CONTENT_URI,
            android.content.ContentValues().apply {
                args.optString("account_name").takeIf { it.isNotBlank() }?.let {
                    put(ContactsContract.RawContacts.ACCOUNT_NAME, it)
                    put(ContactsContract.RawContacts.ACCOUNT_TYPE, args.optString("account_type"))
                }
            },
        ) ?: return DeviceJson.err("insert_failed", "raw contact insert returned null")
        val rawIdStr = rawId.lastPathSegment ?: return DeviceJson.err("insert_failed", "no raw id")
        writeData(context, rawIdStr, args)
        val contactId = contactIdForRaw(context, rawIdStr)
        return JSONObject().put("raw_contact_id", rawIdStr).put("contact_id", contactId ?: JSONObject.NULL)
    }

    private fun update(context: Context, args: JSONObject): JSONObject {
        val rawId = args.optString("raw_contact_id")
        if (rawId.isBlank()) return DeviceJson.err("invalid_argument", "raw_contact_id is required")
        val name = args.optString("display_name")
        if (name.isNotBlank()) {
            context.contentResolver.update(
                ContactsContract.Data.CONTENT_URI,
                android.content.ContentValues().apply {
                    put(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, name)
                },
                "${ContactsContract.Data.RAW_CONTACT_ID} = ? AND ${ContactsContract.Data.MIMETYPE} = ?",
                arrayOf(rawId, ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE),
            )
        }
        writeData(context, rawId, args)
        return JSONObject().put("updated", rawId)
    }

    private fun writeData(context: Context, rawId: String, args: JSONObject) {
        val name = args.optString("display_name")
        if (name.isNotBlank()) {
            context.contentResolver.insert(
                ContactsContract.Data.CONTENT_URI,
                android.content.ContentValues().apply {
                    put(ContactsContract.Data.RAW_CONTACT_ID, rawId)
                    put(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE)
                    put(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, name)
                },
            )
        }
        for ((arr, kind) in listOf(
            "phones" to "phone",
            "emails" to "email",
        )) {
            val items = args.optJSONArray(arr) ?: continue
            for (i in 0 until items.length()) {
                val item = items.getJSONObject(i)
                val values = android.content.ContentValues().apply {
                    put(ContactsContract.Data.RAW_CONTACT_ID, rawId)
                    when (kind) {
                        "phone" -> {
                            put(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE)
                            put(ContactsContract.CommonDataKinds.Phone.NUMBER, item.optString("number"))
                            put(ContactsContract.CommonDataKinds.Phone.TYPE, item.optInt("type", ContactsContract.CommonDataKinds.Phone.TYPE_MOBILE))
                        }
                        "email" -> {
                            put(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE)
                            put(ContactsContract.CommonDataKinds.Email.ADDRESS, item.optString("address"))
                            put(ContactsContract.CommonDataKinds.Email.TYPE, item.optInt("type", ContactsContract.CommonDataKinds.Email.TYPE_HOME))
                        }
                    }
                }
                context.contentResolver.insert(ContactsContract.Data.CONTENT_URI, values)
            }
        }
    }

    private fun contactIdForRaw(context: Context, rawId: String): String? {
        context.contentResolver.query(
            ContactsContract.RawContacts.CONTENT_URI,
            arrayOf(ContactsContract.RawContacts.CONTACT_ID),
            "${ContactsContract.RawContacts._ID} = ?",
            arrayOf(rawId),
            null,
        )?.use { c ->
            if (c.moveToFirst()) return c.getString(0)
        }
        return null
    }

    private fun delete(context: Context, args: JSONObject): JSONObject {
        val rawId = args.optString("raw_contact_id")
        val contactId = args.optString("contact_id")
        when {
            rawId.isNotBlank() -> {
                val n = context.contentResolver.delete(
                    ContactsContract.RawContacts.CONTENT_URI,
                    "${ContactsContract.RawContacts._ID} = ?",
                    arrayOf(rawId),
                )
                return JSONObject().put("deleted_raw_contacts", n)
            }
            contactId.isNotBlank() -> {
                // The Contacts table is aggregated; deleting a contact means
                // deleting its raw contacts (provider answers 0 otherwise).
                val rawIds = mutableListOf<String>()
                context.contentResolver.query(
                    ContactsContract.RawContacts.CONTENT_URI,
                    arrayOf(ContactsContract.RawContacts._ID),
                    "${ContactsContract.RawContacts.CONTACT_ID} = ?",
                    arrayOf(contactId),
                    null,
                )?.use { c ->
                    while (c.moveToNext()) rawIds.add(c.getString(0))
                }
                var n = 0
                for (r in rawIds) {
                    n += context.contentResolver.delete(
                        ContactsContract.RawContacts.CONTENT_URI,
                        "${ContactsContract.RawContacts._ID} = ?",
                        arrayOf(r),
                    )
                }
                return JSONObject().put("deleted_raw_contacts", n)
            }
            else -> return DeviceJson.err("invalid_argument", "raw_contact_id or contact_id is required")
        }
    }
}
