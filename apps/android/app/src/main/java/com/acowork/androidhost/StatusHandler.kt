package com.acowork.androidhost

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.camera2.CameraManager
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.media.MicrophoneInfo
import android.os.Build
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject

object StatusHandler {
    fun query(context: Context, workDir: String, args: JSONObject): JSONObject {
        val wanted = HashSet<String>()
        val sections = args.optJSONArray("sections")
        if (sections == null || sections.length() == 0) {
            wanted.addAll(
                listOf(
                    "permissions", "features", "cameras", "audio_devices", "microphones", "bluetooth", "usb", "bridge",
                    "battery", "storage", "network", "telephony", "display",
                ),
            )
        } else {
            for (i in 0 until sections.length()) wanted.add(sections.getString(i))
        }
        val data = JSONObject().put("sdk_int", Build.VERSION.SDK_INT)
        if ("permissions" in wanted) data.put("permissions", permissions(context))
        if ("features" in wanted) data.put("features", features(context))
        if ("cameras" in wanted) data.put("cameras", cameras(context))
        if ("audio_devices" in wanted) data.put("audio_devices", audioDevices(context))
        if ("microphones" in wanted) data.put("microphones", microphones(context))
        if ("bluetooth" in wanted) data.put("bluetooth", bluetooth(context))
        if ("usb" in wanted) data.put("usb", usb(context))
        if ("bridge" in wanted) data.put("bridge", DeviceBridge.snapshot())
        if ("battery" in wanted) data.put("battery", battery(context))
        if ("storage" in wanted) data.put("storage", storage(context))
        if ("network" in wanted) data.put("network", network(context))
        if ("telephony" in wanted) data.put("telephony", telephony(context))
        if ("display" in wanted) data.put("display", display(context))
        return DeviceJson.finish("device status", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun permissions(context: Context): JSONObject {
        val names = DevicePermissions.declared()
        val o = JSONObject()
        for (name in names) {
            val granted = ContextCompat.checkSelfPermission(context, name) == PackageManager.PERMISSION_GRANTED
            o.put(name, granted)
        }
        return o
    }

    private fun features(context: Context): JSONObject {
        val pm = context.packageManager
        val names = listOf(
            PackageManager.FEATURE_CAMERA,
            PackageManager.FEATURE_CAMERA_FRONT,
            PackageManager.FEATURE_CAMERA_AUTOFOCUS,
            PackageManager.FEATURE_CAMERA_FLASH,
            PackageManager.FEATURE_MICROPHONE,
            PackageManager.FEATURE_BLUETOOTH,
            PackageManager.FEATURE_BLUETOOTH_LE,
            PackageManager.FEATURE_USB_HOST,
            PackageManager.FEATURE_AUDIO_LOW_LATENCY,
            PackageManager.FEATURE_AUDIO_PRO,
        )
        val o = JSONObject()
        for (name in names) o.put(name, pm.hasSystemFeature(name))
        return o
    }

    private fun cameras(context: Context): JSONArray {
        val manager = context.getSystemService(CameraManager::class.java)
        val arr = JSONArray()
        for (id in manager.cameraIdList) {
            val chars = runCatching { manager.getCameraCharacteristics(id) }.getOrNull()
            val item = JSONObject().put("camera_id", id)
            if (chars != null) item.put("characteristics", CameraRequests.readCharacteristics(chars))
            arr.put(item)
        }
        return arr
    }

    private fun audioDevices(context: Context): JSONArray {
        val am = context.getSystemService(AudioManager::class.java)
        val arr = JSONArray()
        for (device in am.getDevices(AudioManager.GET_DEVICES_ALL)) {
            arr.put(JSONObject()
                .put("id", device.id)
                .put("type", device.type)
                .put("type_name", audioTypeName(device.type))
                .put("product_name", device.productName)
                .put("address", device.address)
                .put("is_source", device.isSource)
                .put("is_sink", device.isSink)
                .put("channel_counts", JSONArray(device.channelCounts.toList()))
                .put("channel_masks", JSONArray(device.channelMasks.toList()))
                .put("channel_index_masks", JSONArray(device.channelIndexMasks.toList()))
                .put("encodings", JSONArray(device.encodings.toList()))
                .put("sample_rates", JSONArray(device.sampleRates.toList())))
        }
        return arr
    }

    private fun microphones(context: Context): JSONArray {
        if (Build.VERSION.SDK_INT < 28) return JSONArray()
        val am = context.getSystemService(AudioManager::class.java)
        val arr = JSONArray()
        val mics: List<MicrophoneInfo> = runCatching { am.microphones }.getOrDefault(emptyList())
        for (mic in mics) {
            arr.put(JSONObject()
                .put("id", mic.id)
                .put("type", mic.type)
                .put("address", mic.address)
                .put("location", mic.location)
                .put("group", mic.group)
                .put("index_in_the_group", mic.indexInTheGroup)
                .put("sensitivity", mic.sensitivity)
                .put("directionality", mic.directionality)
                .put("frequency_response", JSONArray().apply {
                    mic.frequencyResponse?.forEach { pair ->
                        put(JSONArray().put(pair.first).put(pair.second))
                    }
                })
                .put("orientation", JSONArray().apply {
                    val o = mic.orientation
                    if (o != null) put(o.x).put(o.y).put(o.z)
                })
                .put("channel_mapping", JSONArray().apply {
                    mic.channelMapping?.forEach { pair ->
                        put(JSONObject().put("channel", pair.first).put("mapping", pair.second.toString()))
                    }
                }))
        }
        return arr
    }

    private fun bluetooth(context: Context): JSONObject {
        val adapter = context.getSystemService(android.bluetooth.BluetoothManager::class.java).adapter
        if (adapter == null) return JSONObject().put("present", false)
        val o = JSONObject()
            .put("present", true)
            .put("enabled", adapter.isEnabled)
            .put("state", adapter.state)
            .put("name", runCatching { adapter.name }.getOrNull())
            .put("le_supported", context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE))
        val bonded = JSONArray()
        val devices = runCatching { adapter.bondedDevices }.getOrNull()
        if (devices == null) {
            o.put("bonded_error", "permission_required")
        } else {
            for (device in devices) {
                val uuids = JSONArray()
                runCatching { device.uuids }?.getOrNull()?.forEach { uuids.put(it.uuid.toString()) }
                bonded.put(JSONObject()
                    .put("address", device.address)
                    .put("name", runCatching { device.name }.getOrNull())
                    .put("alias", if (Build.VERSION.SDK_INT >= 30) runCatching { device.alias }.getOrNull() else null)
                    .put("type", device.type)
                    .put("bond_state", device.bondState)
                    .put("uuids", uuids))
            }
        }
        o.put("bonded", bonded)
        return o
    }

    private fun usb(context: Context): JSONObject {
        val usb = context.getSystemService(android.hardware.usb.UsbManager::class.java)
        val devices = JSONArray()
        for (device in usb.deviceList.values) {
            var hid = device.deviceClass == android.hardware.usb.UsbConstants.USB_CLASS_HID
            if (!hid) {
                for (i in 0 until device.interfaceCount) {
                    if (device.getInterface(i).interfaceClass == android.hardware.usb.UsbConstants.USB_CLASS_HID) hid = true
                }
            }
            if (!hid) continue
            devices.put(JSONObject()
                .put("device_id", device.deviceId)
                .put("device_name", device.deviceName)
                .put("vendor_id", device.vendorId)
                .put("product_id", device.productId)
                .put("has_permission", usb.hasPermission(device))
                .put("product", runCatching { device.productName }.getOrNull())
                .put("manufacturer", runCatching { device.manufacturerName }.getOrNull()))
        }
        return JSONObject().put("host_feature", context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)).put("devices", devices)
    }

    private fun audioTypeName(type: Int): String = when (type) {
        AudioDeviceInfo.TYPE_BUILTIN_MIC -> "builtin_mic"
        AudioDeviceInfo.TYPE_BUILTIN_SPEAKER -> "builtin_speaker"
        AudioDeviceInfo.TYPE_WIRED_HEADSET -> "wired_headset"
        AudioDeviceInfo.TYPE_WIRED_HEADPHONES -> "wired_headphones"
        AudioDeviceInfo.TYPE_BLUETOOTH_SCO -> "bluetooth_sco"
        AudioDeviceInfo.TYPE_BLUETOOTH_A2DP -> "bluetooth_a2dp"
        AudioDeviceInfo.TYPE_USB_DEVICE -> "usb_device"
        AudioDeviceInfo.TYPE_USB_HEADSET -> "usb_headset"
        else -> type.toString()
    }

    /** Sticky broadcast, read without registering anything. No permission, no side effect. */
    private fun battery(context: Context): JSONObject {
        val intent = context.registerReceiver(null, android.content.IntentFilter(android.content.Intent.ACTION_BATTERY_CHANGED))
            ?: return JSONObject().put("available", false)
        val x = intent.extras ?: return JSONObject().put("available", false)
        val o = JSONObject()
            .put("available", true)
            .put("level", x.getInt("level"))
            .put("scale", x.getInt("scale"))
            .put("status", batteryStatusName(x.getInt("status")))
            .put("plugged", x.getInt("plugged"))
            .put("health", batteryHealthName(x.getInt("health")))
            .put("present", x.getBoolean("present"))
            .put("voltage_mv", x.getInt("voltage"))
            .put("temperature_c", x.getInt("temperature") / 10.0)
            .put("technology", x.getString("technology"))
        val bm = context.getSystemService(android.os.BatteryManager::class.java)
        // getLongProperty reports BATTERY_PROPERTY_UNKNOWN (Long.MIN_VALUE) when the
        // driver does not back the property; pass that through as null, not a fake number.
        fun prop(id: Int): Any {
            val v = bm.getLongProperty(id)
            return if (v == Long.MIN_VALUE) JSONObject.NULL else v
        }
        o.put("charge_counter_uah", prop(android.os.BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER))
            .put("current_now", prop(android.os.BatteryManager.BATTERY_PROPERTY_CURRENT_NOW))
            .put("current_average", prop(android.os.BatteryManager.BATTERY_PROPERTY_CURRENT_AVERAGE))
            .put("energy_counter_nwh", prop(android.os.BatteryManager.BATTERY_PROPERTY_ENERGY_COUNTER))
        if (Build.VERSION.SDK_INT >= 21) {
            val ms = bm.computeChargeTimeRemaining()
            o.put("charge_time_remaining_ms", if (ms < 0) JSONObject.NULL else ms)
        }
        if (Build.VERSION.SDK_INT >= 29 && x.containsKey(android.os.BatteryManager.EXTRA_CYCLE_COUNT)) {
            o.put("cycle_count", x.getInt(android.os.BatteryManager.EXTRA_CYCLE_COUNT))
        }
        return o
    }

    private fun batteryStatusName(status: Int): String = when (status) {
        android.os.BatteryManager.BATTERY_STATUS_UNKNOWN -> "unknown"
        android.os.BatteryManager.BATTERY_STATUS_CHARGING -> "charging"
        android.os.BatteryManager.BATTERY_STATUS_DISCHARGING -> "discharging"
        android.os.BatteryManager.BATTERY_STATUS_NOT_CHARGING -> "not_charging"
        android.os.BatteryManager.BATTERY_STATUS_FULL -> "full"
        else -> "status_$status"
    }

    private fun batteryHealthName(health: Int): String = when (health) {
        android.os.BatteryManager.BATTERY_HEALTH_UNKNOWN -> "unknown"
        android.os.BatteryManager.BATTERY_HEALTH_GOOD -> "good"
        android.os.BatteryManager.BATTERY_HEALTH_OVERHEAT -> "overheat"
        android.os.BatteryManager.BATTERY_HEALTH_DEAD -> "dead"
        android.os.BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE -> "over_voltage"
        android.os.BatteryManager.BATTERY_HEALTH_UNSPECIFIED_FAILURE -> "unspecified_failure"
        android.os.BatteryManager.BATTERY_HEALTH_COLD -> "cold"
        else -> "health_$health"
    }

    private fun storage(context: Context): JSONObject {
        val sm = context.getSystemService(android.os.storage.StorageManager::class.java)
        val arr = JSONArray()
        for (volume in sm.storageVolumes) {
            val item = JSONObject()
                .put("uuid", volume.uuid ?: JSONObject.NULL)
                .put("description", volume.getDescription(context) ?: JSONObject.NULL)
                .put("primary", volume.isPrimary)
                .put("removable", volume.isRemovable)
                .put("emulated", volume.isEmulated)
            if (Build.VERSION.SDK_INT >= 31) item.put("state", volume.state)
            val path = runCatching {
                StorageHandlerVolumePath.of(volume)
            }.getOrNull() ?: android.os.Environment.getExternalStorageDirectory().takeIf { volume.isPrimary }
            if (path != null && path.exists()) {
                val fs = android.os.StatFs(path.path)
                item.put("path", path.path)
                    .put("total_bytes", fs.totalBytes)
                    .put("available_bytes", fs.availableBytes)
                    .put("free_bytes", fs.freeBytes)
            } else {
                item.put("path_unavailable", true)
            }
            arr.put(item)
        }
        return JSONObject().put("volumes", arr)
    }

    private fun network(context: Context): JSONObject {
        val cm = context.getSystemService(android.net.ConnectivityManager::class.java)
        val arr = JSONArray()
        for (net in cm.allNetworks) {
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
            val item = JSONObject()
                .put("network", net.toString())
                .put("transports", transportsOf(caps))
                .put("metered", !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
                .put("temporarily_not_metered", caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_TEMPORARILY_NOT_METERED))
                .put("not_roaming", caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING))
                .put("not_suspended", caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))
                .put("not_vpn", caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
                .put("validated", caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED))
                .put("internet", caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET))
                .put("capabilities", JSONArray(caps.capabilities.toList()))
            if (Build.VERSION.SDK_INT >= 25) {
                item.put("bandwidth_up_kbps", caps.linkUpstreamBandwidthKbps)
                    .put("bandwidth_down_kbps", caps.linkDownstreamBandwidthKbps)
            }
            val props = runCatching { cm.getLinkProperties(net) }.getOrNull()
            if (props != null) {
                item.put("interface", props.interfaceName)
                    .put("addresses", JSONArray(props.linkAddresses.map { it.toString() }))
                    .put("dns_servers", JSONArray(props.dnsServers.map { it.hostAddress ?: "?" }))
                    .put("routes", JSONArray(props.routes.map { it.toString() }))
            }
            arr.put(item)
        }
        val o = JSONObject()
            .put("networks", arr)
            .put("active_network", runCatching { cm.activeNetwork?.toString() }.getOrNull() ?: JSONObject.NULL)
        val tm = context.getSystemService(android.telephony.TelephonyManager::class.java)
        o.put("cell_data_state", dataStateName(tm.dataState))
        o.put("wifi_scan_always_available", runCatching {
            context.getSystemService(android.net.wifi.WifiManager::class.java).isScanAlwaysAvailable
        }.getOrNull() ?: JSONObject.NULL)
        return o
    }

    private fun transportsOf(caps: android.net.NetworkCapabilities): JSONArray {
        val names = ArrayList<String>()
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) names.add("wifi")
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) names.add("cellular")
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_BLUETOOTH)) names.add("bluetooth")
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) names.add("ethernet")
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) names.add("vpn")
        if (Build.VERSION.SDK_INT >= 31 && caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI_AWARE)) names.add("wifi_aware")
        if (Build.VERSION.SDK_INT >= 33 && caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_LOWPAN)) names.add("lowpan")
        return JSONArray(names)
    }

    private fun telephony(context: Context): JSONObject {
        val tm = context.getSystemService(android.telephony.TelephonyManager::class.java)
        val granted = ContextCompat.checkSelfPermission(context, android.Manifest.permission.READ_PHONE_STATE) ==
            PackageManager.PERMISSION_GRANTED
        val o = JSONObject()
            .put("read_phone_state_granted", granted)
            .put("network_operator", runCatching { tm.networkOperator }.getOrNull() ?: JSONObject.NULL)
            .put("network_operator_name", runCatching { tm.networkOperatorName }.getOrNull() ?: JSONObject.NULL)
            .put("sim_operator", runCatching { tm.simOperator }.getOrNull() ?: JSONObject.NULL)
            .put("sim_operator_name", runCatching { tm.simOperatorName }.getOrNull() ?: JSONObject.NULL)
        // On API < 30 dataState/dataNetworkType require READ_PHONE_STATE and vendor
        // builds throw SecurityException from the "public" getters anyway — guard each.
        runCatching { o.put("phone_type", phoneTypeName(tm.phoneType)) }
        runCatching { o.put("data_state", dataStateName(tm.dataState)) }
        runCatching { o.put("data_network_type", networkTypeName(tm.dataNetworkType)) }
        runCatching { o.put("is_network_roaming", tm.isNetworkRoaming) }
        runCatching { o.put("voice_mail_number", tm.voiceMailNumber) }
        if (!granted) {
            o.put("restricted", true)
            o.put("restriction_note", "signal strength and cell info need READ_PHONE_STATE; the rest is the public no-permission surface")
            return o
        }
        val ss = runCatching { tm.allCellInfo ?: emptyList() }.getOrNull()
        if (ss == null) {
            o.put("cell_info_unavailable", true)
            return o
        }
        val cells = JSONArray()
        for (c in ss) {
            // CellInfo.getCellType() is not public API; the class name carries
            // the same information (CellInfoLte -> lte).
            val item = JSONObject()
                .put("type", c.javaClass.simpleName.removePrefix("CellInfo").lowercase())
                .put("registered", c.isRegistered)
                .put("timestamp_ms", c.timestampMillis)
            runCatching {
                val id = c.cellIdentity
                if (id is android.telephony.CellIdentityGsm) item.put("mcc", id.mcc).put("mnc", id.mnc).put("lac", id.lac).put("cid", id.cid)
                if (id is android.telephony.CellIdentityWcdma) item.put("mcc", id.mcc).put("mnc", id.mnc).put("lac", id.lac).put("cid", id.cid)
                if (id is android.telephony.CellIdentityLte) item.put("mcc", id.mcc).put("mnc", id.mnc).put("ci", id.ci).put("pci", id.pci)
                if (id is android.telephony.CellIdentityNr && Build.VERSION.SDK_INT >= 26) {
                    item.put("mcc", id.mccString).put("mnc", id.mncString).put("nci", id.nci).put("pci", id.pci)
                }
            }
            runCatching {
                val sig = c.cellSignalStrength
                item.put("level", sig.level).put("dbm", sig.dbm)
            }
            cells.put(item)
        }
        o.put("cell_info", cells)
        return o
    }

    private fun phoneTypeName(type: Int): String = when (type) {
        android.telephony.TelephonyManager.PHONE_TYPE_NONE -> "none"
        android.telephony.TelephonyManager.PHONE_TYPE_GSM -> "gsm"
        android.telephony.TelephonyManager.PHONE_TYPE_CDMA -> "cdma"
        android.telephony.TelephonyManager.PHONE_TYPE_SIP -> "sip"
        else -> "type_$type"
    }

    private fun dataStateName(state: Int): String = when (state) {
        android.telephony.TelephonyManager.DATA_DISCONNECTED -> "disconnected"
        android.telephony.TelephonyManager.DATA_CONNECTING -> "connecting"
        android.telephony.TelephonyManager.DATA_CONNECTED -> "connected"
        android.telephony.TelephonyManager.DATA_SUSPENDED -> "suspended"
        else -> "state_$state"
    }

    private fun networkTypeName(type: Int): String = when (type) {
        android.telephony.TelephonyManager.NETWORK_TYPE_UNKNOWN -> "unknown"
        android.telephony.TelephonyManager.NETWORK_TYPE_GPRS -> "gprs"
        android.telephony.TelephonyManager.NETWORK_TYPE_EDGE -> "edge"
        android.telephony.TelephonyManager.NETWORK_TYPE_UMTS -> "umts"
        android.telephony.TelephonyManager.NETWORK_TYPE_HSPA -> "hspa"
        android.telephony.TelephonyManager.NETWORK_TYPE_LTE -> "lte"
        android.telephony.TelephonyManager.NETWORK_TYPE_NR -> "nr"
        else -> "type_$type"
    }

    private fun display(context: Context): JSONArray {
        val dm = context.getSystemService(android.hardware.display.DisplayManager::class.java)
        val arr = JSONArray()
        for (d in dm.displays) {
            val metrics = android.util.DisplayMetrics()
            @Suppress("DEPRECATION")
            d.getRealMetrics(metrics)
            val item = JSONObject()
                .put("id", d.displayId)
                .put("name", d.name)
                .put("state", displayStateName(d.state))
                .put("width_px", metrics.widthPixels)
                .put("height_px", metrics.heightPixels)
                .put("density_dpi", metrics.densityDpi)
                .put("rotation", d.rotation)
            val modes = JSONArray()
            for (m in d.supportedModes) {
                val mode = JSONObject()
                    .put("mode_id", m.modeId)
                    .put("width_px", m.physicalWidth)
                    .put("height_px", m.physicalHeight)
                    .put("refresh_rate", m.refreshRate)
                // Vendor forks (EMUI) can drop public-API methods from their
                // framework.jar; a missing field must not sink the whole section.
                runCatching { mode.put("alternative_refresh_rates", JSONArray(m.alternativeRefreshRates.toList())) }
                runCatching { mode.put("hdr_types", JSONArray(m.supportedHdrTypes.toList())) }
                modes.put(mode)
            }
            item.put("modes", modes)
            if (Build.VERSION.SDK_INT >= 24) {
                val hdr = runCatching { d.hdrCapabilities }.getOrNull()
                if (hdr != null) {
                    item.put("hdr_types", JSONArray(hdr.supportedHdrTypes.toList()))
                        .put("desired_max_luminance", hdr.desiredMaxLuminance)
                        .put("desired_max_average_luminance", hdr.desiredMaxAverageLuminance)
                        .put("desired_min_luminance", hdr.desiredMinLuminance)
                }
            }
            arr.put(item)
        }
        return arr
    }

    private fun displayStateName(state: Int): String = when (state) {
        android.view.Display.STATE_OFF -> "off"
        android.view.Display.STATE_ON -> "on"
        android.view.Display.STATE_DOZE -> "doze"
        android.view.Display.STATE_DOZE_SUSPEND -> "doze_suspend"
        android.view.Display.STATE_ON_SUSPEND -> "on_suspend"
        android.view.Display.STATE_VR -> "vr"
        else -> "state_$state"
    }
}

/** StorageVolume has no public path getter; resolve it through the documented
 *  hidden member when present and fail soft — the caller marks the volume
 *  path_unavailable instead of guessing a mount point. */
object StorageHandlerVolumePath {
    fun of(volume: android.os.storage.StorageVolume): java.io.File? = runCatching {
        val method = volume.javaClass.getMethod("getPath")
        val value = method.invoke(volume) as? String
        value?.let { java.io.File(it) }
    }.getOrNull()
}

object DevicePermissions {
    const val EXTRA_PERMISSION = "com.acowork.androidhost.EXTRA_PERMISSION"
    const val EXTRA_USB_DEVICE = "com.acowork.androidhost.EXTRA_USB_DEVICE"
    const val EXTRA_SCREEN = "com.acowork.androidhost.EXTRA_SCREEN"

    fun declared(): List<String> {
        val names = mutableListOf(
            Manifest.permission.CAMERA,
            Manifest.permission.RECORD_AUDIO,
            Manifest.permission.POST_NOTIFICATIONS,
        )
        if (Build.VERSION.SDK_INT >= 31) {
            names.add(Manifest.permission.BLUETOOTH_SCAN)
            names.add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        // android_location is a first-class tool: ask once at onboarding.
        names.add(Manifest.permission.ACCESS_FINE_LOCATION)
        names.add(Manifest.permission.ACCESS_COARSE_LOCATION)
        names.add(Manifest.permission.SEND_SMS)
        names.add(Manifest.permission.READ_CONTACTS)
        names.add(Manifest.permission.WRITE_CONTACTS)
        names.add(Manifest.permission.READ_CALENDAR)
        names.add(Manifest.permission.WRITE_CALENDAR)
        if (Build.VERSION.SDK_INT >= 29) names.add(Manifest.permission.ACTIVITY_RECOGNITION)
        return names
    }

    fun bleScan(): List<String> =
        if (Build.VERSION.SDK_INT >= 31) {
            listOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

    fun bleConnect(): List<String> =
        if (Build.VERSION.SDK_INT >= 31) listOf(Manifest.permission.BLUETOOTH_CONNECT) else emptyList()

    fun firstMissing(context: Context, perms: List<String>): String? =
        perms.firstOrNull {
            ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
        }

    fun required(context: Context, permission: String): JSONObject {
        notify(context, permission, null)
        return DeviceJson.err(
            "permission_required",
            "Grant $permission from the ACoworkNode notification, then retry.",
        )
    }

    fun usb(context: Context, deviceName: String) {
        notify(context, null, deviceName, null)
    }

    fun requiredAccessibility(context: Context): JSONObject {
        notifyAccessibility(context)
        return DeviceJson.err(
            "permission_required",
            "Enable the ACoworkNode accessibility service in Android Settings, then retry. The app cannot turn this on by itself.",
        )
    }

    /**
     * Special-access permissions (WRITE_SETTINGS, notification policy,
     * notification listener) have no runtime dialog. The notification opens
     * the matching system settings screen; MainActivity maps the screen tag.
     */
    fun requiredSpecial(context: Context, screen: String, what: String): JSONObject {
        notify(context, null, null, screen)
        return DeviceJson.err(
            "permission_required",
            "Enable $what in system settings; the ACoworkNode notification opens the page. Retry after.",
        )
    }

    fun requiredNotificationAccess(context: Context): JSONObject =
        requiredSpecial(context, "notification_access", "notification access for ACoworkNode")

    fun notifyNotificationAccess(context: Context) = notify(context, null, null, "notification_access")

    fun requiredProjection(context: Context): JSONObject {
        notifyProjection(context)
        return DeviceJson.err(
            "permission_required",
            "Grant screen capture from the ACoworkNode notification, then retry. Needed for screenshots when Accessibility takeScreenshot is unavailable.",
        )
    }

    fun notifyAccessibility(context: Context) = notify(context, null, null, "accessibility")

    fun notifyProjection(context: Context) = notify(context, null, null, "projection")

    private fun notify(context: Context, permission: String?, usbDevice: String?, screen: String? = null) {
        val channel = "acowork_device"
        if (Build.VERSION.SDK_INT >= 26) {
            val mgr = context.getSystemService(android.app.NotificationManager::class.java)
            if (mgr.getNotificationChannel(channel) == null) {
                mgr.createNotificationChannel(
                    android.app.NotificationChannel(channel, "ACowork device access", android.app.NotificationManager.IMPORTANCE_HIGH),
                )
            }
        }
        val open = android.content.Intent(context, MainActivity::class.java).apply {
            flags = android.content.Intent.FLAG_ACTIVITY_SINGLE_TOP or android.content.Intent.FLAG_ACTIVITY_NEW_TASK
            if (permission != null) putExtra(EXTRA_PERMISSION, permission)
            if (usbDevice != null) putExtra(EXTRA_USB_DEVICE, usbDevice)
            if (screen != null) putExtra(EXTRA_SCREEN, screen)
        }
        val pi = android.app.PendingIntent.getActivity(
            context,
            (permission ?: usbDevice ?: screen ?: "device").hashCode(),
            open,
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
        )
        val text = when {
            screen == "accessibility" -> "Enable ACowork screen control"
            screen == "projection" -> "Allow screen capture"
            usbDevice != null -> "USB device needs permission"
            permission != null -> "Allow $permission"
            else -> "Device permission needed"
        }
        val notification = androidx.core.app.NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("ACowork device tool")
            .setContentText(text)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()
        androidx.core.app.NotificationManagerCompat.from(context).notify(text.hashCode(), notification)
    }
}
