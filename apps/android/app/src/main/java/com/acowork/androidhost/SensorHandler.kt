package com.acowork.androidhost

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * SensorManager surface (design 3.3). `read` samples a window; `stream_*`
 * keeps a live registration per agent, events appended as JSONL under
 * device-captures. Two streams per agent; a sensor held by another agent
 * is busy, not stolen.
 */
object SensorHandler {
    private class Stream(
        val id: String,
        val agent: String,
        val sensor: Sensor,
        val file: File,
        val listener: SensorEventListener,
    ) {
        var events = 0L
        @Volatile var stopped = false
    }

    private val streams = ConcurrentHashMap<String, Stream>()
    private var thread: HandlerThread? = null
    private var worker: Handler? = null

    private fun worker(): Handler = synchronized(this) {
        if (worker == null) {
            thread = HandlerThread("acowork-sensor").also { it.start() }
            worker = Handler(thread!!.looper)
        }
        worker!!
    }

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val sm = context.getSystemService(SensorManager::class.java)
        val op = args.optString("op").ifBlank { "list" }
        val data = when (op) {
            "list" -> JSONObject().put("sensors", list(sm))
            "read" -> read(context, sm, args)
            "stream_start" -> streamStart(context, sm, workDir, args, agent)
            "stream_stop" -> streamStop(sm, args, agent)
            "stream_status" -> streamStatus(workDir, args, agent)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("sensor $op", data, workDir, args.optString("output").ifBlank { null })
    }

    private fun list(sm: SensorManager): JSONArray {
        val arr = JSONArray()
        for (s in sm.getSensorList(Sensor.TYPE_ALL)) arr.put(describe(s))
        return arr
    }

    private fun describe(s: Sensor): JSONObject {
        val o = JSONObject()
            .put("id", s.id)
            .put("name", s.name)
            .put("string_type", if (android.os.Build.VERSION.SDK_INT >= 20) s.stringType else "type_" + s.type)
            .put("type", s.type)
            .put("vendor", s.vendor)
            .put("version", s.version)
            .put("range", s.maximumRange)
            .put("resolution", s.resolution)
            .put("power", s.power)
            .put("min_delay", s.minDelay)
            .put("max_delay", if (android.os.Build.VERSION.SDK_INT >= 21) s.maxDelay else JSONObject.NULL)
            .put("fifo_size", s.fifoReservedEventCount)
            .put("fifo_max_event_count", s.fifoMaxEventCount)
            .put("is_wakeup", if (android.os.Build.VERSION.SDK_INT >= 18) s.isWakeUpSensor else false)
            .put("is_dynamic_sensor", if (android.os.Build.VERSION.SDK_INT >= 21) s.isDynamicSensor else false)
            .put("reported_mode", s.reportingMode)
        if (android.os.Build.VERSION.SDK_INT >= 24) o.put("highest_direct_report_rate_level", s.highestDirectReportRateLevel)
        // Sensor#getUuid is public from API 31; older jars hide it, so the call
        // goes through reflection and fails soft into an absent field.
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            runCatching {
                val m = s.javaClass.getMethod("getUuid")
                o.put("uuid", m.invoke(s).toString())
            }
        }
        return o
    }

    private fun select(sm: SensorManager, key: String): Sensor? =
        sm.getSensorList(Sensor.TYPE_ALL).firstOrNull {
            (android.os.Build.VERSION.SDK_INT >= 20 && it.stringType.equals(key, ignoreCase = true)) ||
                it.name.contains(key, ignoreCase = true) ||
                ("type_" + it.type) == key
        }

    private fun needsActivityPermission(s: Sensor): Boolean =
        s.type == 39 || // Sensor.TYPE_ACTIVITY_RECOGNITION (API 29; not in this compile jar)
            s.type == Sensor.TYPE_STEP_DETECTOR ||
            s.type == Sensor.TYPE_STEP_COUNTER ||
            (android.os.Build.VERSION.SDK_INT >= 33 && s.type == 44) // Sensor.TYPE_ON_BODY_DETECTED (API 33; not in this compile jar)

    private fun read(context: Context, sm: SensorManager, args: JSONObject): JSONObject {
        val keys = ArrayList<String>()
        args.optString("sensor").takeIf { it.isNotBlank() }?.let { keys.add(it) }
        args.optJSONArray("types")?.let { t -> for (i in 0 until t.length()) keys.add(t.getString(i)) }
        if (keys.isEmpty()) throw IllegalArgumentException("read needs sensor or types")
        val sensors = keys.mapNotNull { select(sm, it) }
        if (sensors.isEmpty()) throw IllegalArgumentException("no sensor matches $keys")
        val blocked = sensors.firstOrNull {
            needsActivityPermission(it) &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.ACTIVITY_RECOGNITION) != PackageManager.PERMISSION_GRANTED
        }
        if (blocked != null) return DevicePermissions.required(context, Manifest.permission.ACTIVITY_RECOGNITION)
        val windowMs = args.optInt("window_ms", 1000).coerceIn(50, 30_000)
        val events = JSONArray()
        val latch = CountDownLatch(1)
        val h = worker()
        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) { events.put(eventJson(event)) }
            override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) = Unit
        }
        var registered = 0
        for (s in sensors) if (sm.registerListener(listener, s, SensorManager.SENSOR_DELAY_NORMAL, h)) registered++
        if (registered == 0) throw IllegalStateException("registerListener failed for every selected sensor")
        try {
            latch.await(windowMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            sm.unregisterListener(listener)
        }
        return JSONObject()
            .put("window_ms", windowMs)
            .put("sensors", JSONArray(sensors.map { it.stringTypeOrId() }))
            .put("events", events)
            .put("event_count", events.length())
    }

    private fun eventJson(e: SensorEvent): JSONObject {
        val o = JSONObject()
            .put("sensor", e.sensor.id)
            .put("sensor_name", e.sensor.name)
            .put("type", e.sensor.type)
            .put("timestamp", e.timestamp)
            .put("accuracy", e.accuracy)
            .put("values", JSONArray(e.values.toList()))
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            // SensorEvent#getVendorType is API 31; absent from this compile jar.
            runCatching {
                val m = e.javaClass.getMethod("getVendorType")
                o.put("vendor_type", m.invoke(e))
            }
        }
        return o
    }

    private fun streamStart(context: Context, sm: SensorManager, workDir: String, args: JSONObject, agent: String): JSONObject {
        val key = args.optString("sensor").ifBlank { throw IllegalArgumentException("stream_start needs sensor") }
        val sensor = select(sm, key) ?: throw IllegalArgumentException("no sensor matches $key")
        if (needsActivityPermission(sensor) &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACTIVITY_RECOGNITION) != PackageManager.PERMISSION_GRANTED
        ) {
            return DevicePermissions.required(context, Manifest.permission.ACTIVITY_RECOGNITION)
        }
        val wakeUp = args.optBoolean("wake_up", false)
        // Prefer the wake-up variant; when the HAL has none, fall back to the
        // normal sensor and say so in the result rather than failing the call.
        val target = if (wakeUp) sm.getDefaultSensor(sensor.type, true) ?: sensor else sensor
        val wakeUpApplied = wakeUp && target.id != sensor.id
        val held = streams.values.firstOrNull { it.sensor.id == target.id && !it.stopped }
        if (held != null && held.agent != agent) {
            throw DeviceBusyException(DeviceBridge.busyMessage("sensor ${target.stringTypeOrId()}", held.agent))
        }
        if (held != null && held.agent == agent) {
            return JSONObject().put("id", held.id).put("already_running", true).put("path", held.file.path)
        }
        if (streams.values.filter { it.agent == agent && !it.stopped }.size >= 2) {
            throw IllegalArgumentException("two streams per agent is the cap; stop one first")
        }
        val sampling = when (args.optString("sampling").ifBlank { "normal" }) {
            "normal" -> SensorManager.SENSOR_DELAY_NORMAL
            "ui" -> SensorManager.SENSOR_DELAY_UI
            "game" -> SensorManager.SENSOR_DELAY_GAME
            "fastest" -> SensorManager.SENSOR_DELAY_FASTEST
            else -> throw IllegalArgumentException("unknown sampling ${args.optString("sampling")}")
        }
        val maxLatencyUs = (args.optInt("max_report_latency_ms", 0) * 1000).coerceAtLeast(0)
        val id = UUID.randomUUID().toString()
        val dir = File(File(workDir).canonicalFile, "device-captures").apply { mkdirs() }
        val file = File(dir, "sensor-${target.stringTypeOrId()}-$id.jsonl")
        val writer = FileWriter(file, true)
        val stream = Stream(id, agent, target, file, object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                if (streamStopped(id)) return
                synchronized(writer) {
                    writer.write(eventJson(event).toString())
                    writer.write("\n")
                    writer.flush()
                }
                streams[id]?.events = (streams[id]?.events ?: 0L) + 1
            }
            override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) = Unit
        })
        streams[id] = stream
        if (!sm.registerListener(stream.listener, target, sampling, maxLatencyUs, worker())) {
            streams.remove(id)
            throw IllegalStateException("registerListener refused the stream")
        }
        return JSONObject()
            .put("id", id)
            .put("sensor", target.stringTypeOrId())
            .put("sampling", args.optString("sampling").ifBlank { "normal" })
            .put("max_report_latency_ms", maxLatencyUs / 1000)
            .put("wake_up_applied", wakeUpApplied)
            .put("path", file.path)
    }

    private fun streamStopped(id: String): Boolean = streams[id]?.stopped == true

    private fun streamStop(sm: SensorManager, args: JSONObject, agent: String): JSONObject {
        val id = args.optString("id").ifBlank { throw IllegalArgumentException("stream_stop needs id") }
        val stream = streams[id] ?: return DeviceJson.err("not_found", "no stream $id")
        if (stream.agent != agent) throw DeviceBusyException(DeviceBridge.busyMessage("sensor stream", stream.agent))
        sm.unregisterListener(stream.listener)
        stream.stopped = true
        streams.remove(id)
        return JSONObject()
            .put("stopped", true)
            .put("id", id)
            .put("events", stream.events)
            .put("path", stream.file.path)
    }

    private fun streamStatus(workDir: String, args: JSONObject, agent: String): JSONObject {
        val id = args.optString("id")
        val mine = streams.values.filter { it.agent == agent && !it.stopped }
        if (id.isNotBlank()) {
            val stream = mine.firstOrNull { it.id == id } ?: return DeviceJson.err("not_found", "no stream $id for this agent")
            return streamJson(stream)
        }
        return JSONObject().put("streams", JSONArray(mine.map { streamJson(it) }))
    }

    private fun streamJson(s: Stream): JSONObject {
        val size = if (s.file.exists()) s.file.length() else 0L
        return JSONObject()
            .put("id", s.id)
            .put("sensor", s.sensor.stringTypeOrId())
            .put("events", s.events)
            .put("path", s.file.path)
            .put("size_bytes", size)
            .put("sha256", if (size > 0) DeviceJson.sha256File(s.file) else JSONObject.NULL)
    }

    private fun Sensor.stringTypeOrId(): String =
        if (android.os.Build.VERSION.SDK_INT >= 20) stringType else "type_$type"

    // Keep the unused-import checker happy about helpers that only exist on newer APIs.
    @Suppress("unused")
    private fun nowStamp(): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSZ", Locale.US).format(Date())
}
