package com.acowork.androidhost

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.GnssStatus
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * LocationManager reads (design 3.4). track is a bounded window: the engine
 * caps a bridge call below the agent loop's 10-minute timeout, so the window
 * is clamped here and the clamp is reported instead of the call being killed.
 * The foreground service carries the location type while tracking.
 */
object LocationHandler {
    private const val MAX_TRACK_MS = 540_000L

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "status" }
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
        val data = when (op) {
            "status" -> status(context, lm)
            "last" -> last(context, lm, args)
            "track" -> track(context, lm, workDir, args, agent)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("location $op", data, workDir, args.optString("out").ifBlank { null })
    }

    private fun granted(context: Context, permission: String): Boolean =
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

    private fun hasAny(context: Context): Boolean =
        granted(context, android.Manifest.permission.ACCESS_FINE_LOCATION) ||
            granted(context, android.Manifest.permission.ACCESS_COARSE_LOCATION)

    private fun providerName(short: String): String = when (short) {
        "gps" -> LocationManager.GPS_PROVIDER
        "network" -> LocationManager.NETWORK_PROVIDER
        "passive" -> LocationManager.PASSIVE_PROVIDER
        else -> short
    }

    private fun status(context: Context, lm: LocationManager): JSONObject {
        val o = JSONObject()
            .put("permission_fine", granted(context, android.Manifest.permission.ACCESS_FINE_LOCATION))
            .put("permission_coarse", granted(context, android.Manifest.permission.ACCESS_COARSE_LOCATION))
        val providers = JSONArray()
        for (p in listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.PASSIVE_PROVIDER)) {
            if (!lm.allProviders.contains(p)) continue
            providers.put(
                JSONObject()
                    .put("provider", p)
                    .put("enabled", runCatching { lm.isProviderEnabled(p) }.getOrDefault(false)),
            )
        }
        o.put("providers", providers)
        o.put("location_switch", runCatching { lm.isProviderEnabled(LocationManager.GPS_PROVIDER) || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER) }.getOrDefault(false))
        return o
    }

    @SuppressLint("MissingPermission")
    private fun last(context: Context, lm: LocationManager, args: JSONObject): JSONObject {
        if (!hasAny(context)) {
            return DevicePermissions.required(context, android.Manifest.permission.ACCESS_FINE_LOCATION)
        }
        val wanted = args.optString("provider")
        val names = if (wanted.isNotBlank()) listOf(providerName(wanted)) else lm.allProviders.toList()
        val fixes = JSONArray()
        for (n in names) {
            val loc = runCatching { lm.getLastKnownLocation(n) }.getOrNull() ?: continue
            fixes.put(locationJson(loc))
        }
        return JSONObject().put("fixes", fixes)
    }

    @SuppressLint("MissingPermission")
    private fun track(context: Context, lm: LocationManager, workDir: String, args: JSONObject, agent: String): JSONObject {
        if (!hasAny(context)) {
            return DevicePermissions.required(context, android.Manifest.permission.ACCESS_FINE_LOCATION)
        }
        var durationMs = args.optLong("duration_ms", 60_000L).coerceAtLeast(1_000L)
        val clamped = durationMs > MAX_TRACK_MS
        if (clamped) durationMs = MAX_TRACK_MS
        val minInterval = args.optLong("min_interval_ms", 1_000L).coerceAtLeast(200L)
        val minDistance = args.optDouble("min_distance_m", 0.0).coerceAtLeast(0.0)
        val requested = providerName(args.optString("provider", "gps"))
        // GPS needs the fine permission; a coarse-only grant answers with network.
        val provider = if (requested == LocationManager.GPS_PROVIDER &&
            !granted(context, android.Manifest.permission.ACCESS_FINE_LOCATION)
        ) {
            LocationManager.NETWORK_PROVIDER
        } else {
            requested
        }
        if (!lm.allProviders.contains(provider) || !runCatching { lm.isProviderEnabled(provider) }.getOrDefault(false)) {
            return DeviceJson.err(
                "provider_disabled",
                "$provider is not available or switched off. status shows the provider table; the user must enable it on the device.",
            )
        }

        val samples = Collections.synchronizedList(mutableListOf<Location>())
        val lastGnss = java.util.concurrent.atomic.AtomicReference<GnssStatus?>(null)
        val thread = HandlerThread("acowork-track")
        thread.start()
        val handler = Handler(thread.looper)
        val done = CountDownLatch(1)
        val listener = object : LocationListener {
            override fun onLocationChanged(location: Location) {
                samples.add(location)
            }

            @Deprecated("kept for the interface on API < 29 callers")
            override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
            override fun onProviderEnabled(provider: String) {}
            override fun onProviderDisabled(provider: String) {}
        }
        val gnssCallback = if (Build.VERSION.SDK_INT >= 24 && provider == LocationManager.GPS_PROVIDER) {
            object : GnssStatus.Callback() {
                override fun onSatelliteStatusChanged(status: GnssStatus) {
                    lastGnss.set(status)
                }
            }
        } else {
            null
        }
        DeviceBridge.pushKind("location")
        try {
            lm.requestLocationUpdates(provider, minInterval, minDistance.toFloat(), listener, handler.looper)
            if (gnssCallback != null) {
                runCatching { lm.registerGnssStatusCallback(gnssCallback, handler) }
            }
            done.await(durationMs, TimeUnit.MILLISECONDS)
        } finally {
            runCatching { lm.removeUpdates(listener) }
            if (gnssCallback != null) runCatching { lm.unregisterGnssStatusCallback(gnssCallback) }
            DeviceBridge.popKind("location")
            thread.quitSafely()
        }

        val out = JSONObject()
            .put("provider", provider)
            .put("requested_provider", requested)
            .put("duration_ms", durationMs)
            .put("clamped", clamped)
            .put("count", samples.size)
        val arr = JSONArray()
        synchronized(samples) { samples.forEach { arr.put(locationJson(it)) } }
        out.put("samples", arr)
        lastGnss.get()?.let { out.put("satellites", gnssJson(it)) }
        return out
    }

    private fun locationJson(loc: Location): JSONObject {
        val o = JSONObject()
            .put("provider", loc.provider ?: JSONObject.NULL)
            .put("lat", loc.latitude)
            .put("lon", loc.longitude)
            .put("accuracy_m", loc.accuracy.toDouble())
            .put("time_ms", loc.time)
            .put("elapsed_realtime_ns", loc.elapsedRealtimeNanos)
        if (loc.hasAltitude()) o.put("altitude_m", loc.altitude)
        if (loc.hasSpeed()) o.put("speed_mps", loc.speed.toDouble())
        if (loc.hasBearing()) o.put("bearing_deg", loc.bearing.toDouble())
        if (Build.VERSION.SDK_INT >= 26) {
            if (loc.hasVerticalAccuracy()) o.put("vertical_accuracy_m", loc.verticalAccuracyMeters.toDouble())
        }
        if (Build.VERSION.SDK_INT >= 18) o.put("mock", loc.isFromMockProvider)
        return o
    }

    private fun gnssJson(s: GnssStatus): JSONObject {
        val list = JSONArray()
        for (i in 0 until s.satelliteCount) {
            list.put(
                JSONObject()
                    .put("svid", s.getSvid(i))
                    .put("cn0_dbhz", s.getCn0DbHz(i))
                    .put("elevation_deg", s.getElevationDegrees(i))
                    .put("azimuth_deg", s.getAzimuthDegrees(i))
                    .put("used_in_fix", s.usedInFix(i))
                    .apply {
                        if (Build.VERSION.SDK_INT >= 26) put("carrier_freq_hz", s.getCarrierFrequencyHz(i).toDouble())
                    },
            )
        }
        return JSONObject()
            .put("count", s.satelliteCount)
            .put("used_in_fix", (0 until s.satelliteCount).count { s.usedInFix(it) })
            .put("satellites", list)
    }
}
