package com.acowork.androidhost

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import android.speech.tts.TextToSpeech
import android.speech.tts.Voice
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * TTS and STT (design 3.5). Both engines are system ones; nothing is uploaded
 * by this tool. STT shares the microphone lock with audio record so two
 * captures can never overlap, and it holds the microphone foreground-service
 * type while listening.
 */
object SpeechHandler {
    private val ttsRef = AtomicReference<TextToSpeech?>(null)
    private val ttsLock = Any()

    fun handle(context: Context, workDir: String, args: JSONObject, agent: String): JSONObject {
        val op = args.optString("op").ifBlank { "tts_status" }
        val data = when (op) {
            "tts_status" -> ttsStatus(context)
            "tts_speak" -> ttsSpeak(context, args)
            "tts_stop" -> ttsStop(context)
            "stt_status" -> sttStatus(context)
            "stt_recognize" -> sttRecognize(context, args, agent)
            else -> throw IllegalArgumentException("unknown op $op")
        }
        return DeviceJson.finish("speech $op", data, workDir, args.optString("output").ifBlank { null })
    }

    // ---- TTS ----

    private fun localeOf(args: JSONObject): Locale? {
        val lang = args.optString("language").ifBlank { return null }
        val country = args.optString("country")
        val variant = args.optString("variant")
        return if (country.isNotBlank()) Locale(lang, country, variant) else Locale(lang)
    }

    private fun ensureTts(context: Context): TextToSpeech? {
        ttsRef.get()?.let { return it }
        synchronized(ttsLock) {
            ttsRef.get()?.let { return it }
            val latch = CountDownLatch(1)
            val status = AtomicInteger(-1)
            val engine = TextToSpeech(context.applicationContext) { s ->
                status.set(s)
                latch.countDown()
            }
            if (!latch.await(5, TimeUnit.SECONDS) || status.get() != TextToSpeech.SUCCESS) {
                runCatching { engine.shutdown() }
                return null
            }
            ttsRef.set(engine)
            return engine
        }
    }

    private fun ttsStatus(context: Context): JSONObject {
        val engine = ensureTts(context)
            ?: return DeviceJson.err("no_engine", "no text-to-speech engine is available on this device")
        val o = JSONObject()
            .put("initialized", true)
            .put("default_locale", engine.language?.toLanguageTag() ?: JSONObject.NULL)
        val voices = JSONArray()
        runCatching { engine.voices }.getOrNull()?.forEach { v ->
            val entry = JSONObject()
                .put("name", v.name)
                .put("locale", v.locale.toLanguageTag())
                .put("quality", v.quality)
                .put("network_required", v.isNetworkConnectionRequired)
            voices.put(entry)
        }
        o.put("voices", voices)
        return o
    }

    private fun ttsSpeak(context: Context, args: JSONObject): JSONObject {
        val engine = ensureTts(context)
            ?: return DeviceJson.err("no_engine", "no text-to-speech engine is available on this device")
        val text = args.optString("text")
        if (text.isBlank()) return DeviceJson.err("invalid_argument", "text is required")
        localeOf(args)?.let { loc ->
            val avail = runCatching { engine.isLanguageAvailable(loc) }.getOrDefault(TextToSpeech.LANG_NOT_SUPPORTED)
            if (avail == TextToSpeech.LANG_MISSING_DATA || avail == TextToSpeech.LANG_NOT_SUPPORTED) {
                return DeviceJson.err("language_unavailable", "the engine has no data for ${loc.toLanguageTag()}")
            }
            engine.language = loc
        }
        if (args.has("speech_rate")) engine.setSpeechRate(args.getDouble("speech_rate").toFloat().coerceIn(0.1f, 3f))
        if (args.has("pitch")) engine.setPitch(args.getDouble("pitch").toFloat().coerceIn(0.1f, 3f))
        val queue = if (args.optString("queue_mode") == "add") TextToSpeech.QUEUE_ADD else TextToSpeech.QUEUE_FLUSH
        val utteranceId = args.optString("utterance_id").ifBlank { "acowork-${System.currentTimeMillis()}" }
        val params = if (args.has("volume")) {
            Bundle().apply { putFloat(TextToSpeech.Engine.KEY_PARAM_VOLUME, args.getDouble("volume").toFloat().coerceIn(0f, 1f)) }
        } else {
            null
        }
        return speakAndWait(engine, text, queue, utteranceId, params, args.optBoolean("sync", false))
    }

    private fun speakAndWait(
        engine: TextToSpeech,
        text: String,
        queue: Int,
        utteranceId: String,
        params: Bundle?,
        sync: Boolean,
    ): JSONObject {
        val done = if (sync) CountDownLatch(1) else null
        val outcome = AtomicReference<String?>(null)
        if (sync) {
            engine.setOnUtteranceProgressListener(object : android.speech.tts.UtteranceProgressListener() {
                override fun onStart(id: String?) {}
                override fun onDone(id: String?) {
                    if (id == utteranceId) {
                        outcome.set("completed")
                        done?.countDown()
                    }
                }

                @Deprecated("interface requires it")
                override fun onError(id: String?) {
                    if (id == utteranceId) {
                        outcome.set("engine_error")
                        done?.countDown()
                    }
                }

                override fun onError(id: String?, errorCode: Int) {
                    if (id == utteranceId) {
                        outcome.set("engine_error_$errorCode")
                        done?.countDown()
                    }
                }
            })
        }
        val r = engine.speak(text, queue, params, utteranceId)
        if (r != TextToSpeech.SUCCESS) {
            return DeviceJson.err("speak_failed", "the engine refused the request (code $r)")
        }
        val o = JSONObject().put("speaking", true).put("utterance_id", utteranceId)
        if (sync) {
            // The engine timeout gives 90s; stop waiting at 60s of speech.
            val finished = done!!.await(60, TimeUnit.SECONDS)
            o.put("sync", true)
            o.put("outcome", if (finished) outcome.get() ?: "completed" else "timeout")
            if (!finished) runCatching { engine.stop() }
        }
        return o
    }

    private fun ttsStop(context: Context): JSONObject {
        val engine = ttsRef.get() ?: return JSONObject().put("stopped", false)
        engine.stop()
        return JSONObject().put("stopped", true)
    }

    private fun runOnMain(main: Handler, block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            block()
            return
        }
        val latch = CountDownLatch(1)
        var failure: Throwable? = null
        main.post {
            try {
                block()
            } catch (t: Throwable) {
                failure = t
            } finally {
                latch.countDown()
            }
        }
        if (!latch.await(5, TimeUnit.SECONDS)) throw IllegalStateException("main thread did not run the block in 5s")
        failure?.let { throw it }
    }

    // ---- STT ----

    private fun sttStatus(context: Context): JSONObject {
        val pm = context.packageManager
        val resolve = pm.queryIntentActivities(Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH), 0)
        val recognizers = JSONArray()
        resolve.forEach { r ->
            recognizers.put(JSONObject().put("package", r.activityInfo.packageName).put("activity", r.activityInfo.name))
        }
        return JSONObject()
            .put("available", !resolve.isEmpty())
            .put("recognizers", recognizers)
            .put("permission_record_audio", ContextCompat.checkSelfPermission(context, android.Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED)
    }

    @SuppressLint("MissingPermission")
    private fun sttRecognize(context: Context, args: JSONObject, agent: String): JSONObject {
        val missing = DevicePermissions.firstMissing(context, listOf(android.Manifest.permission.RECORD_AUDIO))
        if (missing != null) return DevicePermissions.required(context, missing)
        if (!SpeechRecognizer.isRecognitionAvailable(context)) {
            return DeviceJson.err("no_engine", "no speech recognizer is installed on this device")
        }
        if (!DeviceBridge.tryAcquireMic(agent)) {
            return DeviceJson.err("busy", DeviceBridge.busyMessage("microphone", DeviceBridge.micHolder()))
        }
        val durationMs = args.optLong("duration_ms", 5_000L).coerceIn(1_000L, 60_000L)
        val maxResults = args.optInt("max_results", 3).coerceIn(1, 10)
        val results = java.util.concurrent.CopyOnWriteArrayList<JSONObject>()
        val error = AtomicReference<String?>(null)
        val done = CountDownLatch(1)
        val main = Handler(Looper.getMainLooper())
        var recognizer: SpeechRecognizer? = null
        DeviceBridge.pushKind("microphone")
        try {
            runOnMain(main) {
                recognizer = SpeechRecognizer.createSpeechRecognizer(context.applicationContext)
            }
            val rec = recognizer ?: return DeviceJson.err("no_engine", "recognizer could not be created")
            val listener = object : RecognitionListener {
                override fun onReadyForSpeech(params: Bundle?) {}
                override fun onBeginningOfSpeech() {}
                override fun onRmsChanged(rmsdB: Float) {}
                override fun onBufferReceived(buffer: ByteArray?) {}
                override fun onEndOfSpeech() {}
                override fun onError(code: Int) {
                    error.compareAndSet(null, sttErrorName(code))
                    done.countDown()
                }

                override fun onResults(bundle: Bundle?) {
                    collect(bundle)
                    done.countDown()
                }

                override fun onPartialResults(partialResults: Bundle?) {
                    collect(partialResults)
                }

                override fun onEvent(eventType: Int, params: Bundle?) {}

                private fun collect(bundle: Bundle?) {
                    val list = bundle?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION) ?: return
                    val confs = bundle.getFloatArray(SpeechRecognizer.CONFIDENCE_SCORES)
                    for (i in list.indices) {
                        results.add(
                            JSONObject()
                                .put("transcript", list[i])
                                .apply { confs?.let { put("confidence", it[i].toDouble()) } },
                        )
                    }
                }
            }
            val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
                putExtra(
                    RecognizerIntent.EXTRA_LANGUAGE_MODEL,
                    if (args.optBoolean("free_form", true)) {
                        RecognizerIntent.LANGUAGE_MODEL_FREE_FORM
                    } else {
                        RecognizerIntent.LANGUAGE_MODEL_WEB_SEARCH
                    },
                )
                putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, maxResults)
                putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true)
                localeOf(args)?.let { putExtra(RecognizerIntent.EXTRA_LANGUAGE, it.toLanguageTag()) }
                if (args.has("audio_source")) putExtra(RecognizerIntent.EXTRA_AUDIO_SOURCE, args.getInt("audio_source"))
            }
            runOnMain(main) { rec.setRecognitionListener(listener) }
            runOnMain(main) { rec.startListening(intent) }
            // Let the recognizer use the full window, then stop and wait for
            // the final result a little longer before giving up.
            Thread.sleep(durationMs)
            runOnMain(main) { rec.stopListening() }
            if (!done.await(8, TimeUnit.SECONDS)) {
                error.compareAndSet(null, "timeout")
            }
        } finally {
            val r = recognizer
            if (r != null) runOnMain(main) { r.destroy() }
            DeviceBridge.popKind("microphone")
            DeviceBridge.releaseMic()
        }
        val out = JSONObject()
            .put("duration_ms", durationMs)
            .put("results", JSONArray(results))
        error.get()?.let {
            // A window that simply heard nothing is a normal empty result.
            if (it == "no_match" || it == "speech_timeout") out.put("note", it) else out.put("error_note", it)
        }
        return out
    }

    private fun sttErrorName(code: Int): String = when (code) {
        SpeechRecognizer.ERROR_AUDIO -> "audio_error"
        SpeechRecognizer.ERROR_CLIENT -> "client_error"
        SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS -> "insufficient_permissions"
        SpeechRecognizer.ERROR_NETWORK -> "network_error"
        SpeechRecognizer.ERROR_NETWORK_TIMEOUT -> "network_timeout"
        SpeechRecognizer.ERROR_NO_MATCH -> "no_match"
        SpeechRecognizer.ERROR_RECOGNIZER_BUSY -> "recognizer_busy"
        SpeechRecognizer.ERROR_SERVER -> "server_error"
        SpeechRecognizer.ERROR_SPEECH_TIMEOUT -> "speech_timeout"
        else -> "error_$code"
    }
}
