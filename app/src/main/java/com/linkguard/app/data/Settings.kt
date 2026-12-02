package com.linkguard.app.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class FeedStatus(
    val updatedAt: Long = 0,
    val checkedAt: Long = 0,
    val entries: Int = 0,
    val etag: String? = null,
    val fromSeed: Boolean = false,
    val lastError: String? = null,
)

class Settings(private val context: Context) {
    private val prefs = context.getSharedPreferences("linkguard", Context.MODE_PRIVATE)

    /** Package of the real browser links are forwarded to. */
    var targetBrowser: String?
        get() = prefs.getString("target_browser", null)
        set(v) = prefs.edit().putString("target_browser", v).apply()

    /** Opt-in: follow URL-shortener redirects (sends a HEAD request to the shortener). */
    var expandShorteners: Boolean
        get() = prefs.getBoolean("expand_shorteners", false)
        set(v) = prefs.edit().putBoolean("expand_shorteners", v).apply()

    var urlhausAuthKey: String
        get() = prefs.getString("urlhaus_key", "") ?: ""
        set(v) = prefs.edit().putString("urlhaus_key", v.trim()).apply()

    var allowedHosts: Set<String>
        get() = prefs.getStringSet("allowed_hosts", emptySet())!!.toSet()
        set(v) = prefs.edit().putStringSet("allowed_hosts", v).apply()

    /** When the bundled seed lists were generated (written by the seed generator). */
    val seedTimestamp: Long get() = runCatching {
        context.assets.open("seed/timestamp.txt").bufferedReader().use { it.readText().trim().toLong() }
    }.getOrDefault(0L)

    fun feedStatus(id: String): FeedStatus {
        val s = prefs.getString("feed_$id", null) ?: return FeedStatus()
        return runCatching {
            val o = JSONObject(s)
            FeedStatus(
                updatedAt = o.optLong("updatedAt"), checkedAt = o.optLong("checkedAt"), entries = o.optInt("entries"),
                etag = o.optString("etag").ifEmpty { null }, fromSeed = o.optBoolean("fromSeed"),
                lastError = o.optString("lastError").ifEmpty { null },
            )
        }.getOrDefault(FeedStatus())
    }

    fun setFeedStatus(id: String, st: FeedStatus) {
        val o = JSONObject().put("updatedAt", st.updatedAt).put("checkedAt", st.checkedAt).put("entries", st.entries)
            .put("etag", st.etag ?: "").put("fromSeed", st.fromSeed).put("lastError", st.lastError ?: "")
        prefs.edit().putString("feed_$id", o.toString()).apply()
    }
}

data class HistoryEntry(val time: Long, val url: String, val level: String, val action: String, val detail: String)

/** Small append-only log of warned/blocked links (capped). Stays on the device. */
class History(context: Context) {
    private val file = File(context.filesDir, "history.json")
    private val max = 200

    @Synchronized fun all(): List<HistoryEntry> = runCatching {
        val arr = JSONArray(file.readText())
        (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            HistoryEntry(o.getLong("t"), o.getString("u"), o.getString("l"), o.getString("a"), o.optString("d"))
        }
    }.getOrDefault(emptyList())

    @Synchronized fun add(e: HistoryEntry) {
        val list = (listOf(e) + all()).take(max)
        val arr = JSONArray()
        list.forEach { arr.put(JSONObject().put("t", it.time).put("u", it.url).put("l", it.level).put("a", it.action).put("d", it.detail)) }
        val tmp = File(file.parentFile, "history.json.tmp")
        tmp.writeText(arr.toString())
        tmp.renameTo(file)
    }

    @Synchronized fun clear() { file.delete() }
}
