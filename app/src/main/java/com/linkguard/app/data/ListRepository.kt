package com.linkguard.app.data

import android.content.Context
import android.util.Log
import com.linkguard.app.core.Feed
import com.linkguard.app.core.FeedCompiler
import com.linkguard.app.core.Feeds
import com.linkguard.app.core.HashList
import com.linkguard.app.core.NamedList
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Owns the on-device blocklists: copies the bundled seed on first run, memory-maps the lists and
 * refreshes them from the feeds. A refresh never replaces a working list with a broken one: the
 * new file is only swapped in after it downloaded fully and passed a size sanity check.
 */
class ListRepository(private val context: Context, private val settings: Settings) {

    private val dir = File(context.filesDir, "lists").apply { mkdirs() }

    @Volatile private var cache: List<NamedList>? = null

    private val http = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .build()

    private fun fileFor(feed: Feed) = File(dir, "${feed.id}.bin")

    fun lists(): List<NamedList> = cache ?: synchronized(this) {
        cache ?: load().also { cache = it }
    }

    private fun load(): List<NamedList> {
        ensureSeed()
        return Feeds.ALL.mapNotNull { feed ->
            HashList.open(fileFor(feed))?.let { NamedList(feed.id, feed.displayName, it) }
        }
    }

    /** Copies bundled seed lists for feeds that have no downloaded list yet. */
    private fun ensureSeed() {
        val seeds = context.assets.list("seed")?.toSet() ?: emptySet()
        for (feed in Feeds.ALL) {
            val target = fileFor(feed)
            val name = "${feed.id}.bin"
            if (target.exists() || name !in seeds) continue
            val tmp = File(dir, "$name.seed")
            context.assets.open("seed/$name").use { input -> tmp.outputStream().use { input.copyTo(it) } }
            tmp.renameTo(target)
            settings.setFeedStatus(feed.id, FeedStatus(updatedAt = settings.seedTimestamp, entries = (target.length() / 8).toInt(), fromSeed = true))
        }
    }

    fun totalEntries(): Int = lists().sumOf { it.list.size }

    enum class UpdateResult { UPDATED, NOT_MODIFIED, SKIPPED, FAILED }

    /**
     * Refreshes every feed. [unmetered] lets large feeds download; on metered networks they are
     * only fetched when older than three days.
     */
    fun updateAll(unmetered: Boolean, force: Boolean = false): Map<String, UpdateResult> {
        val results = Feeds.ALL.associate { feed -> feed.id to runCatching { update(feed, unmetered, force) }.getOrElse {
            Log.w(TAG, "update ${feed.id} failed", it)
            settings.setFeedStatus(feed.id, settings.feedStatus(feed.id).copy(lastError = it.message ?: it.javaClass.simpleName))
            UpdateResult.FAILED
        } }
        if (results.values.any { it == UpdateResult.UPDATED }) synchronized(this) { cache = null }
        return results
    }

    private fun update(feed: Feed, unmetered: Boolean, force: Boolean): UpdateResult {
        val status = settings.feedStatus(feed.id)
        val url = if (feed.needsAuthKey) {
            val key = settings.urlhausAuthKey.trim()
            if (key.isEmpty()) return UpdateResult.SKIPPED
            feed.url.format(key)
        } else feed.url
        val stale = System.currentTimeMillis() - status.updatedAt > TimeUnit.DAYS.toMillis(3)
        if (feed.large && !unmetered && !stale && !force) return UpdateResult.SKIPPED

        val req = Request.Builder().url(url).header("User-Agent", "LinkGuard-Android/1.0").apply {
            if (!force && status.etag != null && !status.fromSeed) header("If-None-Match", status.etag)
        }.build()
        http.newCall(req).execute().use { resp ->
            if (resp.code == 304) {
                settings.setFeedStatus(feed.id, status.copy(checkedAt = System.currentTimeMillis(), lastError = null))
                return UpdateResult.NOT_MODIFIED
            }
            check(resp.isSuccessful) { "HTTP ${resp.code}" }
            val body = resp.body ?: error("empty body")
            val hashes = body.charStream().buffered().use { FeedCompiler.compile(it, feed.format) }
            check(hashes.size >= feed.minEntries) { "only ${hashes.size} entries – keeping previous list" }
            val count = HashList.write(hashes, fileFor(feed)) // temp file + atomic rename
            val now = System.currentTimeMillis()
            settings.setFeedStatus(feed.id, FeedStatus(updatedAt = now, checkedAt = now, entries = count, etag = resp.header("ETag")))
            return UpdateResult.UPDATED
        }
    }

    companion object { private const val TAG = "LinkGuard" }
}
