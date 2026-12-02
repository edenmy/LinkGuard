package com.linkguard.app.core

import java.io.BufferedReader

enum class FeedFormat {
    /** One URL per line. Matched on the exact URL (host/path[?query]), never the whole domain. */
    URLS,
    /** One domain per line. The domain and all its subdomains are treated as malicious. */
    DOMAINS,
    /** CSV export (abuse.ch). The first quoted field that is an http(s) URL is used. */
    CSV_URLS,
}

data class Feed(
    val id: String,
    val displayName: String,
    val url: String,
    val format: FeedFormat,
    /** Large feeds are only refreshed on unmetered networks (or when very stale). */
    val large: Boolean = false,
    /** Feeds needing a user-supplied key are skipped until one is set. */
    val needsAuthKey: Boolean = false,
    /** Sanity floor: a download with fewer entries is treated as broken and discarded. */
    val minEntries: Int = 10,
)

object Feeds {
    val OPENPHISH = Feed(
        id = "openphish",
        displayName = "OpenPhish",
        url = "https://openphish.com/feed.txt",
        format = FeedFormat.URLS,
        minEntries = 20,
    )
    val PHISHING_DATABASE = Feed(
        id = "phishing_database",
        displayName = "Phishing.Database",
        url = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        format = FeedFormat.DOMAINS,
        large = true,
        minEntries = 1000,
    )
    /** abuse.ch requires a free Auth-Key since Oct 2026 (https://auth.abuse.ch/). */
    val URLHAUS = Feed(
        id = "urlhaus",
        displayName = "URLhaus (abuse.ch)",
        url = "https://urlhaus-api.abuse.ch/v2/files/exports/%s/recent.csv",
        format = FeedFormat.CSV_URLS,
        needsAuthKey = true,
        minEntries = 10,
    )

    val ALL = listOf(OPENPHISH, PHISHING_DATABASE, URLHAUS)
    fun byId(id: String) = ALL.firstOrNull { it.id == id }
}

/** Turns raw feed text into list hashes, using the same keys [LinkChecker] looks up. */
object FeedCompiler {

    fun compile(reader: BufferedReader, format: FeedFormat): LongArray {
        val out = LongArrayBuilder()
        reader.lineSequence().forEach { line ->
            if (line.startsWith("#")) return@forEach
            val entry = if (format == FeedFormat.CSV_URLS) line.trim() else line.substringBefore('#').trim()
            if (entry.isEmpty()) return@forEach
            when (format) {
                FeedFormat.CSV_URLS -> {
                    val field = entry.split(',').map { it.trim().trim('"') }
                        .firstOrNull { it.startsWith("http://") || it.startsWith("https://") } ?: return@forEach
                    val url = UrlCanonicalizer.parse(field) ?: return@forEach
                    out += UrlCanonicalizer.hash(UrlCanonicalizer.urlKey(UrlCanonicalizer.fullKey(url)))
                }
                FeedFormat.URLS -> {
                    val url = UrlCanonicalizer.parse(entry) ?: return@forEach
                    // A feed URL whose path is just "/" means the whole host is the phishing page.
                    out += UrlCanonicalizer.hash(UrlCanonicalizer.urlKey(UrlCanonicalizer.fullKey(url)))
                }
                FeedFormat.DOMAINS -> {
                    // Hosts-file style lines ("0.0.0.0 evil.com") are accepted too.
                    val host = entry.split(Regex("\\s+")).last().lowercase().trimEnd('.')
                    if (!host.contains('.') || host.contains('/')) return@forEach
                    val ascii = runCatching { java.net.IDN.toASCII(host, java.net.IDN.ALLOW_UNASSIGNED) }.getOrNull()
                        ?: return@forEach
                    out += UrlCanonicalizer.hash(UrlCanonicalizer.domainKey(ascii))
                }
            }
        }
        return out.toArray()
    }
}

class LongArrayBuilder {
    private var a = LongArray(1024)
    private var n = 0
    operator fun plusAssign(v: Long) {
        if (n == a.size) a = a.copyOf(a.size * 2)
        a[n++] = v
    }
    fun toArray(): LongArray = a.copyOf(n)
}
