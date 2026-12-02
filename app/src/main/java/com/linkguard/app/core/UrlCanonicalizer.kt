package com.linkguard.app.core

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.security.MessageDigest

/**
 * Strict URL parsing and canonicalization.
 *
 * OkHttp's [HttpUrl] follows the WHATWG URL rules that real browsers use (backslashes become
 * slashes, hosts are lower-cased and IDN-encoded, percent-encoding is normalized), so what we
 * check is what the browser will actually load. We forward the re-serialized URL, never the raw
 * input string.
 */
object UrlCanonicalizer {

    private const val MAX_UNWRAP_HOPS = 5

    /** Parse an http/https URL. A bare "example.com/x" is accepted and treated as http. */
    fun parse(raw: String): HttpUrl? {
        val s = raw.trim().replace(Regex("[\\u0000-\\u001F\\u007F]"), "")
        if (s.isEmpty()) return null
        val lower = s.lowercase()
        if (lower.startsWith("http://") || lower.startsWith("https://")) return s.toHttpUrlOrNull()
        if (Regex("^[a-z][a-z0-9+.-]*:").containsMatchIn(lower) && !Regex("^[^/:]+:\\d").containsMatchIn(lower)) {
            return null // some other scheme (javascript:, intent:, file: ...)
        }
        return "http://$s".toHttpUrlOrNull()
    }

    /** Host without a leading "www." – used for list matching only. */
    fun matchHost(url: HttpUrl): String = stripWww(url.host)

    fun stripWww(host: String): String =
        host.lowercase().trimEnd('.').let { if (it.startsWith("www.") && it.count { c -> c == '.' } >= 2) it.removePrefix("www.") else it }

    /** host[:port]/path (trailing slash trimmed). Scheme is ignored on purpose. */
    fun hostPathKey(url: HttpUrl): String {
        val port = if (url.port != HttpUrl.defaultPort(url.scheme)) ":${url.port}" else ""
        return matchHost(url) + port + url.encodedPath.trimEnd('/')
    }

    /** host[:port]/path?query – fragment is dropped (never sent to the server). */
    fun fullKey(url: HttpUrl): String {
        val q = url.encodedQuery
        return hostPathKey(url) + if (q.isNullOrEmpty()) "" else "?$q"
    }

    /**
     * Unwraps well-known redirector links (google.com/url?q=..., l.facebook.com/l.php?u=...,
     * Outlook SafeLinks ...). Returns the chain starting with the original URL; nested wrappers are
     * followed up to [MAX_UNWRAP_HOPS].
     */
    fun unwrapChain(url: HttpUrl): List<HttpUrl> {
        val chain = mutableListOf(url)
        var current = url
        repeat(MAX_UNWRAP_HOPS) {
            val next = unwrapOnce(current) ?: return chain
            if (chain.any { it == next }) return chain
            chain += next
            current = next
        }
        return chain
    }

    private fun unwrapOnce(url: HttpUrl): HttpUrl? {
        val host = url.host
        val path = url.encodedPath
        val param: String? = when {
            (host == "google.com" || host.endsWith(".google.com") || host.matches(Regex("(www\\.)?google\\.[a-z.]+"))) &&
                path == "/url" -> url.queryParameter("q") ?: url.queryParameter("url")
            host in setOf("l.facebook.com", "lm.facebook.com", "l.messenger.com", "l.instagram.com", "l.threads.net") ->
                url.queryParameter("u")
            (host == "www.youtube.com" || host == "youtube.com" || host == "m.youtube.com") && path == "/redirect" ->
                url.queryParameter("q")
            host.endsWith(".safelinks.protection.outlook.com") -> url.queryParameter("url")
            host == "slack-redir.net" && path == "/link" -> url.queryParameter("url")
            host == "out.reddit.com" -> url.queryParameter("url")
            host == "www.linkedin.com" && path == "/redir/redirect" -> url.queryParameter("url")
            host == "href.li" -> url.encodedQuery
            host == "vk.com" && path == "/away.php" -> url.queryParameter("to")
            else -> null
        }
        return param?.let { parse(it) }
    }

    /** 64-bit list key: first 8 bytes of SHA-256. Collisions at 1M entries are ~1e-7. */
    fun hash(key: String): Long {
        val d = digest.get()!!.digest(key.toByteArray(Charsets.UTF_8))
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (d[i].toLong() and 0xFF)
        return v
    }

    private val digest = ThreadLocal.withInitial { MessageDigest.getInstance("SHA-256") }

    fun domainKey(host: String) = "d:" + stripWww(host)
    fun urlKey(key: String) = "u:$key"
}
