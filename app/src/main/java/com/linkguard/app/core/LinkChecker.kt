package com.linkguard.app.core

import okhttp3.HttpUrl
import java.net.IDN

enum class Level { SAFE, SUSPICIOUS, MALICIOUS, UNCHECKED, INVALID }

data class Verdict(
    val level: Level,
    /** Re-serialized original URL – this is what gets forwarded to the browser. */
    val url: HttpUrl?,
    /** Where the link really leads after unwrapping redirectors / shorteners. */
    val finalUrl: HttpUrl?,
    val listSources: List<String> = emptyList(),
    val reasons: Set<Reason> = emptySet(),
    val userAllowed: Boolean = false,
) {
    /** ASCII (punycode) form of the final host – cannot be spoofed with lookalike letters. */
    val asciiHost: String get() = finalUrl?.host ?: ""
    /** Unicode form, shown next to the ASCII one only when they differ. */
    val unicodeHost: String get() = runCatching { IDN.toUnicode(asciiHost, IDN.ALLOW_UNASSIGNED) }.getOrDefault(asciiHost)
}

class NamedList(val id: String, val displayName: String, val list: HashList)

/**
 * The check pipeline:
 *   parse -> unwrap redirectors (and optionally expand shorteners) -> blocklists -> heuristics.
 *
 * Rules agreed in review:
 *  - A blocklist hit is always MALICIOUS, even for a user-allowed domain.
 *  - The user's allowlist only suppresses heuristic warnings, for the exact final host.
 *  - No lists at all -> UNCHECKED (never silently "safe").
 */
class LinkChecker(
    private val lists: () -> List<NamedList>,
    private val userAllowedHosts: () -> Set<String>,
    /** Returns the redirect target of a shortener URL, or null. Null lambda = feature off. */
    private val expandShortener: ((HttpUrl) -> HttpUrl?)? = null,
) {

    fun check(raw: String): Verdict {
        val url = UrlCanonicalizer.parse(raw) ?: return Verdict(Level.INVALID, null, null)

        val chain = UrlCanonicalizer.unwrapChain(url).toMutableList()
        val expand = expandShortener
        if (expand != null) {
            var hops = 0
            while (hops < MAX_SHORTENER_HOPS && Heuristics.isShortener(chain.last())) {
                val next = runCatching { expand(chain.last()) }.getOrNull() ?: break
                if (next in chain) break
                chain += UrlCanonicalizer.unwrapChain(next)
                hops++
            }
        }

        val available = lists()
        val hits = linkedSetOf<String>()
        for (u in chain) {
            val keys = lookupKeys(u).map(UrlCanonicalizer::hash)
            for (nl in available) if (keys.any { it in nl.list }) hits += nl.displayName
        }

        val reasons = chain.flatMap { Heuristics.evaluate(it).reasons }.toSet()
        val score = reasons.sumOf { it.weight }
        // The allowlist applies to where the link really leads, not to a redirector in front of it.
        val allowed = UrlCanonicalizer.matchHost(chain.last()) in userAllowedHosts()

        val level = when {
            hits.isNotEmpty() -> Level.MALICIOUS
            allowed -> Level.SAFE
            score >= Heuristics.THRESHOLD -> Level.SUSPICIOUS
            available.none { it.list.size > 0 } -> Level.UNCHECKED
            else -> Level.SAFE
        }
        return Verdict(level, url, chain.last(), hits.toList(), reasons, allowed)
    }

    companion object {
        const val MAX_SHORTENER_HOPS = 4

        /**
         * Shared platforms where one listed URL must never condemn the whole domain; only exact
         * URL matches count there.
         */
        private val NO_DOMAIN_MATCH = setOf(
            "google.com", "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle",
            "facebook.com", "instagram.com", "microsoft.com", "live.com", "office.com", "sharepoint.com",
            "onedrive.live.com", "1drv.ms", "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
            "dropbox.com", "github.com", "githubusercontent.com", "gitlab.com", "bit.ly", "t.co", "wa.me",
            "whatsapp.com", "youtube.com", "linkedin.com", "twitter.com", "x.com", "telegram.org", "t.me",
            "wix.com", "wixsite.com", "weebly.com", "blogspot.com", "wordpress.com", "notion.site",
            "canva.com", "cloudflare.com", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
            "firebaseapp.com", "web.app", "herokuapp.com", "glitch.me", "000webhostapp.com", "ipfs.io",
        )

        /** All list keys under which [url] (or a parent domain of it) could be listed. */
        fun lookupKeys(url: HttpUrl): List<String> {
            val keys = mutableListOf(
                UrlCanonicalizer.urlKey(UrlCanonicalizer.fullKey(url)),
                UrlCanonicalizer.urlKey(UrlCanonicalizer.hostPathKey(url)),
            )
            val host = UrlCanonicalizer.matchHost(url)
            if (Heuristics.isIpLiteral(host)) {
                keys += UrlCanonicalizer.domainKey(host)
                return keys
            }
            // A URL-feed entry at the site root ("https://evil.example/") flags the whole host.
            if (host !in NO_DOMAIN_MATCH) keys += UrlCanonicalizer.urlKey(host)

            val top = url.topPrivateDomain() ?: host
            var d = host
            while (true) {
                if (d !in NO_DOMAIN_MATCH) keys += UrlCanonicalizer.domainKey(d)
                if (d == top || !d.contains('.')) break
                d = d.substringAfter('.')
            }
            return keys
        }
    }
}
