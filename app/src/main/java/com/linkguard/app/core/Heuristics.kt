package com.linkguard.app.core

import okhttp3.HttpUrl
import java.net.IDN

enum class Reason(val weight: Int) {
    USERINFO_IN_URL(3),          // https://paypal.com@evil.com
    PUBLIC_IP_HOST(3),
    MIXED_SCRIPTS(3),            // pаypal.com (Cyrillic "а")
    NON_LATIN_LOOKALIKE(2),      // whole label in Cyrillic/Greek under a Latin TLD
    PUNYCODE(1),
    BRAND_IMPERSONATION(3),      // paypal.secure-login.xyz
    DANGEROUS_DOWNLOAD_APK(3),
    DANGEROUS_DOWNLOAD(2),
    DEEP_SUBDOMAINS(1),
    NON_STANDARD_PORT(1),
    LONG_HOST(1),
    ABUSED_TLD(1),
    PHISHING_KEYWORDS(1),
    URL_SHORTENER(1),
}

data class HeuristicResult(val score: Int, val reasons: Set<Reason>) {
    val suspicious get() = score >= Heuristics.THRESHOLD
}

/**
 * Weighted risk score. A single weak signal (punycode, a shortener, many subdomains) never warns
 * on its own; only strong signals or combinations reach [THRESHOLD].
 */
object Heuristics {
    const val THRESHOLD = 3

    /** Brand token -> registrable domains that legitimately own it. */
    private val BRANDS: Map<String, Set<String>> = mapOf(
        "paypal" to setOf("paypal.com", "paypal.me", "paypalobjects.com"),
        "apple" to setOf("apple.com", "icloud.com", "apple.co"),
        "icloud" to setOf("icloud.com", "apple.com"),
        "microsoft" to setOf("microsoft.com", "live.com", "office.com", "microsoftonline.com"),
        "office365" to setOf("office.com", "microsoft.com"),
        "outlook" to setOf("outlook.com", "live.com", "office.com", "microsoft.com"),
        "google" to setOf("google.com", "google.co.il", "googleapis.com", "googleusercontent.com", "goo.gl"),
        "gmail" to setOf("gmail.com", "google.com"),
        "facebook" to setOf("facebook.com", "fb.com", "fb.me", "facebook.net"),
        "instagram" to setOf("instagram.com"),
        "whatsapp" to setOf("whatsapp.com", "whatsapp.net", "wa.me"),
        "amazon" to setOf("amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com", "amzn.to"),
        "netflix" to setOf("netflix.com"),
        "binance" to setOf("binance.com"),
        "coinbase" to setOf("coinbase.com"),
        "metamask" to setOf("metamask.io"),
        "leumi" to setOf("leumi.co.il", "bankleumi.co.il"),
        "hapoalim" to setOf("bankhapoalim.co.il"),
        "discountbank" to setOf("discountbank.co.il"),
        "mizrahi" to setOf("mizrahi-tefahot.co.il"),
        "isracard" to setOf("isracard.co.il"),
        "paybox" to setOf("payboxapp.com"),
        "israelpost" to setOf("israelpost.co.il"),
        "dhl" to setOf("dhl.com", "dhl.co.il", "dhl.de"),
        "fedex" to setOf("fedex.com"),
    )

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
        "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "lnkd.in", "bl.ink", "short.io",
        "v.gd", "qr.co", "tinyurl.is",
    )

    private val ABUSED_TLDS = setOf(
        "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work",
        "support", "rest", "cam", "icu", "buzz", "monster", "sbs", "cfd",
    )

    private val KEYWORDS = Regex("(login|log-in|signin|sign-in|verify|verification|secure|account|update|wallet|unlock|suspend|confirm)")

    private val DANGEROUS_EXT = Regex("\\.(exe|scr|bat|cmd|msi|jar|vbs|ps1|js|hta|dmg|pkg)$")

    fun isShortener(url: HttpUrl) = UrlCanonicalizer.stripWww(url.host) in SHORTENERS

    fun evaluate(url: HttpUrl): HeuristicResult {
        val reasons = mutableSetOf<Reason>()
        val host = url.host
        val isIp = isIpLiteral(host)

        if (url.encodedUsername.isNotEmpty() || url.encodedPassword.isNotEmpty()) reasons += Reason.USERINFO_IN_URL
        if (isIp && !isPrivateIp(host)) reasons += Reason.PUBLIC_IP_HOST
        if (url.port != HttpUrl.defaultPort(url.scheme)) reasons += Reason.NON_STANDARD_PORT

        val path = url.encodedPath.lowercase()
        when {
            path.endsWith(".apk") -> reasons += Reason.DANGEROUS_DOWNLOAD_APK
            DANGEROUS_EXT.containsMatchIn(path) -> reasons += Reason.DANGEROUS_DOWNLOAD
        }

        if (!isIp) {
            val labels = host.split('.')
            if (labels.any { it.startsWith("xn--") }) {
                reasons += Reason.PUNYCODE
                scriptReasons(labels)?.let { reasons += it }
            }
            val top = url.topPrivateDomain()
            val sub = if (top != null && host.length > top.length) host.removeSuffix(".$top") else ""
            if (sub.isNotEmpty() && sub.count { it == '.' } + 1 > 3) reasons += Reason.DEEP_SUBDOMAINS
            if (host.length > 50) reasons += Reason.LONG_HOST
            if (labels.last() in ABUSED_TLDS) reasons += Reason.ABUSED_TLD
            if (UrlCanonicalizer.stripWww(host) in SHORTENERS) reasons += Reason.URL_SHORTENER

            // Brand in a subdomain (paypal.evil.com) or as a separate token of the registrable
            // label (paypal-secure.com) counts; a brand embedded in a longer word does not
            // (pineapple.com, applebees.com).
            val regLabel = top?.substringBefore('.') ?: ""
            val regTokens = regLabel.split(Regex("[-0-9]+")).toSet()
            val brandHit = BRANDS.any { (brand, owners) ->
                // regLabel == brand covers the brand's own country domains (google.de, amazon.fr).
                top !in owners && regLabel != brand && (sub.contains(brand) || brand in regTokens)
            }
            if (brandHit) reasons += Reason.BRAND_IMPERSONATION
            if (KEYWORDS.containsMatchIn(sub) || KEYWORDS.containsMatchIn(regLabel)) reasons += Reason.PHISHING_KEYWORDS
        }
        return HeuristicResult(reasons.sumOf { it.weight }, reasons)
    }

    private fun scriptReasons(labels: List<String>): Reason? {
        val tld = labels.last()
        var lookalike = false
        for (label in labels) {
            if (!label.startsWith("xn--")) continue
            val uni = runCatching { IDN.toUnicode(label, IDN.ALLOW_UNASSIGNED) }.getOrNull() ?: continue
            val scripts = uni.codePoints().toArray()
                .map { Character.UnicodeScript.of(it) }
                .filter { it != Character.UnicodeScript.COMMON && it != Character.UnicodeScript.INHERITED }
                .toSet()
            val cjk = setOf(Character.UnicodeScript.HAN, Character.UnicodeScript.HIRAGANA, Character.UnicodeScript.KATAKANA, Character.UnicodeScript.LATIN)
            if (scripts.size > 1 && !cjk.containsAll(scripts)) return Reason.MIXED_SCRIPTS
            val confusable = setOf(Character.UnicodeScript.CYRILLIC, Character.UnicodeScript.GREEK)
            if (scripts.size == 1 && scripts.first() in confusable && !tld.startsWith("xn--") && tld !in setOf("ru", "ua", "by", "bg", "kz", "rs", "mk", "gr")) {
                lookalike = true
            }
        }
        return if (lookalike) Reason.NON_LATIN_LOOKALIKE else null
    }

    fun isIpLiteral(host: String) = host.contains(':') || host.matches(Regex("\\d{1,3}(\\.\\d{1,3}){3}"))

    private fun isPrivateIp(host: String): Boolean {
        if (host.contains(':')) return host == "::1" || host.startsWith("fe80") || host.startsWith("fc") || host.startsWith("fd")
        val p = host.split('.').map { it.toInt() }
        return p[0] == 10 || p[0] == 127 || (p[0] == 192 && p[1] == 168) || (p[0] == 172 && p[1] in 16..31) ||
            (p[0] == 169 && p[1] == 254)
    }
}
