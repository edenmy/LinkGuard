package com.linkguard.app.data

import com.linkguard.app.core.UrlCanonicalizer
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

/**
 * Resolves one redirect hop of a URL shortener without following it: a HEAD request with no
 * cookies, no redirects followed, and a short timeout. Only used when the user opts in.
 */
class ShortenerExpander {
    private val client = OkHttpClient.Builder()
        .followRedirects(false)
        .followSslRedirects(false)
        .callTimeout(1500, TimeUnit.MILLISECONDS)
        .build()

    fun expand(url: HttpUrl): HttpUrl? {
        val req = Request.Builder().url(url).head().header("User-Agent", "LinkGuard-Android/1.0").build()
        client.newCall(req).execute().use { resp ->
            if (resp.code !in 300..399) return null
            val loc = resp.header("Location") ?: return null
            return url.resolve(loc) ?: UrlCanonicalizer.parse(loc)
        }
    }
}
