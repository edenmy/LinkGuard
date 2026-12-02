package com.linkguard.app.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HeuristicsTest {
    private fun eval(u: String) = Heuristics.evaluate(UrlCanonicalizer.parse(u)!!)
    private fun suspicious(u: String) = eval(u).suspicious

    @Test fun commonLegitimateSitesAreNotSuspicious() {
        listOf(
            "https://www.google.com/search?q=x", "https://mail.google.com/mail/u/0/", "https://www.google.co.il/",
            "https://maps.google.de/", "https://www.paypal.com/signin", "https://www.ynet.co.il/news/article/abc",
            "https://login.microsoftonline.com/common/oauth2", "https://accounts.google.com/signin",
            "https://www.bankhapoalim.co.il/", "https://www.leumi.co.il/", "https://pineapple.com/", "https://www.applebees.com/",
            "https://github.com/user/repo", "https://user.github.io/", "https://en.wikipedia.org/wiki/Test",
            "https://www.amazon.de/dp/123", "https://bit.ly/3abc", "https://\u05d3\u05d5\u05d2\u05de\u05d4.co.il/", // Hebrew IDN
            "http://192.168.1.1/", "https://www.whatsapp.com/", "https://wa.me/972500000000",
            "https://store.steampowered.com/", "https://www.netflix.com/browse",
        ).forEach { assertFalse("false positive: $it ${eval(it)}", suspicious(it)) }
    }

    @Test fun phishingPatternsAreSuspicious() {
        listOf(
            "https://paypal.com@evil.example/",               // userinfo trick
            "https://www.p\u0430ypal.com/",                   // pаypal with Cyrillic a (mixed scripts)
            "https://paypal.account-verify.example.com/",      // brand in subdomain
            "https://paypal-secure.com/login",                // brand token in registrable label
            "https://leumi-update.top/",                       // bank brand + abused TLD
            "https://free-app.example/download/app.apk",      // APK download
            "http://45.33.12.7/login",                         // public IP + keyword
        ).forEach { assertTrue("missed: $it ${eval(it)}", suspicious(it)) }
    }

    @Test fun singleWeakSignalDoesNotWarn() {
        assertFalse(suspicious("https://tinyurl.com/abc"))
        assertFalse(suspicious("https://a.b.c.d.example.com/"))
        assertFalse(suspicious("https://shop.example.xyz/"))
    }
}
