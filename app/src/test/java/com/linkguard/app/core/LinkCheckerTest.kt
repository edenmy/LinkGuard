package com.linkguard.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class LinkCheckerTest {

    private fun listOf(format: FeedFormat, vararg lines: String) =
        HashList.fromArray(FeedCompiler.compile(lines.joinToString("\n").reader().buffered(), format))

    private val urlFeed = listOf(
        FeedFormat.URLS,
        "# comment",
        "https://evil-login.example/paypal/signin.php?id=1",
        "http://www.phish-root.example/",
        "https://sites.google.com/view/fake-bank-login",
        "https://docs.google.com/",
    )
    private val domainFeed = listOf(FeedFormat.DOMAINS, "bad-domain.example", "0.0.0.0 hosts-style.example", "www.www-listed.example")

    private var allowed = setOf<String>()
    private val checker = LinkChecker(
        lists = { kotlin.collections.listOf(NamedList("u", "URLFeed", urlFeed), NamedList("d", "DomainFeed", domainFeed)) },
        userAllowedHosts = { allowed },
    )

    private fun level(url: String) = checker.check(url).level

    // ---- list matching ----

    @Test fun exactUrlMatch() = assertEquals(Level.MALICIOUS, level("https://evil-login.example/paypal/signin.php?id=1"))

    @Test fun urlMatchIgnoresSchemeWwwAndFragment() =
        assertEquals(Level.MALICIOUS, level("http://www.evil-login.example/paypal/signin.php?id=1#top"))

    @Test fun urlEntryDoesNotCondemnOtherPathsOnSameHost() =
        assertEquals(Level.SAFE, level("https://evil-login.example/about"))

    @Test fun rootUrlEntryCondemnsWholeHost() =
        assertEquals(Level.MALICIOUS, level("https://phish-root.example/any/page?x=1"))

    @Test fun domainEntryCoversSubdomains() {
        assertEquals(Level.MALICIOUS, level("https://bad-domain.example/"))
        assertEquals(Level.MALICIOUS, level("https://a.b.bad-domain.example/x"))
        assertEquals(Level.MALICIOUS, level("https://hosts-style.example"))
        assertEquals(Level.MALICIOUS, level("https://www-listed.example"))
    }

    @Test fun domainEntryDoesNotMatchLookalikeSuffix() =
        assertEquals(Level.SAFE, level("https://notbad-domain.example/"))

    @Test fun sharedPlatformOnlyExactUrlMatches() {
        assertEquals(Level.MALICIOUS, level("https://sites.google.com/view/fake-bank-login"))
        assertEquals(Level.SAFE, level("https://sites.google.com/view/my-real-site"))
        // A root entry for a shared platform must not block the whole platform.
        assertEquals(Level.SAFE, level("https://docs.google.com/document/d/abc"))
    }

    @Test fun upperCaseAndBackslashTricksStillMatch() {
        assertEquals(Level.MALICIOUS, level("HTTPS://BAD-DOMAIN.EXAMPLE/"))
        assertEquals(Level.MALICIOUS, level("https://bad-domain.example\\path"))
    }

    // ---- redirectors ----

    @Test fun googleRedirectIsUnwrapped() {
        val v = checker.check("https://www.google.com/url?q=https://bad-domain.example/login&sa=D")
        assertEquals(Level.MALICIOUS, v.level)
        assertEquals("bad-domain.example", v.finalUrl!!.host)
        assertEquals("www.google.com", v.url!!.host) // the original is what gets forwarded
    }

    @Test fun nestedRedirectorsAreUnwrapped() {
        val inner = "https://l.facebook.com/l.php?u=" + java.net.URLEncoder.encode("https://bad-domain.example/x", "UTF-8")
        val outer = "https://www.google.com/url?q=" + java.net.URLEncoder.encode(inner, "UTF-8")
        assertEquals(Level.MALICIOUS, level(outer))
    }

    // ---- allowlist ----

    @Test fun allowlistNeverOverridesBlocklist() {
        allowed = setOf("bad-domain.example")
        assertEquals(Level.MALICIOUS, level("https://bad-domain.example/"))
    }

    @Test fun allowlistSuppressesHeuristicsForExactHostOnly() {
        allowed = setOf("paypal-secure-login.xyz")
        assertEquals(Level.SAFE, level("https://paypal-secure-login.xyz/"))
        assertEquals(Level.SAFE, level("https://www.google.com/url?q=https://paypal-secure-login.xyz/"))
        assertEquals(Level.SUSPICIOUS, level("https://www.google.com/url?q=https://paypal-verify.xyz/"))
        allowed = setOf("google.com")  // allowing the redirector must not whitelist its targets
        assertEquals(Level.SUSPICIOUS, level("https://www.google.com/url?q=https://paypal-verify.xyz/"))
    }

    // ---- shorteners ----

    @Test fun shortenerExpansionFollowsToListedTarget() {
        val c = LinkChecker(
            lists = { kotlin.collections.listOf(NamedList("d", "DomainFeed", domainFeed)) },
            userAllowedHosts = { emptySet() },
            expandShortener = { u -> if (u.host == "bit.ly") UrlCanonicalizer.parse("https://bad-domain.example/p") else null },
        )
        assertEquals(Level.MALICIOUS, c.check("https://bit.ly/abc").level)
    }

    // ---- unchecked / invalid ----

    @Test fun noListsMeansUnchecked() {
        val c = LinkChecker(lists = { emptyList() }, userAllowedHosts = { emptySet() })
        assertEquals(Level.UNCHECKED, c.check("https://example.org/").level)
    }

    @Test fun nonHttpSchemesAreInvalid() {
        assertEquals(Level.INVALID, level("javascript:alert(1)"))
        assertEquals(Level.INVALID, level("intent://x#Intent;end"))
        assertEquals(Level.INVALID, level("file:///sdcard/x"))
    }

    @Test fun bareDomainIsAccepted() {
        assertNotNull(UrlCanonicalizer.parse("example.com/path"))
        assertNotNull(UrlCanonicalizer.parse("example.com:8080/path"))
        assertNull(UrlCanonicalizer.parse("   "))
    }

    // ---- hash list file round-trip ----

    @Test fun hashListWriteAndMap() {
        val f = File.createTempFile("lgtest", ".bin")
        val n = HashList.write(longArrayOf(5, 3, 3, -7, 9), f)
        assertEquals(4, n)
        val l = HashList.open(f)!!
        assertTrue(-7L in l); assertTrue(9L in l); assertFalse(4L in l)
        f.delete()
    }
}
