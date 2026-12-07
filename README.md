# LinkGuard

**Check every link before it opens.** LinkGuard is a small Android app that sits between your apps
(WhatsApp, SMS, email, Telegram…) and your browser. When you tap a link, LinkGuard checks it against
known phishing and malware lists and a set of heuristics, then either opens it in your real browser
or stops you with a clear warning.

- 🟢 **Safe** → forwarded straight to your browser, no extra taps.
- 🟠 **Suspicious** (heuristics) → warning with the reasons; you can *Block*, *Continue*, or *Always trust* the site.
- 🔴 **Malicious** (found on a blocklist) → red screen naming the list that flagged it.

No account, no ads, no analytics. The links you open are checked **on the device** and are never sent anywhere.

> The interface is in Hebrew (RTL). English localization is on the roadmap.

## How it works

LinkGuard registers itself as the **default browser**. It is a router, not a browser: it never renders pages.

1. **Canonicalize** the URL with OkHttp's `HttpUrl` (WHATWG rules), and **unwrap redirectors**
   such as `google.com/url?q=…` and `l.facebook.com/l.php?u=…`, up to 5 nested hops.
2. **Blocklist lookup.** Exact URL and domain are hashed (SHA-256 → 64-bit) and looked up by binary
   search in memory-mapped sorted lists. Lookups are local and take microseconds.
3. **Heuristics.** A weighted score flags things like a brand name on the wrong domain
   (`paypal.account-verify.example.com`), user-info tricks (`paypal.com@evil.com`), mixed-script
   / punycode hosts, raw public IPs, and direct `.apk` downloads. The Public Suffix List is used to find
   the real registrable domain.
4. **Verdict.** A safe link is forwarded with a brand-new Intent pinned to the browser you chose.
   The incoming Intent is never re-sent.

Rules that keep it honest:
- A blocklist hit is always **malicious**. *Always trust* is offered only for heuristic warnings,
  applies to the final host after unwrapping, and can never override a list hit.
- If no list is available at all, the link is marked **unchecked** and you are asked before it opens.
- A failed download never replaces a working list. Lists update every 6 hours in the background
  (WorkManager); the large list only on Wi-Fi unless it is more than 3 days old.
- Shortener expansion (one HEAD request, no redirects followed) is **opt-in** and off by default.
- You can also check a link manually, or via *Share → LinkGuard*.

## Install (sideload)

LinkGuard is not on Google Play. Download the signed APK from the
[latest release](../../releases/latest), then:

1. Open the APK on your phone and allow "Install unknown apps" for your browser or file manager when asked.
2. Open LinkGuard and follow the onboarding. It asks to become your **default browser**, and lets you pick
   the real browser that safe links are forwarded to.
3. Optional but recommended: set **Private DNS** to `dns.quad9.net`
   (Settings → Network → Private DNS) to also cover navigation *inside* the browser.

Requires Android 8.0 (API 26) or later.

To verify the APK, compare its SHA-256 with the checksum published in the release notes.

## Privacy

- Every check runs **locally**. The URLs you open are not uploaded or logged to any server.
- The only network traffic is downloading the public blocklists, plus, only if you turn it on,
  a single HEAD request to a link shortener to see where it points.
- History of recent checks (max 200) stays in the app's private storage. Uninstalling removes it.
- Permissions: Internet and network state only.

## Threat feeds and their terms

LinkGuard's code is MIT-licensed. **The feeds are not**: each is downloaded by the app directly from its
provider, on your device, under that provider's own terms.

| Feed | What | Terms |
|---|---|---|
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | ~390k active phishing domains | MIT License |
| [OpenPhish Community](https://openphish.com/phishing_feeds.html) | recent phishing URLs | [OpenPhish Terms of Use](https://openphish.com/terms.html): personal, non-commercial use; no redistribution |
| [URLhaus](https://urlhaus.abuse.ch/) (optional) | malware distribution URLs | [abuse.ch terms](https://abuse.ch/terms-of-use/), fair use; needs your own free Auth-Key from [auth.abuse.ch](https://auth.abuse.ch/), entered in the app settings. Off until set |

The APK bundles a small seed built only from Phishing.Database, so you are protected from first launch.
OpenPhish data is not redistributed in this repository or in the APK.

## Known limits

- Links followed *inside* the browser are not checked (use Private DNS for that).
- Apps with verified App Links (e.g. a bank's own app) open directly and skip the default browser.
- Blocklists lag behind brand-new phishing sites; heuristics catch some of those, not all.
- LinkGuard reduces risk; it does not guarantee safety.

## Build from source

Requires JDK 17 and the Android SDK (platform 35).

```
./gradlew :app:testDebugUnitTest      # unit tests
./gradlew :app:assembleDebug          # debug APK
./gradlew :app:assembleRelease        # release APK (needs your own signing config, below)
```

Release signing reads `signing/keystore.properties` (`storeFile`, `storePassword`, `keyAlias`, `keyPassword`)
and is gitignored. Without it, the release build is unsigned.

### Refresh the bundled seed list
Download `phishing_database.txt` (URL in `core/Feeds.kt`) into a folder, then:
```
./gradlew :app:testDebugUnitTest --tests '*SeedGenerator*' -PseedIn=/path/to/folder
```

## Code map

`app/src/main/java/com/linkguard/app/`
- `core/`: pure Kotlin, unit-tested on the JVM: `UrlCanonicalizer`, `HashList`, `Feeds`/`FeedCompiler`,
  `Heuristics`, `LinkChecker`.
- `data/`: `ListRepository` (seed, atomic updates, ETag), `Settings`, `History`, `UpdateWorker`,
  `ShortenerExpander`, `BrowserForwarder`.
- `ui/`: `LinkInterceptActivity` (VIEW / SEND / manual check), `MainActivity` (dashboard), `BrowserPicker`.

## License

[MIT](LICENSE) for the code. Threat-feed data is under its providers' terms (see above).

## Browser extension

A Chrome/Edge/Brave/Arc extension for checking links opened inside the browser is available in [browser-extension/](browser-extension/README.md). It uses the same on-device checks and bundles a Phishing.Database-only seed.
